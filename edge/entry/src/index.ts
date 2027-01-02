import type { EntryApi, Route } from "../../coordinator/src/api";

/** Longer than a gateway may queue and run one request. */
const REQUEST_LIMIT_MS = 45_000;
const ROUTE_AGE_MS = 1_000;
const PROBE_LIMIT_MS = 5_000;
const SIGNATURE_LIFE_S = 60;
const HEALTH = "/.bwha/health";
/** Only a gateway that accepted our signature sets this. */
const MARK = "X-Bwha-Epoch";

const cluster = (env: Env) =>
  env.CLUSTER.get(env.CLUSTER.idFromName(env.CLUSTER_NAME)) as unknown as EntryApi;

// Only the finished answer: a promise belongs to the request that started it.
let cached: { at: number; route: Route } | undefined;

/** The current owner, at most a second old. A stale answer is harmless: a node
 *  that lost its lease refuses the request itself. */
async function currentRoute(env: Env): Promise<Route> {
  const at = Date.now();
  if (cached && at - cached.at < ROUTE_AGE_MS) return cached.route;
  const route = await cluster(env).route();
  if (!cached || cached.at < at) cached = { at, route };
  return route;
}

/** Never 401 or 403: official clients sign the user out on either. */
function fail(status: 404 | 503 | 504, message: string): Response {
  return Response.json({ object: "error", message, validationErrors: null }, {
    status, headers: { "Cache-Control": "no-store", ...(status === 503 && { "Retry-After": "5" }) },
  });
}
const unavailable = () => fail(503, "The vault is temporarily unavailable.");
const unknown = () => fail(504, "The outcome is unknown. Sync before trying again.");

const encoder = new TextEncoder();

/** Ties a request to one node, epoch, client address and minute. */
async function sign(env: Env, node: string, epoch: number, method: string, target: string, ip: string): Promise<string> {
  const secret = (JSON.parse(env.ORIGIN_KEYS) as Record<string, string>)[node];
  if (!secret || !/^[0-9a-f]{64}$/.test(secret)) throw new Error(`no usable key for node ${node}`);
  const raw = Uint8Array.from(secret.match(/../g)!, (byte) => parseInt(byte, 16));
  const key = await crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const expires = Math.floor(Date.now() / 1000) + SIGNATURE_LIFE_S;
  const text = ["v1", epoch, expires, ip, method, target].join("\n");
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(text)));
  return `v1;${epoch};${expires};${ip};${[...mac].map((b) => b.toString(16).padStart(2, "0")).join("")}`;
}

function originOf(env: Env, node: string | null): string | undefined {
  return node === null ? undefined : (JSON.parse(env.ORIGINS) as Record<string, string>)[node];
}

async function headersFor(env: Env, base: Headers, node: string, epoch: number, method: string, target: string, ip: string) {
  const headers = new Headers(base);
  for (const name of [...headers.keys()]) {
    if (/^(x-bwha-|x-forwarded-|cf-)|^(forwarded|x-real-ip|idempotency-key|x-idempotency-key)$/.test(name)) headers.delete(name);
  }
  headers.set("X-Bwha-Auth", await sign(env, node, epoch, method, target, ip));
  if (env.ACCESS) {
    const access = JSON.parse(env.ACCESS) as { id: string; secret: string };
    headers.set("CF-Access-Client-Id", access.id);
    headers.set("CF-Access-Client-Secret", access.secret);
  }
  return headers;
}

/** Can the entry reach this node's gateway? Its role does not matter. */
async function reachable(env: Env, node: string): Promise<boolean> {
  const origin = originOf(env, node);
  if (!origin) return false;
  try {
    const headers = await headersFor(env, new Headers(), node, 0, "GET", HEALTH, "");
    const reply = await fetch(origin + HEALTH, { headers, redirect: "manual", cache: "no-store", signal: AbortSignal.timeout(PROBE_LIMIT_MS) });
    await reply.body?.cancel();
    return reply.headers.has(MARK);
  } catch {
    return false;
  }
}

let investigating: number | undefined;

/**
 * A request could not reach the owner although it still renews its lease. After
 * three failed probes, and only if a qualified standby answers, take the lease
 * away. The coordinator limits how often that can happen.
 */
async function investigate(env: Env, suspect: Route): Promise<void> {
  if (!suspect.owner || investigating === suspect.epoch) return;
  investigating = suspect.epoch;
  try {
    for (let attempt = 0; attempt < 3; attempt++) {
      if (attempt > 0) await scheduler.wait(1000);
      if (await reachable(env, suspect.owner)) return;
    }
    const now = await cluster(env).route();
    if (now.owner !== suspect.owner || now.epoch !== suspect.epoch) return;
    const alive = await Promise.all(now.standbys.map(async (node) => ((await reachable(env, node)) ? node : undefined)));
    const result = await cluster(env).evict(suspect.epoch, alive.filter((node) => node !== undefined));
    console.warn("owner is unreachable", JSON.stringify({ epoch: suspect.epoch, owner: suspect.owner, result }));
  } catch (error) {
    console.error("probe failed", error instanceof Error ? error.message : "unknown");
  } finally {
    investigating = undefined;
  }
}

export default {
  async fetch(request, env, ctx): Promise<Response> {
    // Live push is not enabled. Refuse here, so nothing holds a socket open.
    if (request.headers.has("Upgrade")) return fail(404, "This operation is not enabled.");
    const url = new URL(request.url);
    // Internal gateway endpoints are only called by the entry Worker itself.
    if (url.pathname.startsWith("/.bwha/")) return fail(404, "This operation is not enabled.");
    let route: Route;
    try {
      route = await currentRoute(env);
    } catch {
      return unavailable();
    }
    const origin = originOf(env, route.owner);
    if (!route.owner || !origin) return unavailable();

    const target = url.pathname + url.search;
    const ip = request.headers.get("CF-Connecting-IP") ?? "";
    const headers = await headersFor(env, request.headers, route.owner, route.epoch, request.method, target, ip);

    // fetch() rejects a body on these, and none of Lite's routes reads one.
    const bodiless = request.method === "GET" || request.method === "HEAD";
    if (bodiless) headers.delete("Content-Length");

    // A frozen node keeps connections open and never answers. Let go as soon as
    // it stops being the owner, or the client waits in vain.
    const abort = new AbortController();
    let finished = false;
    const limit = Date.now() + REQUEST_LIMIT_MS;
    const watch = async () => {
      await scheduler.wait(2000);
      while (!finished) {
        const now = await currentRoute(env).catch(() => route);
        if (finished) return; // the answer is on its way: do not cut it off
        if (now.owner !== route.owner || now.epoch !== route.epoch || Date.now() > limit) return abort.abort();
        await scheduler.wait(1000);
      }
    };
    ctx.waitUntil(watch());

    try {
      // Not from the cache: anyone can ask the origin's own hostname for a file
      // and so decide what the cache holds.
      const reply = await fetch(origin + target, {
        method: request.method, headers, body: bodiless ? null : request.body, redirect: "manual", cache: "no-store", signal: abort.signal,
      });
      if (!reply.headers.has(MARK)) {
        // Something between us and the gateway answered, for example a tunnel
        // error or an Access refusal. Passing it on could sign the user out.
        await reply.body?.cancel();
        console.warn("reply is not from the gateway", route.owner, reply.status);
        ctx.waitUntil(investigate(env, route));
        return unknown();
      }
      const clean = new Response(reply.body, reply);
      clean.headers.delete(MARK);
      if (/^\/(api|identity)\//.test(url.pathname)) clean.headers.set("Cache-Control", "no-store");
      return clean;
    } catch (error) {
      console.warn("forwarding failed", route.owner, error instanceof Error ? error.message : "unknown");
      ctx.waitUntil(investigate(env, route));
      return unknown();
    } finally {
      finished = true;
    }
  },
} satisfies ExportedHandler<Env>;
