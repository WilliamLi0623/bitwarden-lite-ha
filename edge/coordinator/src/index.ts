import { hex, type Failure, type Identity, type Version } from "./cluster";
export { Cluster } from "./cluster";

const STATUS: Record<Failure, number> = {
  revoked: 409, busy: 409, mismatch: 409, initialized: 409, uninitialized: 409, held: 409,
  blocked: 409, stale_head: 409, no_standby: 409, too_soon: 409, object_missing: 409, not_found: 404,
};
const MAX_BUNDLE = 90 * 1024 * 1024; // Workers accept 100 MB request bodies
const DIGEST = /^[0-9a-f]{64}$/;
const TOKEN = /^[0-9A-Za-z_-]{1,128}$/;

class BadRequest extends Error {}

function text(source: Record<string, unknown>, name: string, shape: RegExp): string {
  const value = source[name];
  if (typeof value !== "string" || !shape.test(value)) throw new BadRequest(name);
  return value;
}

function version(source: Record<string, unknown>): Version {
  const op = text(source, "op", TOKEN);
  return {
    seq: 0, epoch: 0, op,
    parent: text(source, "parent", /^([0-9A-Za-z_-]{1,128}:[0-9a-f]{64})?$/),
    key: text(source, "key", /^(initial|epoch-\d{1,9})\/[0-9A-Za-z_-]{1,128}$/),
    bundle: text(source, "bundle", DIGEST), state: text(source, "state", DIGEST),
    keys: text(source, "keys", /^[0-9a-f]{16}$/),
  };
}

/**
 * Finds the "cluster/node" a bearer token belongs to. The token alone decides
 * the cluster, so a node cannot name another one. Only hashes are configured.
 */
async function caller(request: Request, env: Env): Promise<{ name: string; node: string } | undefined> {
  const token = /^Bearer ([0-9A-Za-z_-]{32,256})$/.exec(request.headers.get("Authorization") ?? "")?.[1];
  if (!token) return undefined;
  const encoder = new TextEncoder();
  const given = encoder.encode(hex(await crypto.subtle.digest("SHA-256", encoder.encode(token))));
  let found: string | undefined;
  for (const [who, digest] of Object.entries(JSON.parse(env.NODE_TOKENS) as Record<string, string>)) {
    const expected = encoder.encode(digest);
    if (expected.byteLength === given.byteLength && crypto.subtle.timingSafeEqual(expected, given)) found = who;
  }
  const [name, node] = found?.split("/") ?? [];
  return name && node ? { name, node } : undefined;
}

function identity(node: string, source: Record<string, unknown>): Identity {
  const epoch = source.epoch;
  if (typeof epoch !== "number" || !Number.isSafeInteger(epoch) || epoch < 1) throw new BadRequest("epoch");
  return { node, epoch, boot: text(source, "boot", TOKEN) };
}

export default {
  async fetch(request, env): Promise<Response> {
    const reply = (status: number, body: unknown) =>
      Response.json(body, { status, headers: { "Cache-Control": "no-store" } });
    const answer = (result: { ok: true } | { ok: false; error: Failure }) =>
      reply(result.ok ? 200 : STATUS[result.error], result);

    const who = await caller(request, env);
    if (!who) return reply(401, { ok: false, error: "unauthorized" });
    const { name, node } = who;
    const admin = node === "admin";
    const cluster = env.CLUSTER.get(env.CLUSTER.idFromName(name));
    const url = new URL(request.url);
    const route = `${request.method} ${url.pathname}`;

    try {
      if (route === "GET /v1/status") return reply(200, { ok: true, ...(await cluster.status()) });
      // A read-only token, for monitoring.
      if (node === "monitor") return reply(403, { ok: false, error: "forbidden" });

      if (request.method === "PUT" && url.pathname === "/v1/object") {
        const query = Object.fromEntries(url.searchParams);
        const key = text(query, "key", /^(initial|epoch-\d{1,9})\/[0-9A-Za-z_-]{1,128}$/);
        const digest = text(query, "sha256", DIGEST);
        const length = Number(request.headers.get("Content-Length") ?? NaN);
        if (!request.body || !(length > 0 && length <= MAX_BUNDLE)) throw new BadRequest("length");
        if (key.startsWith("initial/")) {
          if (!admin) return reply(403, { ok: false, error: "forbidden" });
          if ((await cluster.status()).phase !== "UNINITIALIZED") return answer({ ok: false, error: "initialized" });
        } else {
          const allowed = await cluster.mayUpload(identity(node, { ...query, epoch: Number(query.epoch) }), key);
          if (!allowed.ok) return answer(allowed);
        }
        const path = `${name}/${key}`;
        // R2 rejects content that does not match sha256, and never overwrites.
        const put = await env.BUNDLES.put(path, request.body, {
          sha256: digest, onlyIf: new Headers({ "If-None-Match": "*" }),
        });
        if (put) return reply(200, { ok: true });
        const existing = await env.BUNDLES.head(path);
        const same = existing?.checksums.sha256 && hex(existing.checksums.sha256) === digest;
        return same ? reply(200, { ok: true }) : answer({ ok: false, error: "mismatch" });
      }

      if (route === "GET /v1/object") {
        // Only published versions can be fetched, so orphans stay invisible.
        const found = await cluster.receipt(text(Object.fromEntries(url.searchParams), "op", TOKEN));
        if (!found.ok) return answer(found);
        const object = await env.BUNDLES.get(`${name}/${found.version.key}`);
        if (!object) return answer({ ok: false, error: "object_missing" });
        return new Response(object.body, {
          headers: { "Content-Type": "application/octet-stream", "Content-Length": `${object.size}`, "Cache-Control": "no-store" },
        });
      }

      if (request.method !== "POST") return reply(404, { ok: false, error: "not_found" });
      const body = (await request.json().catch(() => { throw new BadRequest("json"); })) as Record<string, unknown>;
      if (typeof body !== "object" || body === null) throw new BadRequest("json");
      if (admin) {
        if (url.pathname === "/v1/init") {
          const first = version(body);
          if (first.key !== `initial/${first.op}`) throw new BadRequest("key");
          return answer(await cluster.init(name, first));
        }
        if (url.pathname === "/v1/unblock") return answer(await cluster.unblock());
        return reply(403, { ok: false, error: "forbidden" });
      }
      switch (url.pathname) {
        case "/v1/standby":
          return reply(200, { ok: true, ...(await cluster.standby(node, text(body, "head", /^\S{0,200}$/))) });
        case "/v1/claim":
          return answer(await cluster.claim(node, text(body, "boot", TOKEN), text(body, "head", /^\S{1,200}$/)));
        case "/v1/ready":
          return answer(await cluster.ready(identity(node, body), text(body, "head", /^\S{1,200}$/)));
        case "/v1/renew": {
          const renewal = body.renewal;
          if (typeof renewal !== "number" || !Number.isSafeInteger(renewal) || renewal < 1) throw new BadRequest("renewal");
          return answer(await cluster.renew(identity(node, body), renewal));
        }
        case "/v1/resign": return answer(await cluster.resign(identity(node, body)));
        case "/v1/reserve": return answer(await cluster.reserve(identity(node, body), text(body, "op", TOKEN)));
        case "/v1/release": return answer(await cluster.release(identity(node, body), text(body, "op", TOKEN)));
        case "/v1/publish": return answer(await cluster.publish(name, identity(node, body), version(body)));
        case "/v1/receipt": return answer(await cluster.receipt(text(body, "op", TOKEN)));
      }
      return reply(404, { ok: false, error: "not_found" });
    } catch (error) {
      if (error instanceof BadRequest) return reply(400, { ok: false, error: "bad_request", detail: error.message });
      console.error("coordinator failure", error instanceof Error ? error.message : "unknown");
      return reply(500, { ok: false, error: "internal" });
    }
  },
} satisfies ExportedHandler<Env>;
