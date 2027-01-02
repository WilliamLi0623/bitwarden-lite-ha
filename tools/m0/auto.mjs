// Kills, freezes or cuts off the active node again and again, and measures how
// long the vault is unusable. Run by auto.sh.
import { execFileSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import { setTimeout as sleep } from 'node:timers/promises';
import { call, digest, encryptItem, load, login, newItem, readItems, save, sync } from './client.mjs';
import { EACH_S } from './auto-limits.mjs';
import { appendFailureSample } from './result.mjs';

const [ledgerPath, kinds, outPath] = process.argv.slice(2);
const { WORK, LAB, EDGE, LITE_IMAGE, ENGINE = 'docker' } = process.env;
const NODES = { a: 1, b: 2, c: 3 };
const gatewayBase = Number(process.env.AUTO_GATEWAY_BASE ?? 8280);
const upstreamBase = Number(process.env.AUTO_UPSTREAM_BASE ?? 8180);
const tunnelBase = Number(process.env.AUTO_TUNNEL_BASE ?? 8380);
const entryPort = Number(process.env.AUTO_ENTRY_PORT ?? 8090);
const tlsPort = Number(process.env.AUTO_TLS_PORT ?? 8443);
let ledger = load(ledgerPath);
const gatewayOf = (node) => `http://127.0.0.1:${gatewayBase + NODES[node]}`;
const container = (node) => `bwha-lite-${node}`;
const running = {};
const log = (text) => console.log(`auto: ${text}`);

function startNode(node) {
  const out = fs.openSync(`${WORK}/agent-${node}.log`, 'a');
  running[node] = spawn(LAB, ['agent', '-edge', EDGE, '-token', `${WORK}/keys/${node}.token`,
    '-identity', `${WORK}/keys/${node}.key`, '-recipients', `${WORK}/keys/recipients`,
    '-config', `${WORK}/node-${node}`, '-name', container(node), '-engine', ENGINE, '-image', LITE_IMAGE, '-env-file', `${WORK}/lite.env`,
    '-upstream', `http://127.0.0.1:${upstreamBase + NODES[node]}`, '-listen', `127.0.0.1:${gatewayBase + NODES[node]}`, '-entry-key', `${WORK}/keys/${node}.entry`],
  { stdio: ['ignore', out, out] });
}
// Stands in for each node's tunnel. Cutting it leaves the node itself healthy.
const tunnels = {};
for (const node of Object.keys(NODES)) {
  const tunnel = tunnels[node] = { cut: false, sockets: new Set() };
  net.createServer((client) => {
    if (tunnel.cut) return client.destroy();
    const upstream = net.connect(gatewayBase + NODES[node], '127.0.0.1');
    for (const [from, to] of [[client, upstream], [upstream, client]]) {
      tunnel.sockets.add(from);
      from.pipe(to);
      from.on('error', () => to.destroy()).on('close', () => { tunnel.sockets.delete(from); to.destroy(); });
    }
  }).listen(tunnelBase + NODES[node], '127.0.0.1');
}
function cutTunnel(node, cut) {
  tunnels[node].cut = cut;
  if (cut) for (const socket of tunnels[node].sockets) socket.destroy();
}
// Must not block: the tunnels above run in this same process.
async function run(name, script, ...args) {
  const child = spawn(process.execPath, [new URL(script, import.meta.url).pathname, ...args], { stdio: ['ignore', 'pipe', 'pipe'] });
  let out = '';
  for (const stream of [child.stdout, child.stderr]) stream.setEncoding('utf8').on('data', (text) => { out += text; });
  const code = await new Promise((resolve) => child.once('close', resolve));
  if (code !== 0) throw new Error(`${name} failed: ${out.slice(-2000)}`);
  log(`${name}: ${out.trim().split('\n').findLast((line) => line.startsWith('PASS'))}`);
}
const docker = (...args) => execFileSync(ENGINE, args, { stdio: 'pipe' });
const token = fs.readFileSync(`${WORK}/keys/monitor.token`, 'utf8').trim();
const status = async () => (await fetch(`${EDGE}/v1/status`, { headers: { Authorization: `Bearer ${token}` } })).json();

// Signs like the entry Worker, to ask an old owner directly as if the entry
// still believed in it. Unsigned requests would be refused for the wrong reason.
function signed(node, epoch, method, target) {
  const key = Buffer.from(fs.readFileSync(`${WORK}/keys/${node}.entry`, 'utf8').trim(), 'hex');
  const expires = Math.floor(Date.now() / 1000) + 60;
  const mac = crypto.createHmac('sha256', key).update(['v1', epoch, expires, '', method, target].join('\n')).digest('hex');
  return { 'X-Bwha-Auth': `v1;${epoch};${expires};;${mac}` };
}

async function until(what, seconds, probe) {
  const end = Date.now() + seconds * 1000;
  for (;;) {
    const result = await probe().catch(() => undefined);
    if (result) return result;
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}: ${JSON.stringify(await status())}`);
    await sleep(500);
  }
}

// One new session writes a probe; a second new session must read it back.
async function usable(until_) {
  for (;;) {
    // A new name each time: the last attempt may have been saved after all.
    const probe = newItem('probe');
    try {
      const session = await login(ledger);
      const { userKey } = await sync(session);
      const made = await call('POST', '/api/ciphers', { token: session.token, body: encryptItem(probe, userKey) });
      if (!made.id) throw new Error('no item');
      ledger.acknowledged[probe.name] = digest(probe);
      const seen = await readItems(await login(ledger));
      if (seen[probe.name] !== digest(probe)) throw new Error('FATAL: an acknowledged item cannot be read');
      return seen;
    } catch (error) {
      if (error.message.startsWith('FATAL')) throw error;
      // An unanswered create may still have happened; keep it as unknown.
      ledger.unknown = { ...ledger.unknown, [probe.name]: digest(probe) };
      if (Date.now() > until_) throw new Error(`vault is not usable: ${error.message}`);
      await sleep(1000);
    }
  }
}

function reconcile(seen) {
  for (const [name, value] of Object.entries(ledger.acknowledged)) {
    if (seen[name] !== value) throw new Error('an acknowledged item is missing or wrong');
  }
  for (const [name, value] of Object.entries(seen)) {
    if (ledger.acknowledged[name] !== value && ledger.unknown?.[name] !== value) throw new Error('an unexpected item appeared');
  }
}

const samples = [];
let failure;
try {
  for (const node of Object.keys(NODES)) startNode(node);
  await until('a first owner', 120, async () => (await status()).phase === 'ACTIVE');
  reconcile(await usable(Date.now() + 60000));
  log('first owner is serving');

  // The unmodified official clients, through the entry Worker and the gateway.
  save(ledgerPath, ledger);
    const tls = spawn(LAB, ['tls', '-upstream', `http://127.0.0.1:${entryPort}`, '-listen', `127.0.0.1:${tlsPort}`,
    '-cert', `${WORK}/tls.crt`, '-key', `${WORK}/tls.key`], { stdio: 'ignore' });
  try {
    await sleep(1000);
    await run('official CLI', './official-cli.mjs', 'full', ledgerPath);
    if (process.arch === 'x64') await run('official web', './official-web.mjs', ledgerPath, `${WORK}/shots`);
  } finally {
    tls.kill('SIGKILL');
  }
  ledger = load(ledgerPath);

  for (const [index, kind] of kinds.split(',').entries()) {
    const round = index + 1;
    const before = await status();
    const old = before.owner;
    const session = await login(ledger);
    const { userKey } = await sync(session);
    const last = newItem(`round-${round}`);
    // The last write is acknowledged right before the owner disappears.
    await call('POST', '/api/ciphers', { token: session.token, body: encryptItem(last, userKey) });
    ledger.acknowledged[last.name] = digest(last);

    // The clock starts with the fault, so removing what the node left counts too.
    const started = performance.now();
    if (kind === 'unreachable') {
      cutTunnel(old, true);
    } else if (kind === 'freeze') {
      running[old].kill('SIGSTOP');
      docker('pause', container(old));
    } else {
      // The whole node is gone: process, container and disk.
      const gone = new Promise((resolve) => running[old].once('exit', resolve));
      running[old].kill('SIGKILL');
      await gone;
      docker('rm', '-f', '-v', container(old));
      fs.rmSync(`${WORK}/node-${old}`, { recursive: true, force: true });
    }
    let claimed, active, evicted = false;
    const watch = (async () => {
      while (!active) {
        const now = await status().catch(() => undefined);
        const at = performance.now() - started;
        evicted ||= now?.phase === 'EVICTED';
        if (now?.epoch > before.epoch) claimed ??= at;
        if (now?.epoch > before.epoch && now.phase === 'ACTIVE') active = at;
        if (at > 200000) return;
        await sleep(200);
      }
    })();
    const seen = await usable(Date.now() + 200000);
    const total = performance.now() - started;
    await watch;
    reconcile(seen);
    const seconds = (ms) => Math.round(ms / 100) / 10;
    // The plan's limit for a single takeover. The p95 is checked over all runs
    // together, by auto-limits.mjs, and a takeover that was too slow counts there too.
    if (total > EACH_S * 1000) {
      throw Object.assign(new Error(`${kind} takeover was usable after ${(total / 1000).toFixed(1)} s, the limit is ${EACH_S} s`),
        { sample: { kind, evicted, from: old, claimed_s: seconds(claimed), active_s: seconds(active), usable_s: seconds(total) } });
    }
    const after = await status();
    if (after.owner === old) throw new Error('the lost node became active again');
    samples.push({ outcome: 'PASS', kind, evicted, from: old, to: after.owner,
      claimed_s: seconds(claimed), active_s: seconds(active), usable_s: seconds(total) });
    log(`round ${round} ${JSON.stringify(samples.at(-1))}`);

    if (kind === 'unreachable') {
      if (!evicted) throw new Error('the unreachable owner was not evicted');
      await until('the old node to drop its vault', 30, async () => !fs.readdirSync(`${WORK}/node-${old}`).length);
      cutTunnel(old, false);
      log(`round ${round} the unreachable node went back to standby`);
    } else if (kind === 'freeze') {
      // Frozen for longer than two leases, then it wakes up still believing it is active.
      await sleep(Math.max(0, 65000 - (performance.now() - started)));
      const seq = (await status()).head.seq;
      docker('unpause', container(old));
      running[old].kill('SIGCONT');
      let refused = 0, readsRefused = 0;
      for (let i = 0; i < 20; i++) {
        const reply = await fetch(`${gatewayOf(old)}/api/ciphers`, { method: 'POST', body: '{}',
          headers: { 'Content-Type': 'application/json', ...signed(old, before.epoch, 'POST', '/api/ciphers') } }).catch(() => undefined);
        // Lite itself would answer 401 here, so anything but 503 means it was reached.
        if (reply && reply.status !== 503) throw new Error(`the frozen node answered ${reply.status} after waking up`);
        if (reply) refused++;
        // Writes ask the coordinator first, so only a read shows that the node
        // itself knows its lease is over. Lite would answer this one with 200.
        const read = await fetch(`${gatewayOf(old)}/api/config`,
          { headers: signed(old, before.epoch, 'GET', '/api/config') }).catch(() => undefined);
        if (read && read.status !== 503) throw new Error(`the frozen node answered a read with ${read.status} after waking up`);
        if (read) readsRefused++;
        await sleep(100);
      }
      if (!refused || !readsRefused) throw new Error('the frozen node never answered, so nothing shows that it refuses');
      const now = await status();
      if (now.epoch !== after.epoch || now.head.seq !== seq) throw new Error('the frozen node changed the cluster');
      await until('the old node to drop its vault', 30, async () => !fs.readdirSync(`${WORK}/node-${old}`).length);
      log(`round ${round} the frozen node went back to standby`);
    } else {
      startNode(old); // a rebuilt machine joins as a standby
    }
    await sleep(12000); // one standby poll, so every node knows the head
  }

  // A planned stop should not cost a lease.
  const planned = (await status()).owner;
  const started = performance.now();
  running[planned].kill('SIGTERM');
  reconcile(await usable(Date.now() + 120000));
  log(`planned handover usable after ${Math.round((performance.now() - started) / 100) / 10}s`);
  samples.push({ outcome: 'PASS', kind: 'planned', from: planned, to: (await status()).owner, usable_s: Math.round((performance.now() - started) / 100) / 10 });
} catch (error) {
  failure = error;
} finally {
  if (failure) {
    appendFailureSample(samples, failure);
  }
  save(ledgerPath, ledger);
  fs.writeFileSync(outPath, JSON.stringify({ arch: process.arch, items: Object.keys(ledger.acknowledged).length,
    outcome: failure ? 'FAIL' : 'PASS', failure: failure ? String(failure) : undefined, samples }, null, 2) + '\n');
  for (const node of Object.keys(NODES)) {
    running[node]?.kill('SIGKILL');
    try { docker('rm', '-f', '-v', container(node)); } catch {}
  }
}
if (failure) throw failure;
console.log('PASS automatic takeover');
process.exit(0); // the tunnels would keep this process alive
