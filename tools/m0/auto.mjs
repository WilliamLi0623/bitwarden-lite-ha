// Kills or freezes the active node again and again, and measures how long the
// vault is unusable. Run by auto.sh.
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import { setTimeout as sleep } from 'node:timers/promises';
import { call, digest, encryptItem, load, login, newItem, readItems, save, sync } from './client.mjs';

const [ledgerPath, rounds, outPath] = process.argv.slice(2);
const { WORK, LAB, EDGE, LITE_IMAGE } = process.env;
const NODES = { a: 1, b: 2, c: 3 };
const ledger = load(ledgerPath);
const gatewayOf = (node) => `http://127.0.0.1:${8280 + NODES[node]}`;
const container = (node) => `bwha-lite-${node}`;
const running = {};
const log = (text) => console.log(`auto: ${text}`);

function startNode(node) {
  const out = fs.openSync(`${WORK}/agent-${node}.log`, 'a');
  running[node] = spawn(LAB, ['agent', '-edge', EDGE, '-token', `${WORK}/keys/${node}.token`,
    '-identity', `${WORK}/keys/${node}.key`, '-recipients', `${WORK}/keys/recipients`,
    '-config', `${WORK}/node-${node}`, '-name', container(node), '-image', LITE_IMAGE, '-env-file', `${WORK}/lite.env`,
    '-upstream', `http://127.0.0.1:${8180 + NODES[node]}`, '-listen', `127.0.0.1:${8280 + NODES[node]}`],
  { stdio: ['ignore', out, out] });
}
const docker = (...args) => execFileSync('docker', args, { stdio: 'pipe' });
const token = fs.readFileSync(`${WORK}/keys/router.token`, 'utf8').trim();
const status = async () => (await fetch(`${EDGE}/v1/status`, { headers: { Authorization: `Bearer ${token}` } })).json();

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
  const probe = newItem('probe');
  for (;;) {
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
const router = spawn(LAB, ['route', '-edge', EDGE, '-token', `${WORK}/keys/router.token`, '-listen', '127.0.0.1:8090',
  '-origins', Object.keys(NODES).map((n) => `${n}=${gatewayOf(n)}`).join(',')], { stdio: 'inherit' });
try {
  for (const node of Object.keys(NODES)) startNode(node);
  await until('a first owner', 120, async () => (await status()).phase === 'ACTIVE');
  reconcile(await usable(Date.now() + 60000));
  log('first owner is serving');

  for (let round = 1; round <= Number(rounds); round++) {
    const before = await status();
    const old = before.owner;
    const freeze = round % 2 === 0;
    const session = await login(ledger);
    const { userKey } = await sync(session);
    const last = newItem(`round-${round}`);
    // The last write is acknowledged right before the owner disappears.
    await call('POST', '/api/ciphers', { token: session.token, body: encryptItem(last, userKey) });
    ledger.acknowledged[last.name] = digest(last);

    if (freeze) {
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
    const started = performance.now();
    let claimed, active;
    const watch = (async () => {
      while (!active) {
        const now = await status().catch(() => undefined);
        const at = performance.now() - started;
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
    const after = await status();
    if (after.owner === old) throw new Error('the lost node became active again');
    const seconds = (ms) => Math.round(ms / 100) / 10;
    samples.push({ kind: freeze ? 'freeze' : 'kill', from: old, to: after.owner,
      claimed_s: seconds(claimed), active_s: seconds(active), usable_s: seconds(total) });
    log(`round ${round} ${JSON.stringify(samples.at(-1))}`);

    if (freeze) {
      // Frozen for longer than two leases, then it wakes up still believing it is active.
      await sleep(Math.max(0, 65000 - (performance.now() - started)));
      const seq = (await status()).head.seq;
      docker('unpause', container(old));
      running[old].kill('SIGCONT');
      for (let i = 0; i < 20; i++) {
        const reply = await fetch(`${gatewayOf(old)}/api/ciphers`, { method: 'POST', body: '{}', headers: { 'Content-Type': 'application/json' } }).catch(() => undefined);
        if (reply && reply.status < 500) throw new Error(`the frozen node answered ${reply.status} after waking up`);
        await sleep(100);
      }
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
  samples.push({ kind: 'planned', from: planned, to: (await status()).owner, usable_s: Math.round((performance.now() - started) / 100) / 10 });
} catch (error) {
  failure = error;
} finally {
  save(ledgerPath, ledger);
  fs.writeFileSync(outPath, JSON.stringify({ arch: process.arch, items: Object.keys(ledger.acknowledged).length, samples }, null, 2) + '\n');
  router.kill('SIGKILL');
  for (const node of Object.keys(NODES)) {
    running[node]?.kill('SIGKILL');
    try { docker('rm', '-f', '-v', container(node)); } catch {}
  }
}
if (failure) throw failure;
console.log('PASS automatic takeover');
