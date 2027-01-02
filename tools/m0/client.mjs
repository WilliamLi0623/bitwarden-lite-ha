// M0 lab client. Synthetic data only: it registers a throwaway account and
// refuses any server that is not on localhost.
//
//   node client.mjs seed      LEDGER.json          register, write items, record what was acknowledged
//   node client.mjs verify    LEDGER.json          fresh login, full sync, decrypt and compare everything
//   node client.mjs verify    LEDGER.json present|absent   same, and check what became of UNKNOWN attempts
//   node client.mjs verify-fails LEDGER.json       succeed only if that login is refused
//   node client.mjs attempt   LEDGER.json ACK|UNKNOWN      create one item and require this outcome
//   node client.mjs crud      LEDGER.json          update, delete and restore items; check denied routes
//   node client.mjs bench     LEDGER.json OUT.json time 100 item creations
//   node client.mjs probe     LEDGER.json VAULT.db OUT.json   which tables each request writes; snapshot cost
import crypto from 'node:crypto';
import fs from 'node:fs';
import { DatabaseSync, backup } from 'node:sqlite';
import { gzipSync } from 'node:zlib';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

const BASE = process.env.LITE_URL ?? 'http://localhost:8080';
if (!['localhost', '127.0.0.1'].includes(new URL(BASE).hostname)) {
  throw new Error('refusing to run against anything but localhost');
}
const ITEMS = Number(process.env.ITEMS ?? 2000);
const ITERATIONS = 600000;
const b64 = (buffer) => Buffer.from(buffer).toString('base64');
const sha256 = (text) => crypto.createHash('sha256').update(text).digest('hex');

// --- Bitwarden client-side crypto (PBKDF2, AES-256-CBC + HMAC-SHA256) ---

function masterKeys(email, password) {
  const key = crypto.pbkdf2Sync(password, email.trim().toLowerCase(), ITERATIONS, 32, 'sha256');
  const expand = (info) => crypto.createHmac('sha256', key).update(info).update(Buffer.from([1])).digest();
  return {
    hash: b64(crypto.pbkdf2Sync(key, password, 1, 32, 'sha256')),
    wrap: Buffer.concat([expand('enc'), expand('mac')]),
  };
}

function encrypt(plain, key) {
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv('aes-256-cbc', key.subarray(0, 32), iv);
  const data = Buffer.concat([cipher.update(plain), cipher.final()]);
  const mac = crypto.createHmac('sha256', key.subarray(32)).update(iv).update(data).digest();
  return `2.${b64(iv)}|${b64(data)}|${b64(mac)}`;
}

function decrypt(value, key) {
  if (!value.startsWith('2.')) throw new Error(`unsupported encryption type ${value.split('.')[0]}`);
  const [iv, data, mac] = value.slice(2).split('|').map((part) => Buffer.from(part, 'base64'));
  const expected = crypto.createHmac('sha256', key.subarray(32)).update(iv).update(data).digest();
  if (!crypto.timingSafeEqual(mac, expected)) throw new Error('MAC mismatch');
  const decipher = crypto.createDecipheriv('aes-256-cbc', key.subarray(0, 32), iv);
  return Buffer.concat([decipher.update(data), decipher.final()]);
}

// --- HTTP ---

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

async function call(method, path, { body, form, token } = {}) {
  const response = await fetch(BASE + path, {
    method,
    headers: {
      'Bitwarden-Client-Name': 'web',
      'Bitwarden-Client-Version': '2026.11.0',
      'Device-Type': '9',
      ...(body !== undefined && { 'Content-Type': 'application/json' }),
      ...(token && { Authorization: `Bearer ${token}` }),
    },
    body: form ? new URLSearchParams(form) : body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await response.text();
  if (!response.ok) {
    throw new HttpError(response.status, `${method} ${path}: ${response.status} ${text.slice(0, 500)}`);
  }
  try { return JSON.parse(text); } catch { return text; }
}

async function login(ledger) {
  const { hash, wrap } = masterKeys(ledger.email, ledger.password);
  const session = await call('POST', '/identity/connect/token', {
    form: {
      grant_type: 'password', username: ledger.email, password: hash,
      scope: 'api offline_access', client_id: 'web',
      deviceType: '9', deviceIdentifier: crypto.randomUUID(), deviceName: 'm0-lab',
    },
  });
  return { token: session.access_token, refresh: session.refresh_token, wrap };
}

async function sync(session) {
  const data = await call('GET', '/api/sync?excludeDomains=true', { token: session.token });
  return { userKey: decrypt(data.profile.key, session.wrap), ciphers: data.ciphers };
}

function itemRequest(item, key) {
  const field = (value) => encrypt(value, key);
  return {
    type: 1, name: field(item.name), notes: null, favorite: false, reprompt: 0,
    login: { username: field(item.username), password: field(item.password), uris: [], totp: null },
  };
}

function newItem(i) {
  return { name: `synthetic-${i}-${crypto.randomUUID()}`, username: `user-${i}`,
    password: crypto.randomBytes(18).toString('base64') };
}

const digest = (item) => sha256(JSON.stringify([item.name, item.username, item.password]));

// --- Commands ---

async function seed(path) {
  const ledger = {
    email: `m0-${crypto.randomUUID()}@example.com`,
    password: crypto.randomBytes(24).toString('base64'),
    acknowledged: {},
  };
  const { hash, wrap } = masterKeys(ledger.email, ledger.password);
  const userKey = crypto.randomBytes(64);
  const pair = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'der' },
    privateKeyEncoding: { type: 'pkcs8', format: 'der' },
  });
  const verification = await call('POST', '/identity/accounts/register/send-verification-email',
    { body: { email: ledger.email, name: 'M0 Lab', receiveMarketingEmails: false } });
  if (typeof verification !== 'string' || !verification) throw new Error('no registration token returned');
  await call('POST', '/identity/accounts/register/finish', {
    body: {
      email: ledger.email, emailVerificationToken: verification,
      masterPasswordHash: hash, masterPasswordHint: null,
      userSymmetricKey: encrypt(userKey, wrap),
      userAsymmetricKeys: { publicKey: b64(pair.publicKey), encryptedPrivateKey: encrypt(pair.privateKey, userKey) },
      kdf: 0, kdfIterations: ITERATIONS,
    },
  });

  const session = await login(ledger);
  const { userKey: fetched } = await sync(session);
  if (!fetched.equals(userKey)) throw new Error('server returned a different user key');

  const bulk = Array.from({ length: ITEMS }, (_, i) => newItem(i));
  await call('POST', '/api/ciphers/import', {
    token: session.token,
    body: { folders: [], folderRelationships: [], ciphers: bulk.map((item) => itemRequest(item, userKey)) },
  });
  const single = newItem('acked');
  await call('POST', '/api/ciphers', { token: session.token, body: itemRequest(single, userKey) });
  for (const item of [...bulk, single]) ledger.acknowledged[item.name] = digest(item);
  fs.writeFileSync(path, JSON.stringify(ledger), { mode: 0o600 });
  console.log(`seeded ${Object.keys(ledger.acknowledged).length} acknowledged items`);
}

async function readItems(session) {
  const { userKey, ciphers } = await sync(session);
  const read = {};
  for (const cipher of ciphers) {
    // Sync may include tombstones; exclude them so a failed restore appears as
    // a missing acknowledged item instead of a valid read.
    if (cipher.deletedDate) continue;
    // Official clients give each item its own key, wrapped by the user key.
    const key = cipher.key ? decrypt(cipher.key, userKey) : userKey;
    const text = (value) => decrypt(value, key).toString('utf8');
    const source = cipher.login ?? JSON.parse(cipher.data);
    const item = { name: text(cipher.name), username: text(source.username), password: text(source.password) };
    if (Object.hasOwn(read, item.name)) throw new Error(`duplicate cipher name: ${item.name}`);
    read[item.name] = digest(item);
  }
  return read;
}

async function verify(path, unknown) {
  const ledger = JSON.parse(fs.readFileSync(path, 'utf8'));
  const read = await readItems(await login(ledger));
  if (unknown === 'present') Object.assign(ledger.acknowledged, ledger.unknown);
  const expected = Object.entries(ledger.acknowledged);
  const wrong = expected.filter(([name, value]) => read[name] !== value).length;
  const extra = Object.keys(read).length - (expected.length - wrong);
  if (wrong || extra || !expected.length) throw new Error(`${wrong} missing or wrong, ${extra} unexpected`);
  console.log(`decrypted and matched ${expected.length} items`);
}

const load = (path) => JSON.parse(fs.readFileSync(path, 'utf8'));

// Written durably, because the ledger is the evidence of what was acknowledged.
function save(path, ledger) {
  const file = fs.openSync(`${path}.tmp`, 'w', 0o600);
  fs.writeSync(file, JSON.stringify(ledger));
  fs.fsyncSync(file);
  fs.closeSync(file);
  fs.renameSync(`${path}.tmp`, path);
}

async function attempt(path, want) {
  const ledger = load(path);
  // The access token was saved before the fault, so this is the first write.
  const userKey = Buffer.from(ledger.session.userKey, 'base64');
  const item = newItem('attempt');
  let outcome;
  try {
    const created = await call('POST', '/api/ciphers', { token: ledger.session.token, body: itemRequest(item, userKey) });
    if (!created.id) throw new Error('success without an item');
    outcome = 'ACK';
  } catch (error) {
    if (error instanceof HttpError && error.status < 500) throw error;
    outcome = 'UNKNOWN';
  }
  if (outcome === 'ACK') ledger.acknowledged[item.name] = digest(item);
  else ledger.unknown = { ...ledger.unknown, [item.name]: digest(item) };
  save(path, ledger);
  console.log(`attempt outcome ${outcome}`);
  if (outcome !== want) throw new Error(`expected ${want}`);
}

async function crud(path) {
  const ledger = load(path);
  const session = await login(ledger);
  const { userKey } = await sync(session);
  const { token } = session;
  const create = (item) => call('POST', '/api/ciphers', { token, body: itemRequest(item, userKey) });

  const kept = newItem('updated');
  const created = await create(kept);
  kept.password = 'changed';
  const updated = await call('PUT', `/api/ciphers/${created.id}`,
    { token, body: { ...itemRequest(kept, userKey), lastKnownRevisionDate: created.revisionDate } });
  await call('PUT', `/api/ciphers/${updated.id}/delete`, { token });
  await call('PUT', `/api/ciphers/${updated.id}/restore`, { token });
  ledger.acknowledged[kept.name] = digest(kept);

  const gone = await create(newItem('deleted')); // must stay deleted after recovery
  await call('DELETE', `/api/ciphers/${gone.id}`, { token });

  const parallel = Array.from({ length: 10 }, (_, i) => newItem(`parallel-${i}`));
  await Promise.all(parallel.map(create));
  for (const item of parallel) ledger.acknowledged[item.name] = digest(item);

  const renewed = await call('POST', '/identity/connect/token',
    { form: { grant_type: 'refresh_token', client_id: 'web', refresh_token: session.refresh } });
  for (const [method, url] of [['POST', '/api/ciphers/purge'], ['GET', '/admin'], ['POST', '/api/accounts/password/unknown']]) {
    const refused = await call(method, url, { token: renewed.access_token }).then(() => null, (error) => error.message);
    if (!refused?.includes('not enabled')) throw new Error(`${method} ${url} was not denied by the gateway`);
  }
  ledger.session = { token: renewed.access_token, userKey: b64(userKey) };
  save(path, ledger);
  console.log('crud acknowledged');
}

async function bench(path, outPath) {
  const ledger = load(path);
  const session = await login(ledger);
  const { userKey } = await sync(session);
  const times = [];
  for (let i = 0; i < 100; i++) {
    const item = newItem(`bench-${i}`);
    const body = itemRequest(item, userKey);
    const started = performance.now();
    await call('POST', '/api/ciphers', { token: session.token, body });
    times.push(performance.now() - started);
    ledger.acknowledged[item.name] = digest(item);
  }
  save(path, ledger);
  times.sort((a, b) => a - b);
  const rank = (q) => Math.round(times[Math.ceil(q * times.length) - 1]);
  const report = { samples: times.length, items_at_end: Object.keys(ledger.acknowledged).length,
    p50_ms: rank(0.5), p95_ms: rank(0.95), max_ms: Math.round(times.at(-1)) };
  fs.writeFileSync(outPath, JSON.stringify(report, null, 2) + '\n');
  console.log(`bench ${JSON.stringify(report)}`);
}

async function verifyFails(path) {
  const ledger = JSON.parse(fs.readFileSync(path, 'utf8'));
  for (let attempt = 1; ; attempt++) {
    try {
      await login(ledger);
    } catch (error) {
      if (!(error instanceof HttpError)) throw error;
      // From the proxy in front of Lite, so nothing was refused yet.
      if ([502, 503, 504].includes(error.status)) {
        if (attempt === 15) throw error;
        await sleep(2000);
        continue;
      }
      console.log(`login refused as expected with HTTP ${error.status}`);
      return;
    }
    throw new Error('login succeeded without the original key ring');
  }
}

function tableHashes(db) {
  const tables = db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").all();
  return Object.fromEntries(tables.map(({ name }) => {
    const rows = db.prepare(`SELECT * FROM "${name.replaceAll('"', '""')}"`).all();
    return [name, sha256(JSON.stringify(rows.map((row) => JSON.stringify(row)).sort()))];
  }));
}

async function probe(path, dbPath, outPath) {
  const ledger = JSON.parse(fs.readFileSync(path, 'utf8'));
  const db = new DatabaseSync(dbPath, { readOnly: true });
  const operations = [];
  async function observe(name, action) {
    const before = tableHashes(db);
    const started = performance.now();
    const result = await action();
    const ms = Math.round(performance.now() - started);
    const atResponse = tableHashes(db);
    await sleep(2000); // catch writes that land after the response
    const later = tableHashes(db);
    const changed = (a, b) => Object.keys(b).filter((table) => a[table] !== b[table]);
    operations.push({ name, ms, tables_written: changed(before, atResponse), tables_written_after_response: changed(atResponse, later) });
    return result;
  }

  await sleep(5000);
  await observe('idle 30s', () => sleep(30000));
  await observe('POST /identity/accounts/prelogin/password',
    () => call('POST', '/identity/accounts/prelogin/password', { body: { email: ledger.email } }));
  const session = await observe('login, new device', () => login(ledger));
  const { userKey } = await observe('GET /api/sync', () => sync(session));
  await observe('GET /api/accounts/revision-date', () => call('GET', '/api/accounts/revision-date', { token: session.token }));
  await observe('GET /api/config', () => call('GET', '/api/config', { token: session.token }));
  const renewed = await observe('token refresh', () => call('POST', '/identity/connect/token',
    { form: { grant_type: 'refresh_token', client_id: 'web', refresh_token: session.refresh } }));
  const token = renewed.access_token;
  const item = newItem('probe');
  const created = await observe('create item', () => call('POST', '/api/ciphers', { token, body: itemRequest(item, userKey) }));
  await observe('update item', () => call('PUT', `/api/ciphers/${created.id}`,
    { token, body: { ...itemRequest({ ...item, password: 'changed' }, userKey), lastKnownRevisionDate: created.revisionDate } }));
  await observe('soft delete item', () => call('PUT', `/api/ciphers/${created.id}/delete`, { token }));
  await observe('restore item', () => call('PUT', `/api/ciphers/${created.id}/restore`, { token }));
  await observe('permanently delete item', () => call('DELETE', `/api/ciphers/${created.id}`, { token }));

  const snapshots = [];
  let raw = 0, gzipped = 0;
  for (let i = 0; i < 20; i++) {
    const target = `${outPath}.snapshot`;
    const started = performance.now();
    await backup(db, target);
    const copied = performance.now();
    const bytes = fs.readFileSync(target);
    const packed = gzipSync(bytes);
    snapshots.push({ backup_ms: copied - started, gzip_ms: performance.now() - copied });
    raw = bytes.length; gzipped = packed.length;
    fs.rmSync(target);
  }
  const p95 = (field) => Math.round(snapshots.map((s) => s[field]).sort((a, b) => a - b)[Math.ceil(0.95 * snapshots.length) - 1]);
  const report = {
    arch: process.arch, items: Object.keys(ledger.acknowledged).length,
    journal_mode: db.prepare('PRAGMA journal_mode').get().journal_mode,
    operations,
    snapshot: { samples: snapshots.length, raw_bytes: raw, gzip_bytes: gzipped, backup_ms_p95: p95('backup_ms'), gzip_ms_p95: p95('gzip_ms') },
  };
  fs.writeFileSync(outPath, JSON.stringify(report, null, 2) + '\n');
  console.log(JSON.stringify(report, null, 2));
}

export { HttpError, call, digest, itemRequest as encryptItem, load, login, masterKeys, newItem, readItems, save, sync };

if (process.argv[1] === fileURLToPath(import.meta.url)) {
const [command, ...args] = process.argv.slice(2);
const commands = { seed, verify, 'verify-fails': verifyFails, probe, attempt, crud, bench };
if (!commands[command]) throw new Error(`unknown command ${command}`);
await commands[command](...args);
}
