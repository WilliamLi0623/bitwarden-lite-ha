// Drives the unmodified official Bitwarden CLI against a lab server.
//   node official-cli.mjs full|resume|slow LEDGER.json
import crypto from 'node:crypto';
import fs from 'node:fs';
import { execFileSync } from 'node:child_process';

const [phase, ledgerPath] = process.argv.slice(2);
const server = process.env.LAB_HTTPS_URL;
if (new URL(server).hostname !== 'localhost') throw new Error('refusing a server that is not localhost');
const ledger = JSON.parse(fs.readFileSync(ledgerPath, 'utf8'));
const home = `${process.env.WORK}/bw-main`;
const digest = (i) => crypto.createHash('sha256').update(JSON.stringify([i.name, i.username, i.password])).digest('hex');

function bw(args, { dir = home, session = ledger.cliSession, input } = {}) {
  fs.mkdirSync(dir, { recursive: true });
  const started = performance.now();
  try {
    const out = execFileSync(process.env.BW ?? 'bw', [...args, '--nointeraction'], {
      env: { ...process.env, BITWARDENCLI_APPDATA_DIR: dir, BW_PASSWORD: ledger.password, ...(session && { BW_SESSION: session }) },
      input: input ?? '', encoding: 'utf8', maxBuffer: 1 << 28, stdio: ['pipe', 'pipe', 'pipe'],
    }).trim();
    console.log(`cli ${phase}: ${args[0]} ${['item', 'items'].includes(args[1]) ? args[1] : ''} ok ${Math.round(performance.now() - started)}ms`);
    return out;
  } catch (error) {
    throw new Error(`bw ${args[0]} failed (${error.status}): ${String(error.stderr).slice(0, 600)}`);
  }
}

const encode = (item) => Buffer.from(JSON.stringify(item)).toString('base64');
function record(item) {
  ledger.acknowledged[item.name] = digest({ name: item.name, username: item.login.username, password: item.login.password });
}
function create(label) {
  const item = JSON.parse(bw(['create', 'item'], { input: encode({
    type: 1, name: `cli-${label}-${crypto.randomUUID()}`, notes: null, favorite: false, fields: [], reprompt: 0,
    login: { uris: [], username: `user-${label}`, password: crypto.randomBytes(12).toString('hex'), totp: null },
  }) }));
  if (!item.id) throw new Error('no item id');
  record(item);
  return item;
}
function count(options) {
  const items = JSON.parse(bw(['list', 'items'], options));
  const want = Object.keys(ledger.acknowledged).length;
  if (items.length !== want) throw new Error(`CLI lists ${items.length} items, expected ${want}`);
}
// The folder, its new name, the item's place in it and its favorite mark.
function organized(options) {
  const folders = JSON.parse(bw(['list', 'folders'], options)).filter((f) => f.id);
  if (folders.length !== 1 || folders[0].id !== ledger.organized.folder || folders[0].name !== 'cli-renamed') {
    throw new Error(`unexpected folders: ${folders.map((f) => f.name)}`);
  }
  const item = JSON.parse(bw(['get', 'item', ledger.organized.item], options));
  if (item.folderId !== ledger.organized.folder || item.favorite !== true) throw new Error('item lost its folder or favorite mark');
  console.log('cli: folder and favorite are intact');
}
function freshLogin(dir) {
  bw(['config', 'server', server], { dir, session: '' });
  return bw(['login', ledger.email, '--passwordenv', 'BW_PASSWORD', '--raw'], { dir, session: '' });
}

if (phase === 'full') {
  ledger.cliSession = freshLogin(home);
  bw(['sync']);
  count();
  const item = create('edited');
  item.login.password = 'edited';
  bw(['edit', 'item', item.id], { input: encode(item) });
  record(item);
  bw(['delete', 'item', item.id]);
  bw(['restore', 'item', item.id]);
  const gone = create('deleted');
  bw(['delete', 'item', gone.id, '--permanent']);
  delete ledger.acknowledged[gone.name];

  const folder = (name) => ({ input: encode({ name }) });
  const made = JSON.parse(bw(['create', 'folder'], folder('cli-first-name')));
  bw(['edit', 'folder', made.id], folder('cli-renamed'));
  const spare = JSON.parse(bw(['create', 'folder'], folder('cli-removed')));
  bw(['delete', 'folder', spare.id]);
  // Lite refuses edits based on an old revision, so start from the current item.
  bw(['sync', '--force']);
  const current = JSON.parse(bw(['get', 'item', item.id]));
  Object.assign(current, { folderId: made.id, favorite: true });
  current.login.uris = [{ match: null, uri: 'https://bitwarden.com' }]; // the web vault asks for its icon
  bw(['edit', 'item', item.id], { input: encode(current) });
  ledger.organized = { item: item.id, folder: made.id };
  organized();
  bw(['sync', '--force']);
  count();
} else if (phase === 'resume') {
  bw(['sync', '--force']); // same session as before the takeover
  count();
  create('after-takeover');
  const dir = `${process.env.WORK}/bw-fresh`;
  const session = freshLogin(dir);
  bw(['sync'], { dir, session });
  count({ dir, session });
  organized({ dir, session });
} else if (phase === 'slow') {
  create('slow');
  bw(['sync', '--force']);
  count();
} else throw new Error(`unknown phase ${phase}`);

fs.writeFileSync(ledgerPath, JSON.stringify(ledger), { mode: 0o600 });
console.log(`PASS official CLI ${phase}`);
