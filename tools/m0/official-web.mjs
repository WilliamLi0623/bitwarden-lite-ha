// Drives the unmodified web vault that ships inside Lite, using real Chrome.
//   node official-web.mjs LEDGER.json SCREENSHOT_DIR
import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';

const { chromium } = createRequire(`${process.env.WORK}/node/`)('playwright-core');
const [ledgerPath, shots] = process.argv.slice(2);
const base = process.env.LAB_HTTPS_URL;
if (new URL(base).hostname !== 'localhost') throw new Error('refusing a server that is not localhost');
const ledger = JSON.parse(fs.readFileSync(ledgerPath, 'utf8'));
fs.mkdirSync(shots, { recursive: true });

const browser = await chromium.launch({ channel: 'chrome' });
const page = await (await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1400, height: 1000 } })).newPage();
page.setDefaultTimeout(20000);
const errors = new Set();
const redact = (text) => text.replace(/\?[^\s'"]*/g, '?...').replace(/[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}/gi, '{id}');
page.on('console', (m) => { if (m.type() === 'error') errors.add(redact(m.text()).slice(0, 200)); });
const refused = new Map();
page.on('response', (r) => {
  if (r.status() < 400) return;
  const line = `${r.status()} ${r.request().method()} ${redact(new URL(r.url()).pathname)}`;
  refused.set(line, (refused.get(line) ?? 0) + 1);
});
let step = 0;
const shot = (name) => page.screenshot({ path: `${shots}/${String(++step).padStart(2, '0')}-${name}.png` });
const button = (name) => page.getByRole('button', { name, exact: false }).first();

try {
  await page.goto(`${base}/#/login`);
  await page.locator('input[type=email]').fill(ledger.email);
  await button('Continue').click();
  await page.locator('input[type=password]').first().fill(ledger.password);
  await shot('login');
  await page.getByRole('button', { name: 'Log in', exact: true }).click();
  // A new account may first be offered the browser extension.
  const later = page.getByText(/add it later|skip to web app/i).first();
  const known = page.getByText('synthetic-0-', { exact: false }).first();
  await later.or(known).first().waitFor();
  if (await later.isVisible()) {
    await shot('extension-offer');
    await later.click();
    const skip = page.getByText(/skip to web app/i).first();
    await skip.or(known).first().waitFor();
    if (await skip.isVisible()) await skip.click();
  }
  await known.waitFor();
  const tour = page.getByRole('dialog').getByRole('button', { name: 'Skip', exact: true });
  await tour.waitFor({ timeout: 5000 }).then(() => tour.click(), () => {}); // only on first use
  await shot('vault');
  console.log('web: signed in, items decrypted');

  const item = { name: `web-${crypto.randomUUID()}`, username: 'web-user', password: crypto.randomBytes(12).toString('hex') };
  await page.getByRole('button', { name: /^(New|Add)$/ }).first().click();
  await shot('new-menu');
  await page.getByRole('menuitem', { name: 'Login' }).first().click();
  const dialog = page.getByRole('dialog');
  await dialog.locator('input[formcontrolname=name]').fill(item.name);
  await dialog.locator('input[formcontrolname=username]').fill(item.username);
  await dialog.locator('input[formcontrolname=password]').fill(item.password);
  await shot('new-item');
  const saved = page.waitForResponse((r) => r.request().method() === 'POST' && new URL(r.url()).pathname === '/api/ciphers');
  await dialog.getByRole('button', { name: 'Save' }).click();
  const reply = await saved;
  if (!reply.ok()) throw new Error(`web save returned ${reply.status()}`);
  ledger.acknowledged[item.name] = crypto.createHash('sha256')
    .update(JSON.stringify([item.name, item.username, item.password])).digest('hex');
  fs.writeFileSync(ledgerPath, JSON.stringify(ledger), { mode: 0o600 });
  await shot('saved');

  // A reload drops in-memory keys, so the vault locks and must unlock again.
  await page.reload();
  await page.locator('input[type=password]').first().fill(ledger.password);
  await button('Unlock').click();
  await page.getByText(item.name).first().waitFor();
  await shot('after-unlock');
  console.log('PASS official web vault');
} catch (error) {
  await shot('failure');
  console.log(`web url ${page.url()}\n${(await page.locator('body').innerText()).slice(0, 1200)}`);
  throw error;
} finally {
  for (const [line, times] of refused) console.log(`web refused: ${times} ${line}`);
  for (const text of errors) console.log(`web console error: ${text}`);
  await browser.close();
}
