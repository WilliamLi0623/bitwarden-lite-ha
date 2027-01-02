// Turns two-step login on in the official web vault, then signs in with a code.
//   node two-factor-web.mjs enable|login LEDGER.json SCREENSHOT_DIR
import fs from 'node:fs';
import { createRequire } from 'node:module';
import { load, save } from './client.mjs';
import { freshCode } from './two-factor.mjs';

const { chromium } = createRequire(`${process.env.WORK}/node/`)('playwright-core');
const [phase, path, shots] = process.argv.slice(2);
const base = process.env.LAB_HTTPS_URL;
if (new URL(base).hostname !== 'localhost') throw new Error('refusing a server that is not localhost');
const ledger = load(path);
fs.mkdirSync(shots, { recursive: true });
const browser = await chromium.launch({ channel: 'chrome' });
const page = await (await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1400, height: 1000 } })).newPage();
page.setDefaultTimeout(20000);
page.on('response', (r) => { if (r.status() >= 400) console.log(`web refused: ${r.status()} ${r.request().method()} ${new URL(r.url()).pathname}`); });
let step = 0;
// Never capture the setup key: screenshots are uploaded.
const shot = (name) => page.screenshot({ path: `${shots}/${phase}-${++step}-${name}.png` });

let secretShown = false; // from then on a screenshot could hold the setup key
try {
  await page.goto(`${base}/#/login`);
  await page.locator('input[type=email]').fill(ledger.email);
  await page.getByRole('button', { name: 'Continue' }).click();
  await page.locator('input[type=password]').first().fill(ledger.password);
  await page.getByRole('button', { name: 'Log in', exact: true }).click();
  if (phase === 'login') {
    const code = page.getByRole('textbox', { name: /verification code/i });
    await code.waitFor();
    await shot('code');
    await code.fill(await freshCode(ledger));
    await page.getByRole('button', { name: 'Continue logging in' }).click();
  }
  const later = page.getByText(/add it later|skip to web app/i).first();
  const vault = page.getByText('synthetic-0-').first();
  await later.or(vault).first().waitFor();
  if (phase === 'enable') {
    await page.goto(`${base}/#/settings/security/two-factor`);
    const row = page.locator('bit-item, li, tr').filter({ hasText: 'Authenticator app' }).first();
    await shot('settings');
    await row.getByRole('button', { name: 'Manage' }).click();
    secretShown = true;
    const dialog = page.getByRole('dialog');
    await dialog.locator('input[type=password]').fill(ledger.password);
    await dialog.getByRole('button', { name: 'Continue' }).click();
    const key = dialog.getByText(/^\s*[A-Z2-7]{4}( ?[A-Z2-7]{4}){7}\s*$/i).first();
    ledger.twoFactor = { secret: await key.innerText() };
    await dialog.getByRole('textbox').last().fill(await freshCode(ledger));
    const saved = page.waitForResponse((r) => new URL(r.url()).pathname === '/api/two-factor/authenticator');
    await dialog.getByRole('button', { name: /turn on/i }).click();
    if (!(await saved).ok()) throw new Error('turning on two-step login failed');
  }
  save(path, ledger);
  console.log(`PASS official web two-step ${phase}`);
} catch (error) {
  if (!secretShown) await shot('failure');
  const text = (await page.locator('body').innerText()).replace(/[A-Z2-7 ]{32,}/gi, '...');
  console.log(`web url ${page.url()}\n${text.slice(0, 1500)}`);
  throw error;
} finally {
  await browser.close();
}
