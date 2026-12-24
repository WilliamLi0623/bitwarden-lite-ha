// Two-step login across takeovers. Synthetic accounts only.
//   node two-factor.mjs enable|after-takeover|after-recovery LEDGER.json
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { setTimeout as sleep } from 'node:timers/promises';
import { HttpError, call, load, masterKeys, save } from './client.mjs';

const REMEMBER = 5, RECOVERY = 8, AUTHENTICATOR = 0;
export const stepNow = () => Math.floor(Date.now() / 30000);

export function totp(secret, step) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const bits = [...secret.replace(/[\s=]/g, '').toUpperCase()].map((c) => alphabet.indexOf(c).toString(2).padStart(5, '0')).join('');
  const key = Buffer.from(bits.match(/.{8}/g).map((byte) => parseInt(byte, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const mac = crypto.createHmac('sha1', key).update(counter).digest();
  const offset = mac[19] & 15;
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 1e6).padStart(6, '0');
}

// Each code works once, so never hand out the same time step twice.
export async function freshCode(ledger) {
  const { twoFactor } = ledger;
  for (;;) {
    const step = Math.max(stepNow(), (twoFactor.lastStep ?? 0) + 1);
    if (step <= stepNow() + 1) {
      twoFactor.lastStep = step;
      return totp(twoFactor.secret, step);
    }
    await sleep(1000);
  }
}

const token = (ledger, extra = {}) => call('POST', '/identity/connect/token', { form: {
  grant_type: 'password', username: ledger.email, password: masterKeys(ledger.email, ledger.password).hash,
  scope: 'api offline_access', client_id: 'web', deviceType: '9', deviceName: 'm0-lab',
  deviceIdentifier: ledger.twoFactor?.device ?? crypto.randomUUID(), ...extra } });
const second = (provider, value, extra) => ({ twoFactorProvider: provider, twoFactorToken: value, twoFactorRemember: 0, ...extra });

async function refused(what, promise) {
  const error = await promise.then(() => null, (e) => e);
  if (!(error instanceof HttpError) || error.status !== 400) throw new Error(`${what} was not refused: ${error?.message ?? 'it succeeded'}`);
  console.log(`2fa ok: ${what} refused`);
}
async function accepted(what, promise) {
  const session = await promise;
  if (!session.access_token) throw new Error(`${what} gave no session`);
  console.log(`2fa ok: ${what} accepted`);
  return session;
}
const wrong = (ledger) => {
  const valid = [-2, -1, 0, 1, 2].map((d) => totp(ledger.twoFactor.secret, stepNow() + d));
  return ['000000', '111111', '222222', '333333', '444444', '555555'].find((code) => !valid.includes(code));
};
async function enabled(session) {
  const list = await call('GET', '/api/two-factor', { token: session.access_token });
  if (list.object !== 'list') throw new Error('unexpected answer to /api/two-factor');
  return (list.data ?? []).filter((p) => p.enabled).map((p) => p.type); // data is null when none were ever set up
}

async function enable(ledger) {
  const session = await accepted('password alone, before setup', token(ledger));
  const secret = { masterPasswordHash: masterKeys(ledger.email, ledger.password).hash };
  const options = { token: session.access_token };
  const setup = await call('POST', '/api/two-factor/get-authenticator', { ...options, body: secret });
  ledger.twoFactor = { secret: setup.authenticator.key, device: crypto.randomUUID() };
  const turnOn = (code) => call('PUT', '/api/two-factor/authenticator',
    { ...options, body: { key: setup.authenticator.key, token: code, userVerificationToken: setup.userVerificationToken } });
  await refused('setup with a wrong code', turnOn(wrong(ledger)));
  await turnOn(await freshCode(ledger));
  ledger.twoFactor.recovery = (await call('POST', '/api/two-factor/get-recover', { ...options, body: secret })).code;
  if (!ledger.twoFactor.recovery) throw new Error('no recovery code');

  await refused('password alone', token(ledger));
  await refused('a wrong code', token(ledger, second(AUTHENTICATOR, wrong(ledger))));
  // A code from the next time step stays valid long enough to retry after takeover.
  while (stepNow() + 1 <= ledger.twoFactor.lastStep) await sleep(1000);
  const step = stepNow() + 1;
  const code = totp(ledger.twoFactor.secret, step);
  ledger.twoFactor.lastStep = step;
  const trusted = await accepted('a valid code', token(ledger, second(AUTHENTICATOR, code, { twoFactorRemember: 1 })));
  if (!trusted.TwoFactorToken) throw new Error('no remember token');
  ledger.twoFactor.remember = trusted.TwoFactorToken;
  ledger.twoFactor.used = { step, code };
  await refused('the same code again', token(ledger, second(AUTHENTICATOR, code)));
}

async function afterTakeover(ledger, path) {
  const { twoFactor } = ledger;
  if (stepNow() > twoFactor.used.step + 1) throw new Error('INVALID: takeover was too slow to test code reuse');
  await refused('a code already used before the takeover', token(ledger, second(AUTHENTICATOR, twoFactor.used.code)));
  if (stepNow() > twoFactor.used.step + 1) throw new Error('INVALID: the code expired during the check');
  await refused('password alone', token(ledger));
  await refused('a wrong code', token(ledger, second(AUTHENTICATOR, wrong(ledger))));
  await accepted('the remembered device', token(ledger, second(REMEMBER, twoFactor.remember)));
  await refused('the remember token on another device',
    token(ledger, { ...second(REMEMBER, twoFactor.remember), deviceIdentifier: crypto.randomUUID() }));
  const session = await accepted('a new code', token(ledger, second(AUTHENTICATOR, await freshCode(ledger))));
  if (String(await enabled(session)) !== String(AUTHENTICATOR)) throw new Error('authenticator is not listed as enabled');

  if (process.env.BW) {
    const env = { ...process.env, BITWARDENCLI_APPDATA_DIR: `${process.env.WORK}/bw-2fa`, BW_PASSWORD: ledger.password };
    const bw = (...args) => execFileSync(process.env.BW, [...args, '--nointeraction'], { env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
    bw('config', 'server', process.env.LAB_HTTPS_URL);
    env.BW_SESSION = bw('login', ledger.email, '--passwordenv', 'BW_PASSWORD', '--method', '0', '--code', await freshCode(ledger), '--raw');
    bw('sync');
    const items = JSON.parse(bw('list', 'items')).length;
    if (items !== Object.keys(ledger.acknowledged).length) throw new Error(`official CLI lists ${items} items`);
    console.log('2fa ok: official CLI signed in with a code');
  }
  save(path, ledger);
  // Using the recovery code turns two-step login off.
  await refused('a wrong recovery code', token(ledger, second(RECOVERY, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')));
  await accepted('the recovery code', token(ledger, second(RECOVERY, twoFactor.recovery)));
}

async function afterRecovery(ledger) {
  const session = await accepted('password alone, after recovery', token(ledger));
  const left = await enabled(session);
  if (left.length) throw new Error(`still enabled: ${left}`);
  const { code } = await call('POST', '/api/two-factor/get-recover', { token: session.access_token,
    body: { masterPasswordHash: masterKeys(ledger.email, ledger.password).hash } });
  if (code === ledger.twoFactor.recovery) throw new Error('a used recovery code is valid again');
  console.log('2fa ok: the used recovery code stayed used');
  ledger.twoFactor = null;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const [phase, path] = process.argv.slice(2);
  const ledger = load(path);
  await { enable, 'after-takeover': afterTakeover, 'after-recovery': afterRecovery }[phase](ledger, path);
  save(path, ledger);
  console.log(`PASS two-step login ${phase}`);
}
