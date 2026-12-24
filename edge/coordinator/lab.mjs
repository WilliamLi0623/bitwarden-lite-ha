// Runs the coordinator in Cloudflare's local simulator until stdin closes or it
// receives a signal. No account, no network, no cost.
//   node lab.mjs --port 8788 --state DIR --tokens FILE [--lease MS] [--ticket MS]
import { spawn, spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const here = path.dirname(fileURLToPath(import.meta.url));
const { values } = parseArgs({ options: {
  port: { type: 'string' }, state: { type: 'string' }, tokens: { type: 'string' },
  lease: { type: 'string', default: '30000' }, ticket: { type: 'string', default: '60000' },
} });
const windows = process.platform === 'win32';
const child = spawn(process.execPath, [
  path.join(here, 'node_modules/wrangler/bin/wrangler.js'), 'dev', '--local', '--ip', '127.0.0.1',
  '--port', values.port, '--inspector-port', '0', '--persist-to', path.resolve(values.state),
  '--env-file', path.resolve(values.tokens), '--var', `LEASE_MS:${values.lease}`, '--var', `TICKET_MS:${values.ticket}`,
  '--show-interactive-dev-session=false',
], { cwd: here, detached: !windows, stdio: ['ignore', 'inherit', 'inherit'],
  env: { ...process.env, WRANGLER_SEND_METRICS: 'false', CI: '1' } });
// wrangler starts workerd as its own child, so stop the whole group.
const stop = () => {
  if (windows) spawnSync('taskkill', ['/T', '/F', '/PID', String(child.pid)], { stdio: 'ignore' });
  else try { process.kill(-child.pid, 'SIGKILL'); } catch {}
  process.exit(0);
};
child.on('exit', (code) => process.exit(code ?? 1));
process.on('SIGTERM', stop);
process.on('SIGINT', stop);
if (!process.env.LAB_DETACHED) process.stdin.on('end', stop).on('error', stop).resume();
