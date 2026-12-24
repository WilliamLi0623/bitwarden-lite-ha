// Runs the Workers in Cloudflare's local simulator until stdin closes or it
// receives a signal. No account, no network, no cost.
//   node lab.mjs --port 8788 --state DIR --secrets FILE [--lease MS] [--ticket MS]
//     [--entry-port 8090 --entry-secrets FILE --origins JSON --cluster NAME]
import { spawn, spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const here = path.dirname(fileURLToPath(import.meta.url));
const { values } = parseArgs({ options: {
  port: { type: 'string' }, state: { type: 'string' }, secrets: { type: 'string' },
  lease: { type: 'string', default: '30000' }, ticket: { type: 'string', default: '60000' },
  'entry-port': { type: 'string' }, 'entry-secrets': { type: 'string' }, origins: { type: 'string' },
  cluster: { type: 'string', default: 'lab' },
} });
const windows = process.platform === 'win32';
const state = path.resolve(values.state);
const children = [];
function run(worker, port, secrets, vars) {
  const child = spawn(process.execPath, [
    path.join(here, 'node_modules/wrangler/bin/wrangler.js'), 'dev', '--local', '--ip', '127.0.0.1',
    '--config', path.join(here, worker, 'wrangler.jsonc'), '--port', port, '--inspector-port', '0',
    '--persist-to', path.join(state, worker), '--env-file', path.resolve(secrets),
    ...Object.entries(vars).flatMap(([name, value]) => ['--var', `${name}:${value}`]),
    '--show-interactive-dev-session=false',
  ], { cwd: here, detached: !windows, stdio: ['ignore', 'inherit', 'inherit'],
    // The two Workers find each other here, apart from any other simulator.
    env: { ...process.env, WRANGLER_REGISTRY_PATH: path.join(state, 'registry'), WRANGLER_SEND_METRICS: 'false', CI: '1' } });
  children.push(child);
  child.on('exit', () => stop(1));
}
// wrangler starts workerd as its own child, so stop the whole group.
function stop(code) {
  for (const child of children) {
    if (windows) spawnSync('taskkill', ['/T', '/F', '/PID', String(child.pid)], { stdio: 'ignore' });
    else try { process.kill(-child.pid, 'SIGKILL'); } catch {}
  }
  process.exit(code);
}
run('coordinator', values.port, values.secrets, { LEASE_MS: values.lease, TICKET_MS: values.ticket });
if (values['entry-port']) {
  run('entry', values['entry-port'], values['entry-secrets'], { ORIGINS: values.origins, CLUSTER_NAME: values.cluster });
}
process.on('SIGTERM', () => stop(0));
process.on('SIGINT', () => stop(0));
if (!process.env.LAB_DETACHED) process.stdin.on('end', () => stop(0)).on('error', () => stop(0)).resume();
