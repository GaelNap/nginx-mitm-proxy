#!/usr/bin/env node
// A stand-in for nginx.exe in the bridge's tests (node --test): understands -t, -T, -s stop|reload and a plain
// start with the -p / -c pair, writes <prefix>/logs/nginx.pid, and fails -t when the configuration file
// contains the word FAIL_TEST or the environment sets FAKE_NGINX_FAIL. It never binds a port.
import { existsSync, mkdirSync, readFileSync, writeFileSync, unlinkSync, utimesSync } from 'node:fs';
import { join } from 'node:path';

const args = process.argv.slice(2);
const opt = (flag) => { const i = args.indexOf(flag); return i >= 0 ? args[i + 1] : undefined; };
const prefix = opt('-p') ?? '.';
const conf = opt('-c') ?? join(prefix, 'conf', 'nginx.conf');
const pidFile = join(prefix, 'logs', 'nginx.pid');
const confText = existsSync(conf) ? readFileSync(conf, 'utf8') : '';
const bad = !existsSync(conf) || /FAIL_TEST/.test(confText) || process.env.FAKE_NGINX_FAIL;

if (args.includes('-t')) {
  if (bad) { console.error(`nginx: [emerg] ${existsSync(conf) ? 'FAIL_TEST directive in' : 'open() failed for'} ${conf}\nnginx: configuration file ${conf} test failed`); process.exit(1); }
  console.error(`nginx: the configuration file ${conf} syntax is ok\nnginx: configuration file ${conf} test is successful`);
  process.exit(0);
}
if (args.includes('-T')) {
  console.error(`nginx: the configuration file ${conf} syntax is ok\nnginx: configuration file ${conf} test is successful`);
  console.log(`# configuration file ${conf}:\n${confText}`);
  process.exit(0);
}
const signal = opt('-s');
if (signal) {
  if (!existsSync(pidFile)) { console.error(`nginx: [error] open() "${pidFile}" failed (2: No such file or directory)`); process.exit(1); }
  const pid = Number(readFileSync(pidFile, 'utf8'));
  if (signal === 'stop' || signal === 'quit') { try { process.kill(pid, 'SIGTERM'); } catch { /* gone */ } }
  else if (signal === 'reload') { const f = join(prefix, 'logs', 'reloaded'); writeFileSync(f, String(Date.now())); utimesSync(f, new Date(), new Date()); }
  process.exit(0);
}
// start: the master
if (bad) { console.error(`nginx: [emerg] FAIL_TEST`); process.exit(1); }
mkdirSync(join(prefix, 'logs'), { recursive: true });
writeFileSync(pidFile, `${process.pid}\n`);
const bye = () => { try { unlinkSync(pidFile); } catch { /* gone */ } process.exit(0); };
process.on('SIGTERM', bye);
process.on('SIGINT', bye);
if (process.env.FAKE_NGINX_DIE_AFTER_MS) setTimeout(() => { try { unlinkSync(pidFile); } catch { /* gone */ } process.exit(2); }, Number(process.env.FAKE_NGINX_DIE_AFTER_MS));
setInterval(() => undefined, 1000);
