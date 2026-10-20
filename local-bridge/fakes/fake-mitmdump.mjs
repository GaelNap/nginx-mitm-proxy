#!/usr/bin/env node
// A stand-in for mitmdump in the bridge's tests: prints the start lines mitmdump prints, keeps running until
// killed, or exits early with an "Address already in use" error when FAKE_MITM_EXIT is set (code 1).
const args = process.argv.slice(2);
const mode = args[args.indexOf('--mode') + 1] ?? '';
console.log(`[fake] Loading script ${args[args.indexOf('-s') + 1] ?? ''}`);
console.log(`[fake] reverse proxy to ${mode.replace(/^reverse:/, '').split('@')[0]} listening at ${mode.split('@')[1] ?? ''}.`);
if (process.env.MITMPROXY_SSLKEYLOGFILE) console.log(`[fake] keylog ${process.env.MITMPROXY_SSLKEYLOGFILE}`);
if (process.env.FAKE_MITM_EXIT) {
  setTimeout(() => { console.error('OSError: [Errno 98] Address already in use'); console.error('Error logged during startup, exiting...'); process.exit(Number(process.env.FAKE_MITM_EXIT)); }, 200);
} else {
  process.on('SIGTERM', () => process.exit(0));
  setInterval(() => undefined, 1000);
}
