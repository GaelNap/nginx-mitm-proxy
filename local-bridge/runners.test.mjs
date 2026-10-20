// node --test local-bridge/*.test.mjs — the runners and the lab control (PLAN.md §4.1, §4.2, §4.3) against the
// fake executables of local-bridge/fakes/: nginx -t output on failure, start / pid file / stop / reload, the
// mitmdump exit with "Address already in use" and the back-off restarts, the port hint sentences, and
// POST /start, /stop, /nginx/*, /mitm/* on a spawned bridge.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync, mkdirSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { NginxRunner } from './nginx-runner.mjs';
import { MitmRunner, mitmArgs } from './mitm-runner.mjs';
import { portHints } from './ports.mjs';
import { setIniValue } from './ini.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const FAKE_NGINX = join(here, 'fakes', 'fake-nginx.mjs');
const FAKE_MITM = join(here, 'fakes', 'fake-mitmdump.mjs');
const tmp = mkdtempSync(join(tmpdir(), 'esipa-runners-'));
after(() => rmSync(tmp, { recursive: true, force: true }));

function prefixDir(name) {
  const prefix = join(tmp, name);
  mkdirSync(join(prefix, 'logs'), { recursive: true });
  mkdirSync(join(prefix, 'conf'), { recursive: true });
  return prefix;
}

test('nginx runner: -t ok, start writes the pid file and the state follows it, reload, stop', async () => {
  const prefix = prefixDir('nx1');
  const conf = join(prefix, 'conf', 'nginx.conf');
  writeFileSync(conf, 'events {}\n');
  const log = [];
  const r = new NginxRunner({ exe: process.execPath, argsPrefix: [FAKE_NGINX], prefix, conf, log: (l) => log.push(l) });
  const t = r.test();
  assert.equal(t.ok, true);
  assert.match(t.output, /test is successful/);
  const started = await r.start(['127.0.0.1:443']);
  assert.equal(started.ok, true, started.output);
  assert.equal(r.state, 'running');
  assert.ok(r.pid > 0);
  assert.equal(Number(readFileSync(join(prefix, 'logs', 'nginx.pid'), 'utf8')), r.pid);
  assert.deepEqual(r.snapshot().listen, ['127.0.0.1:443']);
  const rl = r.reload();
  assert.equal(rl.ok, true);
  assert.ok(existsSync(join(prefix, 'logs', 'reloaded')));
  const eff = r.effective();
  assert.match(eff.output, /events \{\}/);
  const stopped = await r.stop();
  assert.equal(stopped.ok, true);
  assert.equal(r.state, 'off');
  assert.equal(r.masterPid(), null);
  assert.ok(log.some((l) => /nginx started \(master pid/.test(l)));
});

test('nginx runner: a failing -t stops the start and keeps its output; a master that dies turns the state red', async () => {
  const prefix = prefixDir('nx2');
  const conf = join(prefix, 'conf', 'nginx.conf');
  writeFileSync(conf, 'FAIL_TEST\n');
  const r = new NginxRunner({ exe: process.execPath, argsPrefix: [FAKE_NGINX], prefix, conf });
  const started = await r.start();
  assert.equal(started.ok, false);
  assert.match(started.output, /\[emerg\] FAIL_TEST directive in/);
  assert.equal(r.state, 'failed');
  writeFileSync(conf, 'events {}\n');
  process.env.FAKE_NGINX_DIE_AFTER_MS = '400';
  try {
    const ok = await r.start();
    assert.equal(ok.ok, true);
    await new Promise((res) => setTimeout(res, 1800));
    assert.equal(r.state, 'failed');
    assert.match(r.error, /is gone|exited with code 2/);
  } finally {
    delete process.env.FAKE_NGINX_DIE_AFTER_MS;
    await r.stop();
  }
});

test('mitm runner: the A.2 arguments, start with the key log in the session folder, stop', async () => {
  const args = mitmArgs({ upstream: 'https://192.168.1.20:443', listen: '127.0.0.1:8080', sni: 'eim.test.example', sessionDir: 'C:/esipa-lab/sessions/x', bridgeUrl: 'http://127.0.0.1:8734/ingest', trustedCa: 'C:/pki/ci-root.pem', tcpTimeoutS: 600, addon: 'C:/repo/local-bridge/esipa_tap.py' });
  assert.deepEqual(args.slice(0, 2), ['--mode', 'reverse:https://192.168.1.20:443@127.0.0.1:8080']);
  for (const kv of ['keep_host_header=true', 'esipa_sni=eim.test.example', 'esipa_dir=C:/esipa-lab/sessions/x', 'esipa_bridge=http://127.0.0.1:8734/ingest', 'ssl_verify_upstream_trusted_ca=C:/pki/ci-root.pem', 'upstream_cert=false', 'http2=false', 'connection_strategy=lazy', 'body_size_limit=8m', 'tcp_timeout=600', 'flow_detail=1']) assert.ok(args.includes(kv), kv);
  assert.ok(args.includes('-s') && args.includes('C:/repo/local-bridge/esipa_tap.py'));
  assert.ok(args.some((a) => a.startsWith('+') && a.endsWith('flows.mitm')));
  const session = join(tmp, 'sess1');
  mkdirSync(session);
  const log = [];
  const m = new MitmRunner({ exe: process.execPath, argsPrefix: [FAKE_MITM], log: (l) => log.push(l), backoffMs: [100, 100, 100] });
  const r = await m.start({ args, sessionDir: session, keylog: true });
  assert.equal(r.ok, true, r.output);
  assert.equal(m.state, 'running');
  assert.ok(log.some((l) => /keylog .*sslkeys\.log/.test(l)), 'MITMPROXY_SSLKEYLOGFILE set in the session folder');
  assert.ok(existsSync(join(session, 'mitmdump.log')), 'console lines appended to mitmdump.log');
  const s = await m.stop();
  assert.equal(s.ok, true);
  assert.equal(m.state, 'off');
  assert.ok(log.some((l) => /mitmdump stopped/.test(l)));
});

test('mitm runner: an exit with "Address already in use" is named, restarted 3 times with back-off, then given up', async () => {
  const session = join(tmp, 'sess2');
  mkdirSync(session);
  const log = [];
  process.env.FAKE_MITM_EXIT = '1';
  try {
    const m = new MitmRunner({ exe: process.execPath, argsPrefix: [FAKE_MITM], log: (l) => log.push(l), backoffMs: [50, 50, 50] });
    const r = await m.start({ args: mitmArgs({ upstream: 'https://x:443', listen: '127.0.0.1:8080', sni: 'x', sessionDir: session, bridgeUrl: '', trustedCa: 'ca', addon: 'a.py' }), sessionDir: session });
    assert.equal(r.ok, false);
    assert.match(r.output, /mitmdump exited \(code 1\) — `Address already in use` on 127\.0\.0\.1:8080: another mitmdump or a dev server holds 8080/);
    await new Promise((res) => setTimeout(res, 1500));
    assert.equal(m.restarts, 3);
    assert.equal(m.state, 'failed');
    assert.ok(log.some((l) => /gave up after 3 restart/.test(l)));
    const off = new MitmRunner({ exe: process.execPath, argsPrefix: [FAKE_MITM], log: (l) => log.push(l), restart: false, backoffMs: [50] });
    await off.start({ args: ['--mode', 'reverse:https://x@127.0.0.1:1', '-s', 'a'], sessionDir: session });
    await new Promise((res) => setTimeout(res, 300));
    assert.equal(off.restarts, 0);
    assert.ok(log.some((l) => /restart = off/.test(l)));
  } finally {
    delete process.env.FAKE_MITM_EXIT;
  }
});

test('port hints: HTTP.sys on 443, a dev server on 8080, SharedAccess on UDP 53, an excluded range', () => {
  const hints = portHints({
    listenersFound: [
      { proto: 'tcp', address: '0.0.0.0', port: 443, pid: 4, name: 'System', service: '' },
      { proto: 'tcp', address: '127.0.0.1', port: 8080, pid: 1234, name: 'node', service: '' },
      { proto: 'udp', address: '0.0.0.0', port: 53, pid: 2345, name: 'svchost', service: 'SharedAccess' },
      { proto: 'tcp', address: '127.0.0.1', port: 8734, pid: 999, name: 'node', service: '' },
    ],
    ranges: [{ proto: 'tcp', start: 7981, end: 8080, administered: false }],
    bindIp: '192.168.1.10', ownPids: [999],
  });
  const texts = hints.map((h) => h.text);
  assert.ok(texts.some((t) => /TCP 443 is held by PID 4 \(HTTP.sys \/ IIS\): stop the World Wide Web Publishing Service or change `https_port`/.test(t)));
  assert.ok(texts.some((t) => /TCP 127\.0\.0\.1:8080 is held by PID 1234 \(node\): another mitmdump or a dev server/.test(t)));
  assert.ok(texts.some((t) => /UDP 0\.0\.0\.0:53 is held by svchost \(SharedAccess/.test(t) && /Stop-Service SharedAccess/.test(t) && /\[policy\] dns = redirect/.test(t)));
  assert.ok(texts.some((t) => /TCP 8080 is inside a Windows excluded port range \(7981–8080, Hyper-V\/WinNAT\)/.test(t) && /store=persistent/.test(t)));
  assert.ok(!texts.some((t) => /8734/.test(t)), 'the bridge itself is not reported');
});

// ---- POST /start and friends on a spawned bridge with the fake executables

async function withBridge(fn, labEdits = [], networkText = '[bearer]\ndns = 127.0.0.1\nproxy_ip = 127.0.0.1\n') {
  const port = 18000 + Math.floor(Math.random() * 20000);
  const sessions = join(tmp, `s-${port}`);
  const prefix = prefixDir(`nginx-${port}`);
  const cfg = join(tmp, `cfg-${port}`);
  mkdirSync(cfg);
  let lab = readFileSync(join(here, 'lab.ini'), 'utf8');
  lab = setIniValue(lab, 'paths', 'sessions_dir', sessions);
  lab = setIniValue(lab, 'paths', 'nginx_prefix', prefix);
  lab = setIniValue(lab, 'paths', 'nginx_exe', FAKE_NGINX);
  lab = setIniValue(lab, 'paths', 'mitmdump_exe', FAKE_MITM);
  lab = setIniValue(lab, 'paths', 'pki_dir', join(tmp, 'pki'));
  lab = setIniValue(lab, 'front', 'bind_ip', '127.0.0.1');
  lab = setIniValue(lab, 'dns', 'port', String(20000 + Math.floor(Math.random() * 20000)));   // 53 needs privileges here
  lab = setIniValue(lab, 'dns', 'shadow', 'off');
  lab = setIniValue(lab, 'dns', 'upstream', '127.0.0.1:1');
  for (const [s, k, v] of labEdits) lab = setIniValue(lab, s, k, v);
  const labPath = join(cfg, 'lab.ini');
  writeFileSync(labPath, lab);
  writeFileSync(join(cfg, 'network.ini'), networkText);
  const labConf = join(cfg, 'lab.conf');
  const child = spawn(process.execPath, [join(here, 'proxy-bridge.mjs')], { env: { ...process.env, PROXY_BRIDGE_PORT: String(port), PROXY_BRIDGE_LAB_INI: labPath, PROXY_BRIDGE_LAB_CONF: labConf }, stdio: ['ignore', 'pipe', 'pipe'] });
  let out = '';
  child.stdout.on('data', (c) => { out += c; });
  child.stderr.on('data', (c) => { out += c; });
  const base = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 100; i++) {
    try { await fetch(`${base}/state`); break; } catch { await new Promise((r) => setTimeout(r, 50)); }
  }
  try {
    await fn({ base, prefix, sessions, labConf, out: () => out });
  } finally {
    child.kill();
    await new Promise((r) => child.on('exit', r));
  }
}

const post = async (base, path, body = {}) => { const res = await fetch(`${base}${path}`, { method: 'POST', body: JSON.stringify(body) }); return { status: res.status, data: await res.json() }; };

test('POST /start brings mitmdump and nginx up in order with a new session folder; /stop takes them down', async () => {
  await withBridge(async ({ base, prefix, labConf }) => {
    const r = await post(base, '/start');
    assert.equal(r.status, 200, JSON.stringify(r.data));
    assert.equal(r.data.ok, true);
    assert.ok(existsSync(labConf), 'lab.conf rendered');
    assert.match(readFileSync(labConf, 'utf8'), /listen 127\.0\.0\.1:443 ssl;/);
    assert.ok(existsSync(join(prefix, 'logs', 'nginx.pid')));
    const s = await (await fetch(`${base}/state`)).json();
    assert.equal(s.nginx.state, 'running');
    assert.equal(s.nginx.source, 'runner');
    assert.deepEqual(s.nginx.listen, ['127.0.0.1:443']);
    assert.equal(s.mitm.state, 'running');
    assert.equal(s.mitm.source, 'runner');
    assert.ok(s.mitm.pid > 0);
    assert.ok(s.session.dir, 'a session folder was opened');
    assert.ok(existsSync(join(s.session.dir, 'mitmdump.log')));
    // the mitmdump command line carries the session folder, the bridge's ingest URL and the addon
    assert.ok(s.mitm.args.includes(`esipa_dir=${s.session.dir}`));
    assert.ok(s.mitm.args.includes(`esipa_bridge=${base}/ingest`));
    assert.ok(s.mitm.args.some((a) => /esipa_tap\.py$/.test(a)));
    // nginx -T and a reload
    const eff = await (await fetch(`${base}/nginx/effective`)).json();
    assert.match(eff.output, /worker_processes 1/);
    const rl = await post(base, '/nginx/reload');
    assert.equal(rl.data.ok, true);
    // Debug handshake rewrites the rendered level and reloads
    const dbg = await post(base, '/nginx/debug', { on: true });
    assert.equal(dbg.data.debug, true);
    assert.match(readFileSync(labConf, 'utf8'), /error_log logs\/error\.log debug;/);
    await post(base, '/nginx/debug', { on: false });
    assert.match(readFileSync(labConf, 'utf8'), /error_log logs\/error\.log info;/);
    const stop = await post(base, '/stop');
    assert.equal(stop.data.ok, true);
    const s2 = await (await fetch(`${base}/state`)).json();
    assert.equal(s2.nginx.state, 'off');
    assert.equal(s2.mitm.state, 'off');
    assert.ok(!existsSync(join(prefix, 'logs', 'nginx.pid')));
  });
});

test('POST /start with a failing nginx -t answers 409 NGINX_TEST with the output and starts nothing', async () => {
  process.env.FAKE_NGINX_FAIL = '1';
  try {
    await withBridge(async ({ base }) => {
      const r = await post(base, '/start');
      assert.equal(r.status, 409);
      assert.equal(r.data.error, 'NGINX_TEST');
      assert.match(r.data.message, /test failed/);
      const s = await (await fetch(`${base}/state`)).json();
      assert.equal(s.nginx.state, 'failed');
      assert.equal(s.mitm.state, 'off');
    });
  } finally {
    delete process.env.FAKE_NGINX_FAIL;
  }
});

test('POST /start binds the DNS responder on bind_ip:[dns] port and answers the eimFqdn; /dns/stop; dns.jsonl written', async () => {
  const dnsPort = 20000 + Math.floor(Math.random() * 20000);
  await withBridge(async ({ base }) => {
    const r = await post(base, '/start');
    assert.equal(r.status, 200, JSON.stringify(r.data));
    assert.equal(r.data.dns.ok, true);
    const s = await (await fetch(`${base}/state`)).json();
    assert.equal(s.dns.state, 'running');
    assert.equal(s.dns.bind, `127.0.0.1:${dnsPort}`);
    assert.equal(s.dns.answers, '127.0.0.1');
    const { Resolver } = await import('node:dns/promises');
    const resolver = new Resolver({ timeout: 1500 });
    resolver.setServers([`127.0.0.1:${dnsPort}`]);
    assert.deepEqual(await resolver.resolve4('eim.test.example', { ttl: true }), [{ address: '127.0.0.1', ttl: 60 }]);
    await new Promise((res) => setTimeout(res, 300));
    const s2 = await (await fetch(`${base}/state`)).json();
    assert.equal(s2.dns.queries, 1);
    assert.equal(s2.dns.counts.local, 1);
    const dnsFile = join(s2.session.dir, 'dns.jsonl');
    assert.ok(existsSync(dnsFile), 'dns.jsonl appended in the session folder');
    const ev = JSON.parse(readFileSync(dnsFile, 'utf8').trim().split('\n')[0]);
    assert.equal(ev.qname, 'eim.test.example');
    assert.equal(ev.source, 'local');
    const flows = await (await fetch(`${base}/flows?since=0`)).json();
    void flows;
    const stop = await post(base, '/dns/stop');
    assert.equal(stop.data.dns.state, 'off');
    await post(base, '/stop');
  }, [['dns', 'port', String(dnsPort)], ['dns', 'shadow', 'off'], ['dns', 'upstream', '127.0.0.1:1']], '[bearer]\ndns = 127.0.0.1\nproxy_ip = 127.0.0.1\n');
});

test('POST /start with a consistency ko answers 409 CONSISTENCY; /mitm/start alone and /mitm/stop', async () => {
  await withBridge(async ({ base }) => {
    const r = await post(base, '/start');
    assert.equal(r.status, 409);
    assert.equal(r.data.error, 'CONSISTENCY');
    assert.match(r.data.message, /hands out DNS 10\.9\.9\.9 but the responder is bound to 127\.0\.0\.1/);
    const m = await post(base, '/mitm/start');
    assert.equal(m.status, 200, JSON.stringify(m.data));
    const s = await (await fetch(`${base}/state`)).json();
    assert.equal(s.mitm.state, 'running');
    assert.equal(s.nginx.state, 'off');
    const stop = await post(base, '/mitm/stop');
    assert.equal(stop.data.ok, true);
    const dns = await post(base, '/dns/start');
    assert.equal(dns.status, 200, JSON.stringify(dns.data));
    await post(base, '/dns/stop');
  }, [['dns', 'port', String(20000 + Math.floor(Math.random() * 20000))], ['dns', 'shadow', 'off'], ['dns', 'upstream', '127.0.0.1:1']], '[bearer]\ndns = 10.9.9.9\nproxy_ip = 127.0.0.1\n');
});
