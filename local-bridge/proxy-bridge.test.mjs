// node --test local-bridge/*.test.mjs — the proxy bridge (PLAN.md §4.3 acceptance): ingest pairing, the
// 502-without-ingest rule, the addon recovery from flows.jsonl, the log tailer, the session folder, and the
// HTTP contract (403 contract, SSE with Last-Event-ID, 409 SCHEMA_MISMATCH, banner) against a spawned bridge.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { request as httpRequest } from 'node:http';
import { mkdtempSync, writeFileSync, appendFileSync, readFileSync, truncateSync, mkdirSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { FlowStore, IngestError, BODY_INLINE_MAX, NGINX_ERROR_GRACE_MS } from './flow-store.mjs';
import { LogTail } from './log-tail.mjs';
import { newSessionDir, listSessions, sessionFilePath, stampOf, archiveNginxLogs, nginxLineTime } from './session-folder.mjs';
import { setIniValue } from './ini.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const tmp = mkdtempSync(join(tmpdir(), 'esipa-bridge-'));
after(() => rmSync(tmp, { recursive: true, force: true }));

const rec = (flowId, phase, extra = {}) => ({
  schema: 1, n: 1, dropped: 0, flowId, phase, ts: 1, front: { 'x-request-id': `rid-${flowId}` }, method: 'POST', path: '/gsma/rsp2/asn1',
  host: 'eim.test.example', status: phase === 'response' ? 200 : null, headers: [], contentType: 'application/x-gsma-rsp-asn1',
  size: 6, bodyB64: 'v08DAgEB', client: ['127.0.0.1', 1234], server: { peer: [], sni: null, tls: null, cipher: null, alpn: '', tlsSetup: null, certChainB64: [] }, ...extra,
});

test('ingest pairs request then response, response first, error without response, 204 with empty body', () => {
  const s = new FlowStore();
  const events = [];
  s.onEvent((e) => events.push(e));
  assert.equal(s.ingest(rec('a', 'request')).accepted, true);
  assert.equal(s.ingest(rec('a', 'response')).accepted, true);
  const a = s.flows.get('a');
  assert.ok(a.request && a.response && !a.error);
  assert.equal(a.origin, 'eIM');
  // response first
  s.ingest(rec('b', 'response'));
  s.ingest(rec('b', 'request'));
  assert.ok(s.flows.get('b').request && s.flows.get('b').response);
  assert.deepEqual(s.order, ['a', 'b']);
  // error without response
  s.ingest(rec('c', 'request'));
  s.ingest(rec('c', 'error', { error: 'Certificate verify failed: IP address mismatch' }));
  assert.equal(s.flows.get('c').origin, 'mitmproxy');
  assert.equal(s.flows.get('c').response, null);
  // 204 with empty body
  s.ingest(rec('d', 'request'));
  s.ingest(rec('d', 'response', { status: 204, size: 0, bodyB64: '', contentType: null }));
  assert.equal(s.flows.get('d').response.status, 204);
  assert.equal(s.flows.get('d').response.bodyB64, '');
  // duplicates (the file tail replaying what the POST brought) are dropped
  assert.equal(s.ingest(rec('a', 'request'), 'file').accepted, false);
  assert.equal(s.flows.size, 4);
  assert.equal(events.filter((e) => e.event === 'flow').length, 8);
  assert.deepEqual(events.map((e) => e.seq), [1, 2, 3, 4, 5, 6, 7, 8]);
  assert.equal(s.since(6).length, 2);
  assert.deepEqual(s.summary(), { count: 4, lastSeq: 8, gaps: 0, dropped: 0 });
});

test('ingest refuses another schema with 409 and a malformed record with 400; n gaps and dropped counts are kept', () => {
  const s = new FlowStore();
  assert.throws(() => s.ingest({ ...rec('x', 'request'), schema: 2 }), (e) => e instanceof IngestError && e.status === 409 && e.error === 'SCHEMA_MISMATCH');
  assert.throws(() => s.ingest({ schema: 1, flowId: 'x', phase: 'bogus' }), (e) => e instanceof IngestError && e.status === 400);
  s.ingest(rec('x', 'request', { n: 1 }));
  s.ingest(rec('x', 'response', { n: 4, dropped: 2 }));
  assert.equal(s.summary().gaps, 2);
  assert.equal(s.summary().dropped, 2);
});

test('bodies over 256 kB leave the SSE copy and carry bodyFile + bodyTruncated', () => {
  const s = new FlowStore({ bodyFile: (id, phase) => `flows.jsonl#${id}:${phase}` });
  const big = 'A'.repeat(400 * 1024);
  s.ingest(rec('big', 'response', { size: BODY_INLINE_MAX + 1, bodyB64: big }));
  const copy = s.flows.get('big').response;
  assert.equal(copy.bodyB64, '');
  assert.equal(copy.bodyTruncated, true);
  assert.equal(copy.bodyFile, 'flows.jsonl#big:response');
  s.ingest(rec('small', 'response', { size: BODY_INLINE_MAX, bodyB64: 'xx' }));
  assert.equal(s.flows.get('small').response.bodyTruncated, undefined);
});

test('an access-log 502 with no ingest record within 2 s becomes a red nginx row; one claimed by the addon does not', async () => {
  const s = new FlowStore();
  const line = (rid, status) => JSON.stringify({ ts: 't', rid, client: '127.0.0.1:5000', conn: 1, conn_req: 1, proto: 'TLSv1.2', cipher: 'C', curve: 'prime256v1', sni: 'eim.test.example', sigalg: 's', reused: '.', offered_ciphers: '', offered_curves: '', req: 'POST /gsma/rsp2/asn1 HTTP/1.1', status, req_len: 1, resp_bytes: 2, rt: 0.1 });
  s.log('nginx-access', line('r1', 502));
  s.log('nginx-access', line('r2', 502));
  s.log('nginx-access', line('r3', 200));
  s.ingest(rec('f2', 'request', { front: { 'x-request-id': 'r2' } }));   // mitmproxy saw r2: its own error record follows, not nginx's
  await new Promise((r) => setTimeout(r, NGINX_ERROR_GRACE_MS + 200));
  const nginxRows = s.exchanges().filter((x) => x.origin === 'nginx');
  assert.equal(nginxRows.length, 1);
  assert.equal(nginxRows[0].flowId, 'nginx:r1');
  assert.match(nginxRows[0].error.error, /HTTP 502 from nginx — mitmdump not reachable/);
  assert.equal(nginxRows[0].error.front['x-request-id'], 'r1');
  assert.equal(s.logs.length, 3);
});

test('addonSeenAt and the silence state', () => {
  let t = 1000;
  const s = new FlowStore({ now: () => t });
  assert.deepEqual(s.addonStatus(), { addonSeenAt: null, silentMs: null, state: 'never' });
  s.ingest(rec('a', 'request'));
  t = 5000;
  assert.equal(s.addonStatus(10000).state, 'ok');
  t = 20000;
  assert.equal(s.addonStatus(10000).state, 'silent');
  s.ingest(rec('b', 'request'), 'file');            // a record read back from flows.jsonl does not count as the addon speaking
  assert.equal(s.addonSeenAt, 1000);
});

test('the log tailer: appended lines, a half-written last line held back, truncation resets', async () => {
  const path = join(tmp, 'tail.log');
  writeFileSync(path, 'old line\n');
  const lines = [];
  const tail = new LogTail(path, (l) => lines.push(l), { interval: 50 });
  const settle = async (ms = 150) => { await new Promise((r) => setTimeout(r, ms)); tail.poll(); await new Promise((r) => setTimeout(r, 20)); };
  await settle();
  assert.deepEqual(lines, [], 'nothing replayed when fromStart is false');
  appendFileSync(path, 'one\r\ntwo\nthr');
  await settle();
  assert.deepEqual(lines, ['one', 'two']);
  appendFileSync(path, 'ee\n');
  await settle();
  assert.deepEqual(lines, ['one', 'two', 'three']);
  truncateSync(path, 0);
  appendFileSync(path, 'after rotation\n');
  await settle();
  assert.deepEqual(lines, ['one', 'two', 'three', 'after rotation']);
  tail.stop();
  const all = [];
  const replay = new LogTail(path, (l) => all.push(l), { interval: 50, fromStart: true });
  await settle();
  assert.deepEqual(all, ['after rotation']);
  replay.stop();
});

test('addonSeenAt recovery: records appended to flows.jsonl while the bridge runs are ingested once', async () => {
  const dir = join(tmp, 'recover');
  mkdirSync(dir);
  const path = join(dir, 'flows.jsonl');
  writeFileSync(path, JSON.stringify(rec('p1', 'request')) + '\n');
  const s = new FlowStore();
  s.ingest(rec('p1', 'request'));                     // came by POST
  const tail = new LogTail(path, (line) => { s.ingest(JSON.parse(line), 'file'); }, { interval: 50, fromStart: true });
  const settle = async () => { await new Promise((r) => setTimeout(r, 120)); tail.poll(); await new Promise((r) => setTimeout(r, 20)); };
  await settle();
  appendFileSync(path, JSON.stringify(rec('p1', 'response')) + '\n' + JSON.stringify(rec('p2', 'request')) + '\n');
  await settle();
  tail.stop();
  assert.equal(s.flows.size, 2);
  assert.ok(s.flows.get('p1').response, 'the response the POST missed came from the file');
  assert.equal(s.backlog.filter((e) => e.event === 'flow').length, 3, 'p1 request once, not twice');
});

test('session folders: stamp, creation, listing newest first, safe file paths, nginx log archive', () => {
  assert.match(stampOf(new Date(2026, 9, 18, 10, 15, 0)), /^20261018-101500$/);
  const sessions = join(tmp, 'sessions');
  const d1 = newSessionDir(sessions, new Date(2026, 9, 18, 10, 15, 0));
  const d2 = newSessionDir(sessions, new Date(2026, 9, 18, 10, 15, 0));
  assert.notEqual(d1, d2, 'two folders in the same second never collide');
  const d3 = newSessionDir(sessions, new Date(2026, 9, 18, 11, 0, 0));
  writeFileSync(join(d3, 'flows.jsonl'), 'x\n');
  const list = listSessions(sessions);
  assert.deepEqual(list.map((e) => e.stamp), ['20261018-110000', '20261018-101500-2', '20261018-101500']);
  assert.equal(list[0].bytes, 2);
  assert.equal(sessionFilePath(sessions, '20261018-110000', 'flows.jsonl'), join(sessions, '20261018-110000', 'flows.jsonl'));
  assert.equal(sessionFilePath(sessions, '20261018-110000', '../lab.ini'), null);
  assert.equal(sessionFilePath(sessions, '20261018-110000', '..'), null);
  assert.equal(sessionFilePath(sessions, '..', 'flows.jsonl'), null);
  assert.equal(sessionFilePath(sessions, '20261018-110000', 'C:\\x'), null);
  assert.equal(sessionFilePath(sessions, '20261018-110000', '/etc/passwd'), null);
  const prefix = join(tmp, 'nginx');
  mkdirSync(join(prefix, 'logs'), { recursive: true });
  writeFileSync(join(prefix, 'logs', 'esipa.json.log'), '{}\n');
  writeFileSync(join(prefix, 'logs', 'error.log'), 'e\n');
  assert.deepEqual(archiveNginxLogs(prefix, d3), ['nginx-access.json.log', 'nginx-error.log']);
  assert.ok(existsSync(join(d3, 'nginx-error.log')));
  // with `since`, only the session's lines (one second of tolerance; a line without a timestamp follows the one before)
  writeFileSync(join(prefix, 'logs', 'esipa.json.log'), '{"ts":"2026-10-18T12:00:00+00:00","rid":"old"}\n{"ts":"2026-10-18T13:00:00+00:00","rid":"new"}\n');
  const local = (h) => `2026/10/18 ${String(h).padStart(2, '0')}:00:00 [info] 1#0: line ${h}`;
  writeFileSync(join(prefix, 'logs', 'error.log'), `${local(11)}\n${local(13)}\n  continuation\n`);
  const since = Date.parse('2026-10-18T13:00:00+00:00');
  archiveNginxLogs(prefix, d3, since);
  assert.equal(readFileSync(join(d3, 'nginx-access.json.log'), 'utf8'), '{"ts":"2026-10-18T13:00:00+00:00","rid":"new"}\n');
  const err = readFileSync(join(d3, 'nginx-error.log'), 'utf8');
  assert.ok(!err.includes('line 11'));
  assert.ok(err.includes('continuation'), 'the continuation line follows its line');
  assert.equal(nginxLineTime('2026/10/18 13:00:00 [info] 1#0: x'), new Date(2026, 9, 18, 13, 0, 0).getTime());
});

// ---- the bridge itself, spawned on a free port with a scratch lab.ini

async function withBridge(fn) {
  const port = 18000 + Math.floor(Math.random() * 20000);
  const sessions = join(tmp, `s-${port}`);
  const prefix = join(tmp, `nginx-${port}`);
  mkdirSync(join(prefix, 'logs'), { recursive: true });
  let lab = readFileSync(join(here, 'lab.ini'), 'utf8');
  lab = setIniValue(lab, 'paths', 'sessions_dir', sessions);
  lab = setIniValue(lab, 'paths', 'nginx_prefix', prefix);
  lab = setIniValue(lab, 'front', 'bind_ip', '127.0.0.1');
  const labPath = join(tmp, `lab-${port}.ini`);
  writeFileSync(labPath, lab);
  const child = spawn(process.execPath, [join(here, 'proxy-bridge.mjs')], { env: { ...process.env, PROXY_BRIDGE_PORT: String(port), PROXY_BRIDGE_LAB_INI: labPath, PROXY_BRIDGE_LAB_CONF: join(tmp, `lab-${port}.conf`) }, stdio: ['ignore', 'pipe', 'pipe'] });
  let out = '';
  child.stdout.on('data', (c) => { out += c; });
  child.stderr.on('data', (c) => { out += c; });
  const base = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 100; i++) {
    try { await fetch(`${base}/state`); break; } catch { await new Promise((r) => setTimeout(r, 50)); }
  }
  try {
    await fn({ base, prefix, sessions, out: () => out });
  } finally {
    child.kill();
    await new Promise((r) => child.on('exit', r));
  }
}

test('HTTP contract: state, 403 for a foreign origin, banner, 409 schema, ingest → SSE with Last-Event-ID replay, body, sessions', async () => {
  await withBridge(async ({ base, sessions, prefix }) => {
    const state = await (await fetch(`${base}/state`)).json();
    assert.equal(state.version, 1);
    assert.equal(state.session.dir, null);
    assert.equal(state.nginx.state, 'off');
    assert.equal(state.mitm.addonState, 'never');

    const refused = await fetch(`${base}/state`, { headers: { Origin: 'https://evil.example' } });
    assert.equal(refused.status, 403);
    const body = await refused.json();
    assert.equal(body.error, 'ORIGIN_NOT_ALLOWED');
    assert.equal(refused.headers.get('access-control-allow-origin'), 'https://evil.example');
    assert.match(body.message, /--allow https:\/\/evil.example/);
    const local = await fetch(`${base}/state`, { headers: { Origin: 'http://localhost:5173' } });
    assert.equal(local.status, 200);
    assert.equal(local.headers.get('access-control-allow-origin'), 'http://localhost:5173');
    const badStatus = await new Promise((resolve, reject) => {   // fetch() will not send a foreign Host; node:http does
      httpRequest(`${base}/state`, { headers: { Host: 'evil.example' } }, (res) => { res.resume(); resolve(res.statusCode); }).on('error', reject).end();
    });
    assert.equal(badStatus, 403, 'a request not addressed to loopback is refused (DNS rebinding)');

    const banner = await fetch(`${base}/nothing`);
    assert.equal(banner.headers.get('content-type'), 'text/plain');
    assert.match(await banner.text(), /^esipaXplorer proxy bridge v1/);

    const dirText = await (await fetch(`${base}/session/new`, { method: 'POST', headers: { Accept: 'text/plain' } })).text();
    assert.ok(dirText.startsWith(sessions), dirText);
    const mismatch = await fetch(`${base}/ingest`, { method: 'POST', body: JSON.stringify({ ...rec('z', 'request'), schema: 2 }) });
    assert.equal(mismatch.status, 409);
    assert.equal((await mismatch.json()).error, 'SCHEMA_MISMATCH');

    const r1 = await (await fetch(`${base}/ingest`, { method: 'POST', body: JSON.stringify(rec('f1', 'request')) })).json();
    assert.equal(r1.accepted, true);
    // the addon writes flows.jsonl itself; emulate it so GET /body can read the bytes back
    appendFileSync(join(dirText, 'flows.jsonl'), JSON.stringify(rec('f1', 'request')) + '\n' + JSON.stringify(rec('f1', 'response')) + '\n');
    const r2 = await (await fetch(`${base}/ingest`, { method: 'POST', body: JSON.stringify(rec('f1', 'response')) })).json();
    assert.equal(r2.accepted, true);
    const dup = await (await fetch(`${base}/ingest`, { method: 'POST', body: JSON.stringify(rec('f1', 'response')) })).json();
    assert.equal(dup.accepted, false);

    const flows = await (await fetch(`${base}/flows?since=0`)).json();
    assert.equal(flows.flows.length, 1);
    assert.ok(flows.flows[0].request && flows.flows[0].response);
    const after = await (await fetch(`${base}/flows?since=${flows.lastSeq}`)).json();
    assert.equal(after.flows.length, 0);

    const bytes = Buffer.from(await (await fetch(`${base}/body?flow=f1&phase=response`)).arrayBuffer());
    assert.equal(bytes.toString('hex').toUpperCase(), 'BF4F03020101');
    assert.equal((await fetch(`${base}/body?flow=nope&phase=response`)).status, 404);

    // SSE: a fresh client gets the state then the whole backlog; Last-Event-ID replays only what was missed
    const readSse = async (headers, ms = 400) => {
      const ac = new AbortController();
      const res = await fetch(`${base}/events`, { headers, signal: ac.signal });
      const reader = res.body.getReader();
      let text = '';
      const t = setTimeout(() => ac.abort(), ms);
      try { for (;;) { const { value, done } = await reader.read(); if (done) break; text += Buffer.from(value).toString(); } } catch { /* aborted */ }
      clearTimeout(t);
      return text;
    };
    const full = await readSse({});
    assert.match(full, /^retry: 2000\n\nevent: state\n/);
    assert.equal((full.match(/event: flow\n/g) || []).length, 2);
    const flowIds = [...full.matchAll(/id: (\d+)\nevent: flow\n/g)].map((m) => Number(m[1]));   // log events take ids too
    assert.equal(flowIds.length, 2);
    const partial = await readSse({ 'Last-Event-ID': String(flowIds[0]) });
    assert.equal((partial.match(/event: flow\n/g) || []).length, 1, 'only the flow after Last-Event-ID is replayed');
    assert.match(partial, new RegExp(`id: ${flowIds[1]}\\nevent: flow\\n`));
    assert.ok(!partial.includes(`id: ${flowIds[0]}\n`));

    // nginx access-log tail → log events; 502 without ingest → nginx row
    const line = JSON.stringify({ ts: 't', rid: 'rid-x', client: '127.0.0.1:1', conn: 1, conn_req: 1, proto: 'TLSv1.2', cipher: 'C', curve: 'p', sni: 's', sigalg: 'a', reused: '.', offered_ciphers: '', offered_curves: '', req: 'POST /gsma/rsp2/asn1 HTTP/1.1', status: 502, req_len: 1, resp_bytes: 1, rt: 0 });
    appendFileSync(join(prefix, 'logs', 'esipa.json.log'), line + '\n');
    await new Promise((r) => setTimeout(r, NGINX_ERROR_GRACE_MS + 1200));
    const s2 = await (await fetch(`${base}/state`)).json();
    assert.equal(s2.flows.count, 2, 'the nginx 502 row joined the exchanges');
    assert.ok(s2.logs.count >= 1);
    const rows = (await (await fetch(`${base}/flows?since=0`)).json()).flows;
    assert.ok(rows.some((x) => x.origin === 'nginx' && x.error.status === 502));

    // sessions listing and file access
    const list = await (await fetch(`${base}/sessions`)).json();
    assert.equal(list.length, 1);
    assert.equal(list[0].flows, 2);
    assert.equal(list[0].current, true);
    const file = await fetch(`${base}/sessions/${list[0].stamp}/flows.jsonl`);
    assert.equal(file.status, 200);
    assert.equal((await file.text()).split('\n').filter(Boolean).length, 2);
    assert.equal((await fetch(`${base}/sessions/${list[0].stamp}/..%2Flab.ini`)).status, 400);
    assert.equal((await fetch(`${base}/sessions/${list[0].stamp}/missing.txt`)).status, 404);

    // config round trip: one edited line, lab.conf rendered
    const cfg = await (await fetch(`${base}/config`, { method: 'POST', body: JSON.stringify({ section: 'front', key: 'keepalive_s', value: '30' }) })).json();
    assert.equal(cfg.values.front.keepalive_s, '30');
    assert.ok(cfg.text.includes('keepalive_s = 30'));
    const again = await (await fetch(`${base}/config`)).json();
    assert.equal(again.values.front.keepalive_s, '30');

    await fetch(`${base}/clear`, { method: 'POST' });
    assert.equal((await (await fetch(`${base}/state`)).json()).flows.count, 0);
  });
});

test('a second bridge on the same port exits with EADDRINUSE', async () => {
  await withBridge(async ({ base }) => {
    const port = new URL(base).port;
    const second = spawn(process.execPath, [join(here, 'proxy-bridge.mjs')], { env: { ...process.env, PROXY_BRIDGE_PORT: port }, stdio: ['ignore', 'pipe', 'pipe'] });
    let err = '';
    second.stderr.on('data', (c) => { err += c; });
    const code = await new Promise((r) => second.on('exit', r));
    assert.equal(code, 1);
    assert.match(err, /EADDRINUSE|another proxy bridge is running/);
  });
});
