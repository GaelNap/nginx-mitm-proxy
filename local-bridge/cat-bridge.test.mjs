// node --test local-bridge/*.test.mjs — the CAT bridge (PLAN.md §4.3, A.4) end to end with tools/fake-euicc.mjs as the
// PC/SC helper: state with the pcsc-bridge fields, connect, start → the LE910 sequence over the helper protocol with
// real peers, apdus.jsonl / cat.jsonl in the session folder, POST /network re-sends Location status, the actions,
// /transmit only while the loop is paused, SSE with Last-Event-ID, the 403 contract.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import dgram from 'node:dgram';
import net from 'node:net';
import { setIniValue } from './ini.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const tmp = mkdtempSync(join(tmpdir(), 'esipa-cat-'));

async function peers() {
  const udp = dgram.createSocket('udp4');
  udp.on('message', (m, r) => udp.send(m, r.port, r.address));
  await new Promise((r) => udp.bind(0, '127.0.0.1', r));
  const tcp = net.createServer((s) => s.on('data', () => s.write(Buffer.alloc(300, 0x42))));
  await new Promise((r) => tcp.listen(0, '127.0.0.1', r));
  return { udp: udp.address().port, tcp: tcp.address().port, close: () => { udp.close(); tcp.close(); } };
}

async function withBridge(fn) {
  const port = 18000 + Math.floor(Math.random() * 20000);
  const dir = join(tmp, `cfg-${port}`);
  mkdirSync(dir, { recursive: true });
  const sessions = join(dir, 'sessions');
  let lab = readFileSync(join(here, 'lab.ini'), 'utf8');
  lab = setIniValue(lab, 'paths', 'sessions_dir', sessions);
  lab = setIniValue(lab, 'paths', 'pcsc_helper', resolve(here, '..', 'tools', 'fake-euicc.mjs'));
  lab = setIniValue(lab, 'front', 'bind_ip', '127.0.0.1');
  writeFileSync(join(dir, 'lab.ini'), lab);
  let network = readFileSync(join(here, 'network.ini'), 'utf8');
  for (const k of ['local_ip', 'dns', 'proxy_ip']) network = setIniValue(network, 'bearer', k, '127.0.0.1');
  writeFileSync(join(dir, 'network.ini'), network);
  const p = await peers();
  const child = spawn(process.execPath, [join(here, 'cat-bridge.mjs')], {
    env: { ...process.env, CAT_BRIDGE_PORT: String(port), CAT_BRIDGE_LAB_INI: join(dir, 'lab.ini'), PROXY_BRIDGE_URL: 'http://127.0.0.1:1', FAKE_EUICC_UDP: `127.0.0.1:${p.udp}`, FAKE_EUICC_TCP: `127.0.0.1:${p.tcp}`, FAKE_EUICC_EXPECT_DNS: '127.0.0.1', FAKE_EUICC_TIMER_S: '1' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let out = '';
  child.stdout.on('data', (c) => { out += c; });
  child.stderr.on('data', (c) => { out += c; });
  const base = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 100; i++) { try { await fetch(`${base}/state`); break; } catch { await new Promise((r) => setTimeout(r, 50)); } }
  try { await fn({ base, dir, sessions, out: () => out }); } finally { child.kill(); await new Promise((r) => child.on('exit', r)); p.close(); }
}

const until = async (fn, ms = 8000) => { const t0 = Date.now(); for (;;) { const v = await fn(); if (v) return v; if (Date.now() - t0 > ms) throw new Error('timeout'); await new Promise((r) => setTimeout(r, 40)); } };
const post = async (base, path, body = {}) => { const r = await fetch(`${base}${path}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }); return { status: r.status, body: await r.json() }; };
const readSse = async (base, headers, ms = 500) => {
  const ac = new AbortController();
  const res = await fetch(`${base}/events`, { headers, signal: ac.signal });
  const reader = res.body.getReader();
  let text = '';
  const t = setTimeout(() => ac.abort(), ms);
  try { for (;;) { const { value, done } = await reader.read(); if (done) break; text += Buffer.from(value).toString(); } } catch { /* aborted */ }
  clearTimeout(t);
  return text;
};

test('CAT bridge: state, connect, the LE910 sequence through the helper protocol, the session files, network, actions, transmit, SSE, 403', async () => {
  await withBridge(async ({ base, dir, sessions, out }) => {
    const ready = await until(async () => { const s = await (await fetch(`${base}/state`)).json(); return s.helper === 'ready' && s.readers.length ? s : null; });
    assert.equal(ready.version, 3, 'satisfies comXplorer\'s PCSC_BRIDGE_VERSION');
    assert.equal(ready.platform, 'fake');
    assert.equal(ready.service, true);
    assert.deepEqual(ready.capture, { state: 'off', error: '', interfaces: [] });
    assert.equal(ready.readers[0].name, 'Fake eUICC (scripted)');
    assert.equal(ready.readers[0].card, 'present');
    assert.equal(ready.session, null);
    assert.equal(ready.emulator, null);
    assert.equal(ready.settings.policies.destination, 'follow');

    // 403 for a foreign origin, with the prompt
    const refused = await fetch(`${base}/state`, { headers: { Origin: 'https://evil.example' } });
    assert.equal(refused.status, 403);
    assert.equal((await refused.json()).error, 'ORIGIN_NOT_ALLOWED');

    // connect (exclusive by default) → session; start → TERMINAL PROFILE and the loop
    const c = await post(base, '/connect', { reader: 'Fake eUICC (scripted)' });
    assert.equal(c.status, 200);
    assert.equal(c.body.reader, 'Fake eUICC (scripted)');
    assert.ok(/^3B/.test(c.body.atr));
    assert.equal((await post(base, '/start')).body.ok, true);
    const done = await until(async () => {
      const s = await (await fetch(`${base}/apdus`)).json();
      const closes = s.events.filter((e) => e.kind === 'channel' && /closed \(CLOSE CHANNEL\)/.test(e.text)).length;
      return closes >= 3 ? s : null;
    });
    const state = await (await fetch(`${base}/state`)).json();
    assert.equal(state.emulator.state, 'registered');
    assert.equal(state.emulator.registered, true);
    assert.equal(state.emulator.channels.length, 0);
    assert.ok(state.sessionDir && state.sessionDir.startsWith(sessions.replace(/\\/g, '/')), `session folder under sessions_dir: ${state.sessionDir}`);
    assert.ok(done.apdus.length > 20);
    assert.equal(done.apdus[0].instructionName, 'TERMINAL PROFILE');
    assert.ok(done.events.some((e) => e.kind === 'channel' && /DNS server address 127\.0\.0\.1 handed out/.test(e.text)));
    assert.ok(done.events.some((e) => e.kind === 'data' && /DNS ID 0x4242/.test(e.text)));
    // the timer of 1 s expired → envelope accepted
    await until(async () => (await (await fetch(`${base}/apdus`)).json()).events.some((e) => e.kind === 'envelope' && /Timer expiration/.test(e.text)));
    // the session files
    const apdusFile = join(state.sessionDir, 'apdus.jsonl');
    assert.ok(existsSync(apdusFile));
    const lines = readFileSync(apdusFile, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(lines[0].commandHex.slice(0, 8), '80100000');
    assert.ok(lines.every((l) => typeof l.id === 'number' && typeof l.responseHex === 'string' && typeof l.formattedTime === 'string'));
    assert.ok(existsSync(join(state.sessionDir, 'cat.jsonl')));

    // POST /network: written with comments kept, applied, Location status re-sent
    const before = (await (await fetch(`${base}/apdus`)).json()).events.filter((e) => e.kind === 'envelope' && /Location status/.test(e.text)).length;
    const n = await post(base, '/network', { section: 'plmn', key: 'location_status', value: 'limited' });
    assert.equal(n.status, 200);
    assert.match(readFileSync(join(dir, 'network.ini'), 'utf8'), /^location_status = limited/m);
    assert.match(readFileSync(join(dir, 'network.ini'), 'utf8'), /; local-bridge\/network.ini/, 'comments kept');
    await until(async () => (await (await fetch(`${base}/apdus`)).json()).events.filter((e) => e.kind === 'envelope' && /Location status/.test(e.text)).length > before);
    assert.equal((await (await fetch(`${base}/state`)).json()).settings.locationStatus, 1);
    const sent = (await (await fetch(`${base}/apdus`)).json()).apdus.filter((a) => a.instructionName === 'ENVELOPE' && a.commandHex.includes('9B0101'));
    assert.ok(sent.length >= 1, 'a Location status envelope with status 01 (limited) went to the card');

    // actions
    assert.equal((await post(base, '/action', { name: 'poll-now' })).status, 200);
    assert.equal((await post(base, '/action', { name: 'fire-timers' })).body.ok, true);
    assert.equal((await post(base, '/action', { name: 'force-polling' })).status, 409, 'force_polling is off → 409');
    // transmit by hand only while the loop is paused
    assert.equal((await post(base, '/transmit', { apdu: '80F2000000' })).body.error, 'LOOP_RUNNING');
    assert.equal((await post(base, '/stop')).status, 200);
    const t = await post(base, '/transmit', { apdu: '80F2000000' });
    assert.equal(t.status, 200);
    assert.match(t.body.response, /^62/);

    // SSE: the state first, then the backlog; Last-Event-ID replays only what was missed
    const full = await readSse(base, {});
    assert.match(full, /^retry: 2000\n\nevent: state\n/);
    const ids = [...full.matchAll(/id: (\d+)\nevent: apdu\n/g)].map((m) => Number(m[1]));
    assert.ok(ids.length > 10);
    const partial = await readSse(base, { 'Last-Event-ID': String(ids[ids.length - 3]) });
    assert.equal((partial.match(/id: \d+\nevent: apdu\n/g) || []).length, 2);

    // disconnect releases the reader
    assert.equal((await post(base, '/disconnect')).status, 200);
    const after = await (await fetch(`${base}/state`)).json();
    assert.equal(after.session, null);
    assert.equal(after.emulator.state, 'idle');
    assert.ok(!/Error|TypeError/.test(out()), out());
  });
});
