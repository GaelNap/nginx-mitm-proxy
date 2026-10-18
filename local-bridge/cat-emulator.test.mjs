// node --test local-bridge/*.test.mjs — the terminal emulator (PLAN.md §4.7) against the scripted fake card of
// tools/fake-euicc.mjs: the LE910 sequence end to end with real UDP and TCP peers, the policies, the 93 00 retry rule,
// REFRESH by mode, a rejected TERMINAL PROFILE, the idle counters, 6C xx on STATUS.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import dgram from 'node:dgram';
import net from 'node:net';
import { parseIni } from './ini.mjs';
import { CatEmulator, emulatorSettings, notFaithful } from './cat-emulator.mjs';
import { FakeEuicc, le910Script, cardOf, CMD, dnsQuery } from '../tools/fake-euicc.mjs';
import * as C from './ctlv-codec.mjs';

const NETWORK_INI = (extra = '') => `
[plmn]
mcc = 001
mnc = 01
tac = 0001
cell_id = 00000001
access_technology = 08
location_status = normal
[terminal]
profile = 2301E961111C00078800001F4200000043400000000000000000000000000000 03
imei = 350295609433943
poll_interval_s = 30
channels = 2
buffer_size = 1400
[bearer]
local_ip = 127.0.0.1
dns = 127.0.0.1
proxy_ip = 127.0.0.1
[policy]
destination = follow
dns = resolver
${extra}
`;

/** A UDP echo peer and a TCP peer that answers every write with `tcpReply` bytes. */
async function peers(tcpReply = 600) {
  const udp = dgram.createSocket('udp4');
  udp.on('message', (m, r) => udp.send(Buffer.concat([m, Buffer.from('-echo')]), r.port, r.address));
  await new Promise((r) => udp.bind(0, '127.0.0.1', r));
  const tcp = net.createServer((s) => s.on('data', () => s.write(Buffer.alloc(tcpReply, 0x41))));
  await new Promise((r) => tcp.listen(0, '127.0.0.1', r));
  return { udp: { host: '127.0.0.1', port: udp.address().port }, tcp: { host: '127.0.0.1', port: tcp.address().port }, close: () => { udp.close(); tcp.close(); } };
}

const until = async (fn, ms = 6000, step = 20) => { const t0 = Date.now(); while (!fn()) { if (Date.now() - t0 > ms) throw new Error('timeout'); await new Promise((r) => setTimeout(r, step)); } };

function setup(extra = '', { script, fakeOptions = {}, statusIntervalMs = 40, lab = {} } = {}) {
  const settings = emulatorSettings(parseIni(NETWORK_INI(extra)), { bindIp: '127.0.0.1', dnsPort: 53, httpsPort: 443, fqdn: 'eim.test.example', ...lab });
  const fake = new FakeEuicc({ onProfile: script?.onProfile, ...fakeOptions });
  const apdus = [];
  const events = [];
  const emu = new CatEmulator({ card: cardOf(fake), settings, onApdu: (a) => apdus.push(a), onEvent: (e) => events.push(e), statusIntervalMs });
  return { settings, fake, emu, apdus, events };
}

test('the LE910 sequence end to end: profile, events, PLI, timer, poll interval, q09 DNS answer, UDP and TCP channels with real peers', async () => {
  const p = await peers(600);
  const query = dnsQuery('eim.test.example', 0x4242);
  const script = le910Script({ udp: p.udp, tcp: p.tcp, expectDns: ['127.0.0.1'], udpPayload: query, udpEcho: [...query, ...Array.from(Buffer.from('-echo'))], tcpEchoLength: 600, timerS: 1 });
  const { fake, emu, apdus, events } = setup('', { script });
  try {
    const started = await emu.start();
    assert.equal(started.ok, true);
    await until(() => fake.done);
    assert.deepEqual(fake.failures, [], fake.failures.join('\n'));
    const snap = emu.snapshot();
    assert.equal(snap.registered, true);
    assert.equal(snap.state, 'registered');
    assert.deepEqual(snap.eventList, ['Location status', 'Data available', 'Channel status']);
    assert.equal(snap.channels.length, 0, 'every channel closed');
    assert.equal(snap.pollIntervalS, 30);
    assert.equal(snap.notFaithful, false);
    // the timer of 1 s expired meanwhile → D7 envelope accepted by the card
    await until(() => fake.timerExpirations.length === 1, 3000);
    assert.deepEqual(fake.timerExpirations, [1]);
    // the APDU plane: TERMINAL PROFILE first, then FETCH / TERMINAL RESPONSE pairs and ENVELOPEs
    assert.equal(apdus[0].instructionName, 'TERMINAL PROFILE');
    assert.equal(apdus[0].commandHex.slice(0, 10), '8010000021');
    const names = new Set(apdus.map((a) => a.instructionName));
    for (const n of ['FETCH', 'TERMINAL RESPONSE', 'ENVELOPE', 'STATUS']) assert.ok(names.has(n), n);
    assert.ok(apdus.every((a) => typeof a.durationMs === 'number' && /^\d\d:\d\d:\d\d\.\d{3}$/.test(a.formattedTime)));
    // the TCP answer of 600 bytes went through RECEIVE DATA in 237-byte pieces with 37 01 FF while > 255 remained
    const receives = apdus.filter((a) => a.instructionName === 'TERMINAL RESPONSE' && a.commandHex.includes('810301420082028281830100'));
    assert.ok(receives.length >= 3, `RECEIVE DATA responses: ${receives.length}`);
    assert.ok(receives.some((a) => a.commandHex.endsWith('B701FF')), 'more than 255 left announced as FF');
    assert.ok(receives.some((a) => a.commandHex.endsWith('B70100')), 'last piece announces 0 left');
    const kinds = events.map((e) => e.kind);
    assert.ok(kinds.includes('channel') && kinds.includes('data') && kinds.includes('timer') && kinds.includes('envelope'));
    assert.ok(events.some((e) => e.kind === 'channel' && /DNS server address 127\.0\.0\.1 handed out/.test(e.text)));
    assert.ok(events.some((e) => e.kind === 'data' && /DNS ID 0x4242/.test(e.text)), 'the DNS ID of the SEND DATA is recorded');
    assert.ok(!events.some((e) => e.kind === 'rewritten'));
  } finally {
    await emu.stop();
    p.close();
  }
});

test('policies: force-nginx and dns = redirect rewrite the destinations and flag the rows; answer-in-emulator answers the FQDN in-process', async () => {
  const p = await peers(10);
  // the card names a foreign eIM and a foreign DNS; proxy_ip / bind_ip point at the peers
  const script = le910Script({ udp: { host: '8.8.8.8', port: 53 }, tcp: { host: '15.188.250.192', port: 443 }, expectDns: ['127.0.0.1'], tcpEchoLength: 10, timerS: 100 });
  const { fake, emu, events, settings } = setup('', { script, lab: { bindIp: '127.0.0.1', dnsPort: p.udp.port, httpsPort: p.tcp.port } });
  settings.policyDestination = 'force-nginx';
  settings.policyDns = 'redirect';
  try {
    await emu.start();
    await until(() => fake.done);
    assert.deepEqual(fake.failures, []);
    const rewritten = events.filter((e) => e.kind === 'rewritten').map((e) => e.text);
    assert.equal(rewritten.length, 2, rewritten.join(' | '));
    assert.match(rewritten[0], /queried 8\.8\.8\.8 — redirected to the lab responder 127\.0\.0\.1:\d+/);
    assert.match(rewritten[1], /15\.188\.250\.192:443 forced to nginx 127\.0\.0\.1:\d+/);
    assert.equal(notFaithful(settings), true);
  } finally { await emu.stop(); p.close(); }

  // answer-in-emulator: no socket at all; A eim.test.example → proxy_ip, TTL 60
  const script2 = le910Script({ udp: { host: '8.8.8.8', port: 53 }, tcp: p.tcp, expectDns: ['127.0.0.1'], timerS: 100 });
  const p2 = await peers(10);
  const s2 = setup('', { script: script2, lab: { bindIp: '127.0.0.1', dnsPort: 53, httpsPort: 443 } });
  s2.settings.policyDns = 'answer-in-emulator';
  s2.settings.proxyIp = '192.168.1.10';
  try {
    await s2.emu.start();
    await until(() => s2.fake.udpAnswer);
    const a = s2.fake.udpAnswer;
    assert.equal(a[0], 0x12); assert.equal(a[1], 0x34, 'same ID');
    assert.deepEqual(a.slice(-4), [192, 168, 1, 10], 'A record = proxy_ip');
    assert.equal(a[3] & 0x0f, 0, 'NOERROR');
  } finally { await s2.emu.stop(); p2.close(); }
});

test('a busy card: 93 00 to the first envelopes is retried, then accepted; the retries are counted', async () => {
  const p = await peers(10);
  const script = le910Script({ udp: p.udp, tcp: p.tcp, expectDns: ['127.0.0.1'], timerS: 100, tcpEchoLength: 10 });
  const { fake, emu } = setup('', { script, fakeOptions: { busyFirst: 2 } });
  try {
    await emu.start();
    await until(() => fake.done);
    assert.deepEqual(fake.failures, []);
    assert.equal(emu.snapshot().counters.retries93, 2);
    assert.equal(fake.registered, true);
  } finally { await emu.stop(); p.close(); }
});

test('REFRESH mode 09 re-sends TERMINAL PROFILE without a reset; mode 04 resets the card first; mode 07 is beyond capabilities', async () => {
  const seen = [];
  const script = { onProfile(card) {
    if (card.profiles.length === 1) card.issue(CMD.refresh(0x09), (tr) => seen.push(['09', tr.result]));
    else if (card.profiles.length === 2) card.issue(CMD.refresh(0x04), (tr) => seen.push(['04', tr.result]));
    else if (card.profiles.length === 3) card.issue(CMD.refresh(0x07), (tr) => seen.push(['07', tr.result]), (c) => { c.done = true; });
  } };
  const { fake, emu, events } = setup('', { script });
  try {
    await emu.start();
    await until(() => fake.done);
    assert.deepEqual(seen, [['09', 0x00], ['04', 0x00], ['07', 0x30]]);
    assert.equal(fake.profiles.length, 3, 'TERMINAL PROFILE sent three times');
    assert.equal(fake.resets, 1, 'one cold reset (mode 04 only)');
    assert.ok(events.some((e) => e.kind === 'refresh' && /mode 09 \(eUICC Profile State Change\) — TERMINAL PROFILE re-sent/.test(e.text)));
    assert.ok(events.some((e) => e.kind === 'reset'));
  } finally { await emu.stop(); }
});

test('a rejected TERMINAL PROFILE gives the catalogue sentence; a silent card gives the idle lines after 3 and 10 STATUS; 6C xx on STATUS is re-sent', async () => {
  const bad = setup('', { fakeOptions: { profileSw: '6D00' } });
  const r = await bad.emu.start();
  assert.equal(r.ok, false);
  assert.match(r.error, /^The card rejected TERMINAL PROFILE \(SW 6D 00\) — CAT is not available/);
  assert.equal(bad.emu.snapshot().state, 'failed');

  const quiet = setup('', { fakeOptions: { tpduLevel: true }, statusIntervalMs: 15 });
  try {
    await quiet.emu.start();
    await until(() => quiet.emu.snapshot().statusSinceProactive >= 10, 4000);
    const idle = quiet.events.filter((e) => e.kind === 'idle' || e.kind === 'idle-offer');
    assert.equal(idle.length, 2);
    assert.match(idle[0].text, /Profile sent · 3 STATUS, no proactive command yet — the IPAe has not started a session\./);
    assert.match(idle[1].text, /^No proactive command after 10 STATUS — the IPAe may be deactivated/);
    const status = quiet.apdus.filter((a) => a.instructionName === 'STATUS');
    const short = status.find((a) => /^6C..$/.test(a.responseHex));
    assert.ok(short, 'a 6C xx answer to STATUS with Le = 00');
    assert.ok(status.some((a) => a.auto && a.commandHex === `80F20000${short.responseHex.slice(2)}`), `6C ${short.responseHex.slice(2)} answered by a re-send with that Le`);
  } finally { await quiet.emu.stop(); }
});

test('emulatorSettings reads network.ini: profiles, PLMN, policies, map destinations', () => {
  const s = emulatorSettings(parseIni(NETWORK_INI('')), { bindIp: '192.168.1.10' });
  assert.equal(C.hexOf(s.profile), '2301E961111C00078800001F420000004340000000000000000000000000000003');
  assert.equal(s.profile.length, 33);
  assert.deepEqual(s.dns, ['127.0.0.1']);
  assert.equal(s.plmn.accessTechnology, 8);
  const m = emulatorSettings(parseIni(NETWORK_INI('').replace('destination = follow', 'destination = map:15.188.250.192=192.168.1.10').replace('[policy]', '[policy]\n')), {});
  assert.equal(m.policyDestination, 'map');
  assert.deepEqual(m.destinationMap, { '15.188.250.192': '192.168.1.10' });
  const ref = emulatorSettings(parseIni(NETWORK_INI('').replace('[terminal]', '[terminal]\nprofile_active = reference')), {});
  assert.equal(ref.profileActive, 'reference');
  assert.equal(ref.profile.length, 33);
  assert.equal(notFaithful(ref), true);
});
