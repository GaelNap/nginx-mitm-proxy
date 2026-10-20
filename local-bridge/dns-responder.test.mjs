// node --test local-bridge/*.test.mjs — the DNS responder (PLAN.md §4.6): the codec, the local A answer with its
// C0 0C pointer and TTL 60, AAAA → NODATA, forwarding to a fake upstream, SERVFAIL on a silent upstream, shadow mode.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import dgram from 'node:dgram';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Resolver } from 'node:dns/promises';
import { DnsResponder, parseQuery, buildResponse, summarizeAnswer, upstreamFor } from './dns-responder.mjs';

const freePort = () => 20000 + Math.floor(Math.random() * 20000);

/** A fake upstream resolver: answers example.com A 93.184.216.34 (TTL 300), stays silent for silent.example. */
function fakeUpstream(port) {
  const s = dgram.createSocket('udp4');
  s.on('message', (msg, rinfo) => {
    const q = parseQuery(msg);
    if (!q || /silent\.example$/.test(q.qname)) return;
    const answers = q.qtype === 1 ? [{ type: 1, address: q.qname === 'eim.test.example' ? '15.188.250.192' : '93.184.216.34' }] : [];
    s.send(buildResponse(q, { answers, ttl: 300, aa: false }), rinfo.port, rinfo.address);
  });
  return new Promise((r) => s.bind(port, '127.0.0.1', () => r(s)));
}

const rawQuery = (name, qtype, id = 0x1234) => {
  const labels = Buffer.concat([...name.split('.').map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l)])), Buffer.from([0])]);
  const h = Buffer.alloc(12);
  h.writeUInt16BE(id, 0); h.writeUInt16BE(0x0100, 2); h.writeUInt16BE(1, 4);
  const tail = Buffer.alloc(4); tail.writeUInt16BE(qtype, 0); tail.writeUInt16BE(1, 2);
  return Buffer.concat([h, labels, tail]);
};

const ask = (port, msg, ms = 1500) => new Promise((resolve) => {
  const s = dgram.createSocket('udp4');
  const t = setTimeout(() => { s.close(); resolve(null); }, ms);
  s.on('message', (a) => { clearTimeout(t); s.close(); resolve(a); });
  s.send(msg, port, '127.0.0.1');
});

test('codec: parseQuery reads the question, buildResponse writes QR/AA/RD/RA, the C0 0C pointer and the TTL', () => {
  const q = parseQuery(rawQuery('eim.test.example', 1, 0xBEEF));
  assert.equal(q.id, 0xBEEF);
  assert.equal(q.qname, 'eim.test.example');
  assert.equal(q.qtype, 1);
  assert.equal(q.rd, 1);
  const r = buildResponse(q, { answers: [{ type: 1, address: '192.168.1.10' }], ttl: 60 });
  assert.equal(r.readUInt16BE(0), 0xBEEF);
  assert.equal(r.readUInt16BE(2), 0x8580, 'QR AA RD RA, rcode 0');
  assert.equal(r.readUInt16BE(6), 1);
  const rr = r.subarray(12 + q.questionBytes.length);
  assert.equal(rr.readUInt16BE(0), 0xC00C);
  assert.equal(rr.readUInt16BE(2), 1);
  assert.equal(rr.readUInt32BE(6), 60);
  assert.deepEqual([...rr.subarray(12)], [192, 168, 1, 10]);
  const sum = summarizeAnswer(r);
  assert.deepEqual(sum.addresses, ['192.168.1.10']);
  assert.equal(sum.ttl, 60);
  assert.equal(parseQuery(Buffer.from('short')), null);
  const nodata = buildResponse(parseQuery(rawQuery('eim.test.example', 28)), { answers: [] });
  assert.equal(nodata.readUInt16BE(6), 0);
  assert.equal(nodata[3] & 0xf, 0, 'NOERROR with no answer = NODATA');
});

test('upstreamFor reads the first nameserver of resolv.conf on Linux and says when there is none', () => {
  const dir = mkdtempSync(join(tmpdir(), 'esipa-resolv-'));
  writeFileSync(`${dir}/resolv.conf`, '# x\nnameserver 192.168.1.1\nnameserver 8.8.8.8\n');
  assert.deepEqual(upstreamFor('10.0.0.5', { platform: 'linux', resolvConf: `${dir}/resolv.conf` }), { server: '192.168.1.1', info: `${dir}/resolv.conf`, all: ['192.168.1.1', '8.8.8.8'] });
  writeFileSync(`${dir}/resolv.conf`, 'search lan\n');
  assert.equal(upstreamFor('10.0.0.5', { platform: 'linux', resolvConf: `${dir}/resolv.conf` }).server, null);
  const fakePs = () => ({ status: 0, stdout: '12|Wi-Fi|192.168.1.1,192.168.1.2\r\n' });
  assert.deepEqual(upstreamFor('192.168.1.10', { platform: 'win32', run: fakePs }), { server: '192.168.1.1', info: 'interface 12 (Wi-Fi)', all: ['192.168.1.1', '192.168.1.2'] });
  const noDns = () => ({ status: 0, stdout: '12|WLAN|\r\n' });
  assert.match(upstreamFor('192.168.1.10', { platform: 'win32', run: noDns }).info, /no DNS server on interface 12 \(WLAN\)/);
});

test('responder: local A with TTL 60, AAAA NODATA, forwarding, SERVFAIL after the timeout, shadow answer recorded', async () => {
  const upPort = freePort();
  const up = await fakeUpstream(upPort);
  const port = freePort();
  const events = [];
  const log = [];
  const dns = new DnsResponder({ bindIp: '127.0.0.1', port, fqdn: 'eim.test.example', answerIp: '192.168.1.10', upstream: `127.0.0.1:${upPort}`, shadow: true, timeoutMs: 300, onEvent: (e) => events.push(e), log: (l) => log.push(l) });
  const started = await dns.start();
  assert.equal(started.ok, true, started.error);
  assert.equal(dns.state, 'running');
  try {
    // A → proxy ip, through Node's resolver too (it checks the message is well-formed)
    const resolver = new Resolver({ timeout: 1500 });
    resolver.setServers([`127.0.0.1:${port}`]);
    const a = await resolver.resolve4('eim.test.example', { ttl: true });
    assert.deepEqual(a, [{ address: '192.168.1.10', ttl: 60 }]);
    // AAAA → NOERROR / NODATA
    const aaaa = await ask(port, rawQuery('eim.test.example', 28));
    assert.equal(aaaa[3] & 0xf, 0);
    assert.equal(aaaa.readUInt16BE(6), 0);
    // another name → forwarded
    const other = await resolver.resolve4('example.com', { ttl: true });
    assert.deepEqual(other, [{ address: '93.184.216.34', ttl: 300 }]);
    // silent upstream → SERVFAIL within the timeout
    const t0 = Date.now();
    const sf = await ask(port, rawQuery('silent.example', 1, 7));
    assert.ok(sf, 'an answer came');
    assert.equal(sf[3] & 0xf, 2, 'SERVFAIL');
    assert.ok(Date.now() - t0 >= 250 && Date.now() - t0 < 1200);
    await new Promise((r) => setTimeout(r, 200));
    const local = events.filter((e) => e.source === 'local');
    assert.equal(local.length, 2);
    assert.equal(local[0].answer, '192.168.1.10');
    assert.equal(local[0].ttl, 60);
    assert.equal(local[0].flags, 'QR AA RD RA');
    assert.deepEqual(local[0].shadow.addresses, ['15.188.250.192'], 'the shadow answer is recorded, never used');
    assert.equal(local[1].answer, 'NODATA');
    const fwd = events.filter((e) => e.source === 'forwarded');
    assert.equal(fwd.length, 2);
    assert.equal(fwd[0].answer, '93.184.216.34');
    assert.equal(fwd[1].rcode, 'SERVFAIL');
    assert.ok(events.every((e) => typeof e.queryHex === 'string' && typeof e.answerHex === 'string' && typeof e.ms === 'number'));
    assert.deepEqual(dns.snapshot().counts, { queries: 4, local: 2, forwarded: 1, shadow: 2, servfail: 1 });
    assert.ok(log.some((l) => /DNS responder on 127\.0\.0\.1:\d+ — eim\.test\.example → 192\.168\.1\.10 \(TTL 60\)/.test(l)));
  } finally {
    dns.stop();
    up.close();
  }
  assert.equal(dns.state, 'off');
});

test('responder: a port already held and an address that is not local are refused with the catalogue sentences', async () => {
  const port = freePort();
  const holder = dgram.createSocket('udp4');
  await new Promise((r) => holder.bind(port, '127.0.0.1', r));
  try {
    const dns = new DnsResponder({ bindIp: '127.0.0.1', port, fqdn: 'x', answerIp: '1.2.3.4', upstream: '127.0.0.1:1' });
    const r = await dns.start();
    assert.equal(r.ok, false);
    assert.match(r.error, /is held \(EADDRINUSE\)/);
    assert.match(r.error, /SharedAccess/);
    assert.match(r.error, /\[dns\] port = 5300/);
    assert.equal(dns.state, 'failed');
  } finally {
    holder.close();
  }
  const foreign = new DnsResponder({ bindIp: '203.0.113.9', port, fqdn: 'x', answerIp: '1.2.3.4', upstream: '127.0.0.1:1' });
  const r2 = await foreign.start();
  assert.equal(r2.ok, false);
  assert.match(r2.error, /203\.0\.113\.9 is not an address of this PC — set `\[front\] bind_ip = auto`/);
});

test('responder: the TCP listener answers length-prefixed queries', async () => {
  const port = freePort();
  const dns = new DnsResponder({ bindIp: '127.0.0.1', port, fqdn: 'eim.test.example', answerIp: '192.168.1.10', upstream: '127.0.0.1:1', shadow: false, tcp: true, timeoutMs: 200 });
  await dns.start();
  await new Promise((r) => setTimeout(r, 100));
  try {
    const net = await import('node:net');
    const answer = await new Promise((resolve, reject) => {
      const c = net.connect(port, '127.0.0.1', () => {
        const q = rawQuery('eim.test.example', 1, 42);
        const out = Buffer.alloc(2 + q.length); out.writeUInt16BE(q.length, 0); q.copy(out, 2);
        c.write(out);
      });
      let buf = Buffer.alloc(0);
      c.on('data', (d) => { buf = Buffer.concat([buf, d]); if (buf.length >= 2 && buf.length >= 2 + buf.readUInt16BE(0)) { c.end(); resolve(buf.subarray(2)); } });
      c.on('error', reject);
      setTimeout(() => reject(new Error('no TCP answer')), 1500);
    });
    assert.deepEqual(summarizeAnswer(answer).addresses, ['192.168.1.10']);
  } finally {
    dns.stop();
  }
});
