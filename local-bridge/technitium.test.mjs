// node --test local-bridge/*.test.mjs — the Technitium fallback (PLAN.md §4.6) against a fake console API: login,
// zone and A record created when missing, the Query Logs app check, polling into dns events in row order.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { TechnitiumPoller, QUERY_LOGS_APP } from './technitium.mjs';

function fakeConsole({ zones = [], apps = [QUERY_LOGS_APP], entries = [] } = {}) {
  const calls = [];
  const server = createServer((req, res) => {
    const url = new URL(req.url, 'http://x');
    calls.push({ path: url.pathname, params: Object.fromEntries(url.searchParams) });
    const ok = (response = {}) => { res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify({ status: 'ok', response })); };
    if (url.pathname === '/api/user/login') { if (url.searchParams.get('pass') !== 'secret') { res.end(JSON.stringify({ status: 'error', errorMessage: 'Invalid username or password.' })); return; } res.end(JSON.stringify({ status: 'ok', token: 'tok-1' })); return; }
    if (url.searchParams.get('token') !== 'tok-1') { res.end(JSON.stringify({ status: 'invalid-token' })); return; }
    if (url.pathname === '/api/zones/list') ok({ zones: zones.map((z) => ({ name: z, type: 'Primary' })) });
    else if (url.pathname === '/api/zones/create') { zones.push(url.searchParams.get('zone')); ok(); }
    else if (url.pathname === '/api/zones/records/get') ok({ records: [] });
    else if (url.pathname === '/api/zones/records/add') ok();
    else if (url.pathname === '/api/apps/list') ok({ apps: apps.map((a) => ({ name: a })) });
    else if (url.pathname === '/api/logs/query') ok({ pageNumber: 1, totalPages: 1, totalEntries: entries.length, entries: [...entries].reverse() });
    else { res.statusCode = 404; res.end('{}'); }
  });
  return new Promise((r) => server.listen(0, '127.0.0.1', () => r({ server, url: `http://127.0.0.1:${server.address().port}`, calls, entries })));
}

test('Technitium fallback: login, zone + A record, app check, polling into dns events', async () => {
  const entries = [
    { rowNumber: 1, timestamp: '2026-10-18T10:15:00.580Z', clientIpAddress: '192.168.1.37', protocol: 'Udp', responseType: 'Authoritative', rcode: 'NoError', qname: 'eim.test.example', qtype: 'A', qclass: 'IN', answer: '192.168.1.10' },
    { rowNumber: 2, timestamp: '2026-10-18T10:15:01.000Z', clientIpAddress: '192.168.1.37', protocol: 'Udp', responseType: 'Recursive', rcode: 'NoError', qname: 'example.com', qtype: 'A', qclass: 'IN', answer: '93.184.216.34' },
    { rowNumber: 3, timestamp: '2026-10-18T10:15:02.000Z', clientIpAddress: '192.168.1.37', protocol: 'Udp', responseType: 'Recursive', rcode: 'ServerFailure', qname: 'silent.example', qtype: 'A', qclass: 'IN', answer: '' },
  ];
  const c = await fakeConsole({ entries });
  const events = [];
  const logs = [];
  const p = new TechnitiumPoller({ url: c.url, user: 'admin', pass: 'secret', fqdn: 'eim.test.example', answerIp: '192.168.1.10', pollMs: 30, onEvent: (e) => events.push(e), log: (l) => logs.push(l) });
  try {
    const r = await p.start();
    assert.equal(r.ok, true, r.error);
    assert.ok(c.calls.some((x) => x.path === '/api/zones/create' && x.params.zone === 'eim.test.example' && x.params.type === 'Primary'));
    assert.ok(c.calls.some((x) => x.path === '/api/zones/records/add' && x.params.type === 'A' && x.params.ipAddress === '192.168.1.10' && x.params.ttl === '60'));
    await new Promise((res) => setTimeout(res, 120));
    const q = c.calls.find((x) => x.path === '/api/logs/query');
    assert.equal(q.params.name, QUERY_LOGS_APP);
    assert.equal(q.params.classPath, 'QueryLogsSqlite.App');
    assert.equal(events.length, 3, 'each row once, in row order');
    assert.deepEqual(events.map((e) => e.source), ['local', 'forwarded', 'forwarded']);
    assert.equal(events[0].answer, '192.168.1.10'); assert.equal(events[0].ttl, 60); assert.equal(events[0].from, '192.168.1.37');
    assert.equal(events[2].rcode, 'SERVERFAILURE');
    assert.deepEqual(p.snapshot().counts, { queries: 3, local: 1, forwarded: 2, shadow: 0, servfail: 0 });
    assert.equal(p.snapshot().state, 'running');
  } finally { p.stop(); c.server.close(); }
  // a wrong password: the catalogue sentence
  const c2 = await fakeConsole({ apps: [] });
  const bad = new TechnitiumPoller({ url: c2.url, pass: 'nope', fqdn: 'eim.test.example', answerIp: '192.168.1.10' });
  const r2 = await bad.start();
  assert.equal(r2.ok, false);
  assert.match(r2.error, /Invalid username or password.*technitium_user/);
  // the app missing: said once, nothing polled
  const good = new TechnitiumPoller({ url: c2.url, pass: 'secret', fqdn: 'eim.test.example', answerIp: '192.168.1.10', pollMs: 20, log: (l) => logs.push(l) });
  assert.equal((await good.start()).ok, true);
  await new Promise((res) => setTimeout(res, 60));
  assert.ok(logs.some((l) => /Query Logs \(Sqlite\)" DNS app is not installed/.test(l)));
  assert.equal(good.snapshot().upstreamInfo, 'Query Logs (Sqlite) not installed');
  good.stop(); c2.server.close();
});
