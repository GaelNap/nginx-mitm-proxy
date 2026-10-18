#!/usr/bin/env node
/**
 * fake-ipae.mjs — the synthetic client of PLAN.md §8 step 4: does what the eUICC does without the card.
 *
 *   1. a DNS query (A, then AAAA as the real eUICC does) for eimFqdn to the lab responder on bind_ip:port;
 *   2. TCP to the answered address, port 443; TLS 1.2 only, one suite (ECDHE-ECDSA-AES128-GCM-SHA256), P-256,
 *      SNI = eimFqdn, the test CI as trust anchor, max_fragment_length is not settable from Node;
 *   3. POST /gsma/rsp2/asn1 with the normative headers (User-Agent gsma-rsp-ipae, X-Admin-Protocol from lab.ini
 *      [eim] admin_protocol, Content-Type application/x-gsma-rsp-asn1) and the `sent` payloads of
 *      public/asn1-workflow.ini in order (a step without payload is skipped), on one keep-alive connection;
 *   4. a HandleNotificationEsipa expecting HTTP 204.
 *
 * Usage:
 *   node tools/fake-ipae.mjs [--dns 192.168.1.10:53] [--fqdn eim.test.example] [--port 443] [--ca pki/ci-root.pem]
 *                            [--admin-protocol gsma/rsp/v1.3.0] [--workflow public/asn1-workflow.ini] [--no-dns --ip 192.168.1.10]
 *                            [--repeat n] [--interval ms]
 * Defaults come from local-bridge/lab.ini (bind_ip, [dns] port, [eim] fqdn, admin_protocol, pki_dir) and the
 * repository's files. Exit code 0 when every exchange was answered 200/204, 1 otherwise.
 */
import dgram from 'node:dgram';
import tls from 'node:tls';
import { readFileSync, existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseIni, iniGet } from '../local-bridge/ini.mjs';
import { resolveBindIp, fwd } from '../local-bridge/lab-conf.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(here, '..');
const labText = existsSync(join(ROOT, 'local-bridge', 'lab.ini')) ? readFileSync(join(ROOT, 'local-bridge', 'lab.ini'), 'utf8') : '';
const lab = parseIni(labText);

let bindIp = '127.0.0.1';
try { bindIp = resolveBindIp(labText).ip; } catch { /* keep */ }
const opt = {
  dns: `${bindIp}:${iniGet(lab, 'dns', 'port', '53')}`,
  fqdn: iniGet(lab, 'eim', 'fqdn', 'eim.test.example'),
  port: Number(iniGet(lab, 'front', 'https_port', '443')),
  ca: `${fwd(iniGet(lab, 'paths', 'pki_dir', join(ROOT, 'pki')))}/ci-root.pem`,
  adminProtocol: iniGet(lab, 'eim', 'admin_protocol', 'gsma/rsp/v1.3.0'),
  workflow: join(ROOT, 'public', 'asn1-workflow.ini'),
  noDns: false,
  ip: '',
  repeat: 1,
  interval: 0,
};
const argv = process.argv.slice(2);
for (let i = 0; i < argv.length; i++) {
  const a = argv[i];
  if (a === '--dns') opt.dns = argv[++i];
  else if (a === '--fqdn') opt.fqdn = argv[++i];
  else if (a === '--port') opt.port = Number(argv[++i]);
  else if (a === '--ca') opt.ca = argv[++i];
  else if (a === '--admin-protocol') opt.adminProtocol = argv[++i];
  else if (a === '--workflow') opt.workflow = argv[++i];
  else if (a === '--no-dns') opt.noDns = true;
  else if (a === '--ip') opt.ip = argv[++i];
  else if (a === '--repeat') opt.repeat = Number(argv[++i]);
  else if (a === '--interval') opt.interval = Number(argv[++i]);
  else { console.error(`unknown argument ${a}`); process.exit(2); }
}
if (!existsSync(opt.ca)) { console.error(`fake-ipae: ${opt.ca} not found — run pki/make-test-pki.bat first`); process.exit(2); }

const say = (kind, fields) => console.log(JSON.stringify({ time: new Date().toISOString(), kind, ...fields }));

// ---- the workflow payloads (card-trace's INI format: title =, [step], sent =, received =, continued hex lines)
function workflowPayloads(path) {
  const steps = [];
  let current = null;
  let key = '';
  for (const raw of readFileSync(path, 'utf8').split(/\r?\n/)) {
    const line = raw.replace(/[;#].*$/, '').trimEnd();
    if (!line.trim()) continue;
    const sec = /^\[(.+)\]$/.exec(line.trim());
    if (sec) { current = { name: sec[1].trim(), sent: '' }; steps.push(current); key = ''; continue; }
    const kv = /^(\w+)\s*=\s*(.*)$/.exec(line.trim());
    if (kv) { key = kv[1]; if (current && key === 'sent') current.sent = kv[2]; continue; }
    if (current && key === 'sent' && /^[\s0-9A-Fa-f]+$/.test(line)) current.sent += ' ' + line.trim();
  }
  return steps.map((s) => ({ name: s.name, hex: s.sent.replace(/\s+/g, '').toUpperCase() })).filter((s) => s.hex.length >= 4 && s.hex.length % 2 === 0);
}

// ---- DNS
function dnsQuery(name, qtype, id) {
  const labels = Buffer.concat([...name.split('.').map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l)])), Buffer.from([0])]);
  const h = Buffer.alloc(12);
  h.writeUInt16BE(id, 0); h.writeUInt16BE(0x0100, 2); h.writeUInt16BE(1, 4);
  const t = Buffer.alloc(4); t.writeUInt16BE(qtype, 0); t.writeUInt16BE(1, 2);
  return Buffer.concat([h, labels, t]);
}
function firstA(answer) {
  if (!answer || answer.length < 12) return null;
  let pos = 12;
  const skip = () => { for (;;) { const l = answer[pos]; if (l === 0) { pos++; return; } if ((l & 0xc0) === 0xc0) { pos += 2; return; } pos += 1 + l; } };
  const qd = answer.readUInt16BE(4); const an = answer.readUInt16BE(6);
  for (let i = 0; i < qd; i++) { skip(); pos += 4; }
  for (let i = 0; i < an; i++) { skip(); const type = answer.readUInt16BE(pos); const len = answer.readUInt16BE(pos + 8); pos += 10; if (type === 1 && len === 4) return [...answer.subarray(pos, pos + 4)].join('.'); pos += len; }
  return null;
}
function ask(server, msg, ms = 2000) {
  const [host, port] = server.split(':');
  return new Promise((resolveQ) => {
    const s = dgram.createSocket('udp4');
    const t0 = Date.now();
    const timer = setTimeout(() => { s.close(); resolveQ({ answer: null, ms: Date.now() - t0 }); }, ms);
    s.on('message', (a) => { clearTimeout(timer); s.close(); resolveQ({ answer: a, ms: Date.now() - t0 }); });
    s.on('error', () => { clearTimeout(timer); s.close(); resolveQ({ answer: null, ms: Date.now() - t0 }); });
    s.send(msg, Number(port) || 53, host);
  });
}

// ---- one HTTP exchange on an open TLS socket (HTTP/1.1, Content-Length framing, keep-alive)
function exchange(socket, { path, body, headers }) {
  return new Promise((resolveX, reject) => {
    const head = [`POST ${path} HTTP/1.1`, `Host: ${opt.fqdn}`, `User-Agent: gsma-rsp-ipae`, `X-Admin-Protocol: ${opt.adminProtocol}`, `Content-Type: application/x-gsma-rsp-asn1`, `Content-Length: ${body.length}`, ...headers, '', ''].join('\r\n');
    let buf = Buffer.alloc(0);
    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      const end = buf.indexOf('\r\n\r\n');
      if (end < 0) return;
      const headText = buf.subarray(0, end).toString('latin1');
      const lines = headText.split('\r\n');
      const status = Number(lines[0].split(' ')[1]);
      const hdrs = Object.fromEntries(lines.slice(1).map((l) => { const i = l.indexOf(':'); return [l.slice(0, i).trim().toLowerCase(), l.slice(i + 1).trim()]; }));
      const len = status === 204 ? 0 : Number(hdrs['content-length'] ?? -1);
      const chunked = /chunked/i.test(hdrs['transfer-encoding'] ?? '');
      const bodyStart = end + 4;
      if (len >= 0 && buf.length >= bodyStart + len) { socket.off('data', onData); resolveX({ status, headers: hdrs, body: buf.subarray(bodyStart, bodyStart + len) }); }
      else if (chunked && buf.includes('0\r\n\r\n')) { socket.off('data', onData); resolveX({ status, headers: hdrs, body: buf.subarray(bodyStart), chunked: true }); }
    };
    socket.on('data', onData);
    socket.once('error', reject);
    socket.write(head);
    socket.write(body);
  });
}

async function run(round) {
  const t0 = Date.now();
  let ip = opt.ip;
  if (!opt.noDns) {
    const id = 0x1000 + round;
    const aaaa = await ask(opt.dns, dnsQuery(opt.fqdn, 28, id));
    say('dns', { server: opt.dns, qname: opt.fqdn, qtype: 'AAAA', id, answered: !!aaaa.answer, ms: aaaa.ms });
    const a = await ask(opt.dns, dnsQuery(opt.fqdn, 1, id + 1));
    ip = firstA(a.answer);
    say('dns', { server: opt.dns, qname: opt.fqdn, qtype: 'A', id: id + 1, answer: ip, ms: a.ms });
    if (!ip) { say('error', { step: 'dns', message: `no A answer from ${opt.dns} for ${opt.fqdn}` }); return false; }
  }
  const socket = await new Promise((resolveS, reject) => {
    const s = tls.connect({ host: ip, port: opt.port, servername: opt.fqdn, minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2', ciphers: 'ECDHE-ECDSA-AES128-GCM-SHA256', ecdhCurve: 'prime256v1', ca: readFileSync(opt.ca), rejectUnauthorized: true }, () => resolveS(s));
    s.once('error', reject);
  }).catch((e) => { say('error', { step: 'tls', message: e.message }); return null; });
  if (!socket) return false;
  const cert = socket.getPeerCertificate();
  say('tls', { to: `${ip}:${opt.port}`, sni: opt.fqdn, protocol: socket.getProtocol(), cipher: socket.getCipher()?.name, authorized: socket.authorized, subject: cert.subject?.CN, san: cert.subjectaltname, localPort: socket.localPort });
  let ok = true;
  try {
    for (const step of workflowPayloads(opt.workflow)) {
      const body = Buffer.from(step.hex, 'hex');
      const r = await exchange(socket, { path: '/gsma/rsp2/asn1', body, headers: [] });
      const fine = r.status === 200 || r.status === 204;
      ok = ok && fine;
      say('exchange', { step: step.name, sent: body.length, status: r.status, contentType: r.headers['content-type'] ?? null, received: r.body.length, bodyHead: r.body.subarray(0, 16).toString('hex').toUpperCase(), ok: fine });
    }
    const notif = Buffer.from('BF3D03800100', 'hex');   // a test HandleNotificationEsipa body: the eIM answers 204
    const r = await exchange(socket, { path: '/gsma/rsp2/asn1', body: notif, headers: [] });
    ok = ok && r.status === 204;
    say('exchange', { step: 'HandleNotificationEsipa', sent: notif.length, status: r.status, ok: r.status === 204, expected: 204 });
  } catch (e) {
    say('error', { step: 'http', message: e.message });
    ok = false;
  } finally {
    socket.end();
  }
  say('done', { round, ok, ms: Date.now() - t0 });
  return ok;
}

let allOk = true;
for (let i = 0; i < opt.repeat; i++) {
  if (i > 0 && opt.interval > 0) await new Promise((r) => setTimeout(r, opt.interval));
  allOk = (await run(i)) && allOk;
}
process.exit(allOk ? 0 : 1);
