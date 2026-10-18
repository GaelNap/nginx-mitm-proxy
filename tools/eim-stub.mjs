#!/usr/bin/env node
/**
 * eim-stub.mjs — a stand-in for the real eIM (PLAN.md §5, §8 step 3), so that no milestone depends on the real
 * eIM being reachable.
 *
 * A Node TLS server with the P-256 leaf pki/make-test-pki.bat writes for it (eim-stub.pem / eim-stub.key, issued
 * by the test CI, SAN = eimFqdn only, like the real eIM), so that mitmdump verifies it with
 * ssl_verify_upstream_trusted_ca = ci-root.pem and SNI = eimFqdn exactly as it will verify the real eIM.
 *
 * It answers like an eIM that has nothing for this eUICC, by the root tag of the ASN.1 body it receives:
 *   BF4F GetEimPackageRequest       -> 200 application/x-gsma-rsp-asn1  BF 4F 03 02 01 01   (eimPackageError noEimPackageAvailable (1))
 *   BF50 ProvideEimPackageResult    -> 200 application/x-gsma-rsp-asn1  BF 50 02 30 00      (emptyResponse)
 *   BF3D HandleNotificationEsipa    -> 204 No Content, no body
 *   any other BF xx / A2 / 30       -> 200 application/x-gsma-rsp-asn1  BF 4F 03 02 01 7F   (eimPackageError undefinedError (127))
 *   not ASN.1                       -> 400 text/plain
 * Responses carry Content-Length (SGP.32 v1.3 §6.1.1 framing) unless --chunked is given, which answers with
 * Transfer-Encoding: chunked to see what nginx (chunked_transfer_encoding off) does with it.
 *
 * Every TLS session and every request is printed as one JSON line: SNI, TLS version and cipher, then method, path,
 * Host, Content-Type, X-Admin-Protocol, User-Agent, the body size and its first bytes, and whether any X-TLS-* /
 * X-Client-* / X-Request-ID header reached it (it must not: the addon strips them).
 *
 * Usage:
 *   node tools/eim-stub.mjs [--host 127.0.0.1] [--port 8443] [--cert pki/eim-stub.pem] [--key pki/eim-stub.key]
 *                           [--chunked] [--delay <ms>] [--log <file>]
 * Then point mitmdump at it: lab.ini [eim] upstream = https://127.0.0.1:8443 (the addon's esipa_sni supplies the
 * FQDN), or add "127.0.0.1 eim.test.example" to the hosts file and keep upstream = https://eim.test.example:8443.
 */
import { createServer as createHttpsServer } from 'node:https';
import { readFileSync, appendFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(here, '..');

const opt = { host: '127.0.0.1', port: 8443, cert: join(REPO_ROOT, 'pki', 'eim-stub.pem'), key: join(REPO_ROOT, 'pki', 'eim-stub.key'), chunked: false, delay: 0, log: '' };
const argv = process.argv.slice(2);
for (let i = 0; i < argv.length; i++) {
  const a = argv[i];
  if (a === '--host') opt.host = argv[++i];
  else if (a === '--port') opt.port = Number(argv[++i]);
  else if (a === '--cert') opt.cert = argv[++i];
  else if (a === '--key') opt.key = argv[++i];
  else if (a === '--chunked') opt.chunked = true;
  else if (a === '--delay') opt.delay = Number(argv[++i]);
  else if (a === '--log') opt.log = argv[++i];
  else { console.error(`unknown argument ${a}`); process.exit(2); }
}

const ASN1_CT = 'application/x-gsma-rsp-asn1';
const ADMIN_PROTOCOL = 'gsma/rsp/v1.3.0';
const hex = (b) => Buffer.from(b).toString('hex').toUpperCase().replace(/(..)/g, '$1 ').trim();
const der = (s) => Buffer.from(s.replace(/\s+/g, ''), 'hex');

const RESPONSES = {
  BF4F: { status: 200, body: der('BF 4F 03 02 01 01'), name: 'GetEimPackageResponse eimPackageError noEimPackageAvailable (1)' },
  BF50: { status: 200, body: der('BF 50 02 30 00'), name: 'ProvideEimPackageResultResponse emptyResponse' },
  BF3D: { status: 204, body: null, name: 'HandleNotificationEsipa -> 204 No Content' },
};
const OTHER = { status: 200, body: der('BF 4F 03 02 01 7F'), name: 'GetEimPackageResponse eimPackageError undefinedError (127)' };

function say(kind, fields) {
  const line = JSON.stringify({ time: new Date().toISOString(), kind, ...fields });
  console.log(line);
  if (opt.log) appendFileSync(opt.log, line + '\n');
}

let tls;
try {
  tls = { cert: readFileSync(opt.cert), key: readFileSync(opt.key) };
} catch (e) {
  console.error(`eim-stub: cannot read ${opt.cert} / ${opt.key} (${e.message}) — run pki\\make-test-pki.bat first`);
  process.exit(1);
}

const server = createHttpsServer({
  ...tls,
  minVersion: 'TLSv1.2',
  // the stub does not pin suites: the real eIM is a normal server and mitmproxy's defaults satisfy SGP.32 §2.6.3.2
  SNICallback: (servername, cb) => { pendingSni = servername; cb(null, undefined); },
}, onRequest);

let pendingSni = null;
server.on('secureConnection', (socket) => {
  const sni = socket.servername || pendingSni || null;
  pendingSni = null;
  socket.esipaSni = sni;
  say('tls', { from: `${socket.remoteAddress}:${socket.remotePort}`, sni, version: socket.getProtocol(), cipher: socket.getCipher()?.name, alpn: socket.alpnProtocol || null });
});
server.on('tlsClientError', (err, socket) => say('tls-error', { from: socket?.remoteAddress, error: err.message }));

function onRequest(req, res) {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    const body = Buffer.concat(chunks);
    const leaked = Object.keys(req.headers).filter((h) => /^(x-tls-|x-client-|x-request-id$)/.test(h));
    const contentType = req.headers['content-type'] || null;
    const first = body[0];
    const root = body.length >= 2 && first === 0xbf ? hex(body.subarray(0, 2)).replace(' ', '') : (first === 0xa2 || first === 0x30 ? hex(body.subarray(0, 1)) : null);
    const asn1 = root !== null;
    const chosen = asn1 ? (RESPONSES[root] || OTHER) : { status: 400, body: Buffer.from('eim-stub: the body is not an ASN.1 ESipa message\n'), name: 'not ASN.1' };
    say('request', {
      from: `${req.socket.remoteAddress}:${req.socket.remotePort}`, sni: req.socket.esipaSni ?? null, httpVersion: req.httpVersion,
      method: req.method, path: req.url, host: req.headers.host || null, contentType,
      adminProtocol: req.headers['x-admin-protocol'] || null, userAgent: req.headers['user-agent'] || null,
      contentLength: req.headers['content-length'] ?? null, transferEncoding: req.headers['transfer-encoding'] ?? null,
      acceptEncoding: req.headers['accept-encoding'] ?? null, connection: req.headers.connection ?? null,
      bodyBytes: body.length, bodyHead: hex(body.subarray(0, 16)), root, leakedFrontHeaders: leaked, answer: chosen.name, status: chosen.status,
    });
    const send = () => {
      res.setHeader('X-Admin-Protocol', ADMIN_PROTOCOL);
      res.setHeader('Server', 'eim-stub');
      if (chosen.status === 204) { res.writeHead(204); res.end(); return; }
      res.setHeader('Content-Type', chosen.status === 200 ? ASN1_CT : 'text/plain; charset=utf-8');
      if (opt.chunked) { res.setHeader('Transfer-Encoding', 'chunked'); res.writeHead(chosen.status); res.write(chosen.body); res.end(); return; }
      res.setHeader('Content-Length', chosen.body.length);
      res.writeHead(chosen.status);
      res.end(chosen.body);
    };
    if (opt.delay > 0) setTimeout(send, opt.delay); else send();
  });
}

server.listen(opt.port, opt.host, () => {
  say('listening', { address: `${opt.host}:${opt.port}`, cert: opt.cert, chunked: opt.chunked, delay: opt.delay });
});
server.on('error', (e) => { console.error(`eim-stub: ${e.message}`); process.exit(1); });
