/**
 * The lab's DNS responder (PLAN.md §4.6): a zero-dependency node:dgram
 * server bound to the Wi-Fi address only (never 0.0.0.0) that answers the
 * eUICC's own queries.
 *
 *   A    <eimFqdn>  → [bearer] proxy_ip, TTL 60, flags QR/AA/RD/RA, one RR with the C0 0C name pointer
 *   AAAA <eimFqdn>  → NOERROR / NODATA (the real eUICC asked AAAA first, then A, and accepted exactly that)
 *   anything else   → forwarded to the upstream resolver, SERVFAIL after 2 s
 *   shadow mode     → eimFqdn is also asked upstream; the real answer is recorded and never used
 *
 * The upstream is the DNS of the interface that owns bind_ip (Windows:
 * Get-NetIPAddress → InterfaceIndex → Get-DnsClientServerAddress, never an
 * adapter alias; elsewhere the first nameserver of /etc/resolv.conf), 1.1.1.1
 * only when the interface has none (logged). An optional TCP/53 listener
 * ([dns] tcp = on) serves a client that retries over TCP on truncation.
 *
 * Every query yields one event { id, from, qname, qtype, answer, source:
 * 'local' | 'forwarded' | 'shadow', rcode, ms, queryHex, answerHex, flags, ttl }
 * that the bridge streams (SSE `dns`) and appends to the session's dns.jsonl.
 */
import dgram from 'node:dgram';
import net from 'node:net';
import { readFileSync } from 'node:fs';
import { networkInterfaces } from 'node:os';
import { spawnSync } from 'node:child_process';

export const QTYPES = { 1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 41: 'OPT', 64: 'SVCB', 65: 'HTTPS', 255: 'ANY' };
export const RCODES = { 0: 'NOERROR', 1: 'FORMERR', 2: 'SERVFAIL', 3: 'NXDOMAIN', 4: 'NOTIMP', 5: 'REFUSED' };

// ---- codec

/** The header and first question of a DNS message; null when it is not one. */
export function parseQuery(buf) {
  if (buf.length < 12) return null;
  const id = buf.readUInt16BE(0);
  const flags = buf.readUInt16BE(2);
  const qdcount = buf.readUInt16BE(4);
  if (qdcount < 1) return null;
  let pos = 12;
  const labels = [];
  for (let guard = 0; guard < 64; guard++) {
    if (pos >= buf.length) return null;
    const len = buf[pos++];
    if (len === 0) break;
    if ((len & 0xc0) === 0xc0) return null;            // a pointer in a question is not something a client sends
    if (len > 63 || pos + len > buf.length) return null;
    labels.push(buf.subarray(pos, pos + len).toString('latin1'));
    pos += len;
  }
  if (pos + 4 > buf.length) return null;
  const qtype = buf.readUInt16BE(pos);
  const qclass = buf.readUInt16BE(pos + 2);
  return { id, flags, qr: (flags >> 15) & 1, opcode: (flags >> 11) & 0xf, rd: (flags >> 8) & 1, qname: labels.join('.'), qtype, qclass, questionEnd: pos + 4, questionBytes: buf.subarray(12, pos + 4) };
}

/** A response to `q`: the question echoed, `answers` as A/AAAA RRs pointing at the question name (C0 0C). */
export function buildResponse(q, { rcode = 0, answers = [], ttl = 60, aa = true, ra = true }) {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(q.id, 0);
  const flags = (1 << 15) | (q.opcode << 11) | (aa ? 1 << 10 : 0) | (q.rd ? 1 << 8 : 0) | (ra ? 1 << 7 : 0) | (rcode & 0xf);
  header.writeUInt16BE(flags, 2);
  header.writeUInt16BE(1, 4);
  header.writeUInt16BE(answers.length, 6);
  header.writeUInt16BE(0, 8);
  header.writeUInt16BE(0, 10);
  const rrs = answers.map((a) => {
    const data = a.type === 1 ? Buffer.from(a.address.split('.').map(Number)) : Buffer.from(a.address.split(':').map((x) => x.padStart(4, '0')).join(''), 'hex');
    const rr = Buffer.alloc(12 + data.length);
    rr.writeUInt16BE(0xc00c, 0);
    rr.writeUInt16BE(a.type, 2);
    rr.writeUInt16BE(1, 4);
    rr.writeUInt32BE(ttl, 6);
    rr.writeUInt16BE(data.length, 10);
    data.copy(rr, 12);
    return rr;
  });
  return Buffer.concat([header, q.questionBytes, ...rrs]);
}

/** The A / AAAA addresses and the TTL found in a response (for the shadow answer and the event). */
export function summarizeAnswer(buf) {
  const out = { rcode: buf.length >= 4 ? buf[3] & 0xf : 2, addresses: [], ttl: null, ancount: 0, flags: buf.length >= 4 ? buf.readUInt16BE(2) : 0 };
  if (buf.length < 12) return out;
  const qd = buf.readUInt16BE(4);
  out.ancount = buf.readUInt16BE(6);
  let pos = 12;
  const skipName = () => {
    for (let guard = 0; guard < 128 && pos < buf.length; guard++) {
      const len = buf[pos];
      if (len === 0) { pos++; return; }
      if ((len & 0xc0) === 0xc0) { pos += 2; return; }
      pos += 1 + len;
    }
  };
  for (let i = 0; i < qd; i++) { skipName(); pos += 4; }
  for (let i = 0; i < out.ancount && pos + 10 <= buf.length; i++) {
    skipName();
    const type = buf.readUInt16BE(pos);
    const ttl = buf.readUInt32BE(pos + 4);
    const len = buf.readUInt16BE(pos + 8);
    pos += 10;
    const data = buf.subarray(pos, pos + len);
    pos += len;
    if (out.ttl === null) out.ttl = ttl;
    if (type === 1 && data.length === 4) out.addresses.push([...data].join('.'));
    else if (type === 28 && data.length === 16) out.addresses.push(data.toString('hex').match(/.{4}/g).join(':').replace(/(^|:)0+(?=[0-9a-f])/g, '$1'));
  }
  return out;
}

const hex = (buf) => Buffer.from(buf).toString('hex').toUpperCase();

// ---- upstream resolution

/** The DNS server of the interface that owns bindIp (PLAN §4.6), or null; `info` says where it came from. */
export function upstreamFor(bindIp, { platform = process.platform, run = spawnSync, resolvConf = '/etc/resolv.conf' } = {}) {
  if (platform === 'win32') {
    const cmd = `$a = Get-NetIPAddress -IPAddress '${bindIp}' -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1; if ($a) { $d = Get-DnsClientServerAddress -InterfaceIndex $a.InterfaceIndex -AddressFamily IPv4 | Select-Object -ExpandProperty ServerAddresses; Write-Output ("$($a.InterfaceIndex)|$($a.InterfaceAlias)|" + ($d -join ',')) }`;
    const r = run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', cmd], { encoding: 'utf8', windowsHide: true, timeout: 15000 });
    const line = String(r.stdout || '').trim();
    if (r.status !== 0 || !line) return { server: null, info: `no interface owns ${bindIp}` };
    const [index, alias, servers] = line.split('|');
    const list = (servers || '').split(',').map((s) => s.trim()).filter(Boolean);
    return list.length ? { server: list[0], info: `interface ${index} (${alias})`, all: list } : { server: null, info: `no DNS server on interface ${index} (${alias})` };
  }
  try {
    const servers = readFileSync(resolvConf, 'utf8').split(/\r?\n/).map((l) => /^\s*nameserver\s+(\S+)/.exec(l)?.[1]).filter((s) => s && /^\d+\.\d+\.\d+\.\d+$/.test(s));
    return servers.length ? { server: servers[0], info: resolvConf, all: servers } : { server: null, info: `no nameserver in ${resolvConf}` };
  } catch {
    return { server: null, info: `${resolvConf} not readable` };
  }
}

/** True when ip is one of this host's IPv4 addresses (127.0.0.1 counts). */
export function isLocalAddress(ip) {
  if (ip === '127.0.0.1') return true;
  return Object.values(networkInterfaces()).some((list) => (list || []).some((a) => a.family === 'IPv4' && a.address === ip));
}

// ---- the responder

export class DnsResponder {
  /**
   * @param {{ bindIp: string, port?: number, fqdn: string, answerIp: string, ttl?: number, upstream?: string, shadow?: boolean, tcp?: boolean,
   *           timeoutMs?: number, onEvent?: (e: object) => void, log?: (line: string) => void, platform?: string }} opts
   */
  constructor({ bindIp, port = 53, fqdn, answerIp, ttl = 60, upstream = 'auto', shadow = true, tcp = false, timeoutMs = 2000, onEvent = () => undefined, log = () => undefined, platform = process.platform }) {
    this.bindIp = bindIp;
    this.port = port;
    this.fqdn = String(fqdn).toLowerCase().replace(/\.$/, '');
    this.answerIp = answerIp;
    this.ttl = ttl;
    this.upstreamSetting = upstream;
    this.shadow = shadow;
    this.tcp = tcp;
    this.timeoutMs = timeoutMs;
    this.onEvent = onEvent;
    this.log = log;
    this.platform = platform;
    this.state = 'off';          // off | running | failed
    this.error = '';
    this.upstream = null;
    this.upstreamInfo = '';
    this.socket = null;
    this.tcpServer = null;
    this.counts = { queries: 0, local: 0, forwarded: 0, shadow: 0, servfail: 0 };
    this.nextId = 1;
  }

  resolveUpstream() {
    if (this.upstreamSetting && this.upstreamSetting !== 'auto') { this.upstream = this.upstreamSetting; this.upstreamInfo = 'lab.ini [dns] upstream'; return; }
    const u = upstreamFor(this.bindIp, { platform: this.platform });
    if (u.server) { this.upstream = u.server; this.upstreamInfo = u.info; }
    else { this.upstream = '1.1.1.1'; this.upstreamInfo = `${u.info} — forwarding to 1.1.1.1; LAN-only names will not resolve`; this.log(`DNS: ${this.upstreamInfo}`); }
  }

  /** Binds; resolves to { ok, error? }. EACCES / EADDRINUSE are reported as "port held" (PLAN §4.6 Windows pitfalls). */
  start() {
    if (this.socket) return Promise.resolve({ ok: true });
    if (!isLocalAddress(this.bindIp)) {
      this.state = 'failed';
      this.error = `${this.bindIp} is not an address of this PC — set \`[front] bind_ip = auto\`, or fix lab.ini and network.ini`;
      return Promise.resolve({ ok: false, error: this.error });
    }
    this.resolveUpstream();
    return new Promise((resolve) => {
      const socket = dgram.createSocket('udp4');
      socket.on('error', (err) => {
        this.state = 'failed';
        this.error = this.describeBindError(err);
        this.log(`DNS: ${this.error}`);
        try { socket.close(); } catch { /* not bound */ }
        if (this.socket === socket) this.socket = null;
        resolve({ ok: false, error: this.error });
      });
      socket.on('message', (msg, rinfo) => this.handle(msg, rinfo, (answer) => socket.send(answer, rinfo.port, rinfo.address)));
      socket.bind(this.port, this.bindIp, () => {
        this.socket = socket;
        this.state = 'running';
        this.error = '';
        this.log(`DNS responder on ${this.bindIp}:${this.port} — ${this.fqdn} → ${this.answerIp} (TTL ${this.ttl}), others → ${this.upstream} (${this.upstreamInfo})${this.shadow ? ', shadow on' : ''}`);
        if (this.tcp) this.startTcp();
        resolve({ ok: true });
      });
    });
  }

  startTcp() {
    const server = net.createServer((conn) => {
      let buf = Buffer.alloc(0);
      conn.on('data', (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        while (buf.length >= 2) {
          const len = buf.readUInt16BE(0);
          if (buf.length < 2 + len) break;
          const msg = buf.subarray(2, 2 + len);
          buf = buf.subarray(2 + len);
          this.handle(msg, { address: conn.remoteAddress, port: conn.remotePort, tcp: true }, (answer) => {
            const out = Buffer.alloc(2 + answer.length);
            out.writeUInt16BE(answer.length, 0);
            answer.copy(out, 2);
            conn.write(out);
          });
        }
      });
      conn.on('error', () => undefined);
    });
    server.on('error', (err) => this.log(`DNS TCP listener: ${this.describeBindError(err)}`));
    server.listen(this.port, this.bindIp, () => this.log(`DNS TCP listener on ${this.bindIp}:${this.port}`));
    this.tcpServer = server;
  }

  describeBindError(err) {
    const code = err.code || '';
    if (code === 'EACCES' || code === 'EADDRINUSE' || /10013/.test(err.message)) {
      return `UDP ${this.bindIp}:${this.port} is held (${code || '10013'}) — on Windows this is svchost (SharedAccess / Internet Connection Sharing, started by Mobile hotspot, WSL 2 NAT or the Hyper-V Default Switch) binding 0.0.0.0:53 as LocalSystem: a specific-address bind by another account fails with WSAEACCES. Either \`Stop-Service SharedAccess\` from an elevated prompt for the session (this cuts WSL 2 / Hyper-V Default Switch / hotspot connectivity while stopped) or set \`lab.ini [dns] port = 5300\` and \`network.ini [policy] dns = redirect\` so the emulator sends the eUICC's UDP/53 channel to the responder on the alternate port (rows flagged amber).`;
    }
    if (code === 'EADDRNOTAVAIL') return `${this.bindIp} is not an address of this PC (${code}) — set \`[front] bind_ip = auto\`, or fix lab.ini and network.ini`;
    return `cannot bind UDP ${this.bindIp}:${this.port}: ${err.message}`;
  }

  /** One query: local answer, forwarding or shadow, then the event. */
  handle(msg, rinfo, reply) {
    const t0 = process.hrtime.bigint();
    const q = parseQuery(msg);
    const base = { id: this.nextId++, time: Date.now(), from: `${rinfo.address}:${rinfo.port}${rinfo.tcp ? ' (TCP)' : ''}`, queryHex: hex(msg) };
    this.counts.queries++;
    if (!q || q.qr === 1) {
      this.emit({ ...base, dnsId: q?.id ?? null, qname: q?.qname ?? '', qtype: q ? QTYPES[q.qtype] ?? String(q.qtype) : '?', answer: '', source: 'local', rcode: 'FORMERR', ms: 0, answerHex: '' });
      return;
    }
    const ms = () => Number(process.hrtime.bigint() - t0) / 1e6;
    const qtypeName = QTYPES[q.qtype] ?? String(q.qtype);
    if (q.qname.toLowerCase() === this.fqdn && q.qclass === 1) {
      const answers = q.qtype === 1 ? [{ type: 1, address: this.answerIp }] : [];
      const response = buildResponse(q, { answers, ttl: this.ttl });
      reply(response);
      this.counts.local++;
      const event = { ...base, dnsId: q.id, qname: q.qname, qtype: qtypeName, answer: answers.length ? this.answerIp : 'NODATA', source: 'local', rcode: 'NOERROR', ttl: answers.length ? this.ttl : null, flags: 'QR AA RD RA', ms: ms(), answerHex: hex(response) };
      if (this.shadow) {
        this.forward(msg).then((real) => {
          this.counts.shadow++;
          const sum = real ? summarizeAnswer(real) : null;
          event.shadow = sum ? { rcode: RCODES[sum.rcode] ?? String(sum.rcode), addresses: sum.addresses, ttl: sum.ttl, upstream: this.upstream, answerHex: hex(real) } : { rcode: 'SERVFAIL', addresses: [], ttl: null, upstream: this.upstream, answerHex: '' };
          this.emit(event);
        });
      } else this.emit(event);
      return;
    }
    this.forward(msg).then((real) => {
      if (real) {
        reply(real);
        this.counts.forwarded++;
        const sum = summarizeAnswer(real);
        this.emit({ ...base, dnsId: q.id, qname: q.qname, qtype: qtypeName, answer: sum.addresses.join(', ') || (sum.ancount ? `${sum.ancount} record(s)` : RCODES[sum.rcode] ?? 'NODATA'), source: 'forwarded', upstream: this.upstream, rcode: RCODES[sum.rcode] ?? String(sum.rcode), ttl: sum.ttl, flags: flagsText(sum.flags), ms: ms(), answerHex: hex(real) });
      } else {
        const response = buildResponse(q, { rcode: 2, aa: false });
        reply(response);
        this.counts.servfail++;
        this.emit({ ...base, dnsId: q.id, qname: q.qname, qtype: qtypeName, answer: `SERVFAIL — ${this.upstream} did not answer within ${this.timeoutMs} ms`, source: 'forwarded', upstream: this.upstream, rcode: 'SERVFAIL', ttl: null, flags: 'QR RD RA', ms: ms(), answerHex: hex(response) });
      }
    });
  }

  /** Sends the query to the upstream over UDP; resolves to the answer or null after timeoutMs. */
  forward(msg) {
    return new Promise((resolve) => {
      const [host, portText] = String(this.upstream).split(':');
      const port = Number(portText) || 53;
      const s = dgram.createSocket('udp4');
      const timer = setTimeout(() => { try { s.close(); } catch { /* closed */ } resolve(null); }, this.timeoutMs);
      s.on('message', (answer) => { clearTimeout(timer); try { s.close(); } catch { /* closed */ } resolve(answer); });
      s.on('error', () => { clearTimeout(timer); try { s.close(); } catch { /* closed */ } resolve(null); });
      s.send(msg, port, host, (err) => { if (err) { clearTimeout(timer); try { s.close(); } catch { /* closed */ } resolve(null); } });
    });
  }

  emit(event) {
    try { this.onEvent(event); } catch (e) { this.log(`DNS event handler: ${e.message}`); }
  }

  stop() {
    const was = this.state === 'running';
    try { this.socket?.close(); } catch { /* closed */ }
    try { this.tcpServer?.close(); } catch { /* closed */ }
    this.socket = null;
    this.tcpServer = null;
    this.state = 'off';
    this.error = '';
    if (was) this.log(`DNS responder on ${this.bindIp}:${this.port} stopped`);
    return { ok: true };
  }

  snapshot() {
    return { state: this.state, bind: this.state === 'running' ? `${this.bindIp}:${this.port}` : null, port: this.port, fqdn: this.fqdn, answers: this.answerIp, upstream: this.upstream, upstreamInfo: this.upstreamInfo, shadow: this.shadow, tcp: this.tcp, queries: this.counts.queries, counts: { ...this.counts }, error: this.error };
  }
}

function flagsText(flags) {
  const out = [];
  if (flags & 0x8000) out.push('QR');
  if (flags & 0x0400) out.push('AA');
  if (flags & 0x0200) out.push('TC');
  if (flags & 0x0100) out.push('RD');
  if (flags & 0x0080) out.push('RA');
  return out.join(' ');
}
