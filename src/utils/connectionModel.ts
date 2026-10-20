/**
 * The TLS & HTTP view's unit (PLAN.md §4.4, §4.1): one TCP connection of the
 * eUICC to nginx, with leg A facts from nginx's JSON access log (protocol,
 * cipher, curve, sigalg, SNI, the offered suites and curves, session reused),
 * leg B facts from the addon's `server` block, the exchanges it carried, and
 * a failed handshake quoted from nginx's error log. Connections are keyed by
 * nginx's $connection number when an access-log line is matched through
 * X-Request-ID, else by the client's address and port.
 */
import type { Exchange, FlowRecord } from './flowModel';

/** One line of nginx's `esipa` log format (nginx.conf). */
export interface AccessLine {
  time: number;
  rid: string;
  client: string;
  conn: number;
  connReq: number;
  proto: string;
  cipher: string;
  curve: string;
  sni: string;
  sigalg: string;
  reused: boolean;
  offeredCiphers: string[];
  offeredCurves: string[];
  req: string;
  status: number;
  reqLen: number;
  respBytes: number;
  rt: number;
}

export function parseAccessLine(line: string): AccessLine | null {
  let j: Record<string, unknown>;
  try { j = JSON.parse(line) as Record<string, unknown>; } catch { return null; }
  if (!j || typeof j !== 'object' || typeof j.rid !== 'string') return null;
  const str = (k: string) => (typeof j[k] === 'string' ? (j[k] as string) : '');
  const num = (k: string) => (typeof j[k] === 'number' ? (j[k] as number) : Number(j[k]) || 0);
  const list = (s: string) => s.split(':').filter(Boolean);
  return {
    time: Date.parse(str('ts')) || 0,
    rid: j.rid, client: str('client'), conn: num('conn'), connReq: num('conn_req'),
    proto: str('proto'), cipher: str('cipher'), curve: str('curve'), sni: str('sni'), sigalg: str('sigalg'),
    reused: str('reused') === 'r',
    offeredCiphers: list(str('offered_ciphers')), offeredCurves: list(str('offered_curves')),
    req: str('req'), status: num('status'), reqLen: num('req_len'), respBytes: num('resp_bytes'), rt: num('rt'),
  };
}

/** One line of nginx's error log: "2026/10/18 12:22:25 [info] 11531#0: *7 SSL_do_handshake() failed (…) while SSL handshaking, client: 127.0.0.1, server: 127.0.0.1:443". */
export interface NginxErrorLine {
  time: number;
  level: string;
  /** nginx's connection number ("*7"), when the line carries one. */
  conn: number | null;
  text: string;
  client: string | null;
  server: string | null;
}

const ERROR_LINE = /^(\d{4})\/(\d{2})\/(\d{2}) (\d{2}):(\d{2}):(\d{2}) \[(\w+)\] \d+#\d+:(?: \*(\d+))? (.*)$/;

export function parseNginxErrorLine(line: string): NginxErrorLine | null {
  const m = ERROR_LINE.exec(line);
  if (!m) return null;
  const time = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6])).getTime();
  let text = m[9];
  const client = /, client: ([^,]+)/.exec(text)?.[1] ?? null;
  const server = /, server: ([^,]+)/.exec(text)?.[1] ?? null;
  text = text.replace(/, client: [^,]+/, '').replace(/, server: [^,]+/, '').replace(/, request: .*$/, '');
  return { time, level: m[7], conn: m[8] ? Number(m[8]) : null, text, client, server };
}

/** A handshake that failed: the eUICC's alert or nginx's own refusal (PLAN §4.1 table). */
export const isHandshakeFailure = (e: NginxErrorLine) => /SSL_do_handshake\(\) failed|while SSL handshaking/.test(e.text);

export interface LegA {
  proto: string;
  cipher: string;
  curve: string;
  sni: string;
  sigalg: string;
  reused: boolean | null;
  offeredCiphers: string[];
  offeredCurves: string[];
  /** 'access log' or 'headers' (the X-TLS-* headers lifted by the addon), '' when nothing is known. */
  from: 'access log' | 'headers' | '';
}

export interface LegB {
  peer: string;
  sni: string;
  tls: string;
  cipher: string;
  alpn: string;
  certChainB64: string[];
  tlsSetup: number | null;
}

export interface TcpConnection {
  key: string;
  /** nginx's $connection, when known. */
  conn: number | null;
  /** "192.168.1.10:49152" — the emulator's socket local port identifies the BIP channel (M3). */
  client: string;
  exchanges: Exchange[];
  access: AccessLine[];
  legA: LegA;
  legB: LegB | null;
  firstAt: number;
  lastAt: number;
  /** The nginx error line of a failed handshake (no HTTP ever came). */
  tlsFailure: NginxErrorLine | null;
  /** True after keepalive_s of idleness: nginx closed it (its connection number stops appearing). */
  closedByNginx: boolean;
  /** Bytes in and out of nginx on this connection, from the access log. */
  bytesIn: number;
  bytesOut: number;
}

const ridOf = (r: FlowRecord | null) => r?.front?.['x-request-id'] ?? null;
const clientOf = (r: FlowRecord | null) => {
  const f = r?.front;
  if (f?.['x-client-addr'] && f['x-client-port']) return `${f['x-client-addr']}:${f['x-client-port']}`;
  if (r?.client?.length) return `${r.client[0]}:${r.client[1]}`;
  return '';
};

function legAFrom(access: AccessLine | undefined, record: FlowRecord | null): LegA {
  if (access) return { proto: access.proto, cipher: access.cipher, curve: access.curve, sni: access.sni, sigalg: access.sigalg, reused: access.reused, offeredCiphers: access.offeredCiphers, offeredCurves: access.offeredCurves, from: 'access log' };
  const f = record?.front;
  if (f?.['x-tls-protocol']) return { proto: f['x-tls-protocol'] ?? '', cipher: f['x-tls-cipher'] ?? '', curve: f['x-tls-curve'] ?? '', sni: f['x-tls-sni'] ?? '', sigalg: '', reused: null, offeredCiphers: [], offeredCurves: [], from: 'headers' };
  return { proto: '', cipher: '', curve: '', sni: '', sigalg: '', reused: null, offeredCiphers: [], offeredCurves: [], from: '' };
}

function legBFrom(x: Exchange): LegB | null {
  const s = x.response?.server ?? x.error?.server;
  if (!s || (!s.tls && !s.peer.length)) return null;
  return { peer: s.peer.length ? `${s.peer[0]}:${s.peer[1]}` : '', sni: s.sni ?? '', tls: s.tls ?? '', cipher: s.cipher ?? '', alpn: s.alpn, certChainB64: s.certChainB64 ?? [], tlsSetup: s.tlsSetup };
}

/**
 * Groups exchanges and log lines into connections, newest last. `keepaliveS` is nginx's keepalive_timeout;
 * `now` decides which idle connections nginx has closed by now (live only — pass null for a loaded session);
 * `since` (ms) drops log lines older than the session (the bridge's log ring outlives a session).
 */
export function buildConnections(flows: Exchange[], accessLines: AccessLine[], errorLines: NginxErrorLine[], keepaliveS: number, now: number | null, since = 0): TcpConnection[] {
  if (since) { accessLines = accessLines.filter(a => a.time >= since - 1000); errorLines = errorLines.filter(e => e.time >= since - 1000); }
  const byRid = new Map(accessLines.map(a => [a.rid, a]));
  const byKey = new Map<string, TcpConnection>();
  const fresh = (key: string, conn: number | null, client: string, at: number): TcpConnection => ({ key, conn, client, exchanges: [], access: [], legA: legAFrom(undefined, null), legB: null, firstAt: at, lastAt: at, tlsFailure: null, closedByNginx: false, bytesIn: 0, bytesOut: 0 });
  const seenRids = new Set<string>();

  for (const x of flows) {
    const rec = x.request ?? x.error ?? x.response;
    const rid = ridOf(x.request) ?? ridOf(x.error);
    const access = rid ? byRid.get(rid) : undefined;
    if (rid) seenRids.add(rid);
    const client = access?.client || clientOf(rec);
    const conn = access?.conn ?? null;
    // Keyed by the client's address and port: nginx's $connection restarts at 1 with every master, the ephemeral port does not repeat within a session.
    const key = client ? `client:${client}` : conn !== null ? `conn:${conn}` : `flow:${x.flowId}`;
    const at = (rec?.tStart ?? rec?.ts ?? 0) * 1000;
    let c = byKey.get(key);
    if (!c) { c = fresh(key, conn, client, at); byKey.set(key, c); }
    c.exchanges.push(x);
    if (access) { c.access.push(access); c.bytesIn += access.reqLen; c.bytesOut += access.respBytes; }
    if (!c.legA.from || (c.legA.from === 'headers' && access)) c.legA = legAFrom(access, rec);
    const b = legBFrom(x);
    if (b && (!c.legB || b.tls)) c.legB = b;
    const end = ((x.response?.tEnd ?? x.error?.ts ?? rec?.tEnd ?? rec?.ts ?? 0) * 1000) || at;
    c.firstAt = Math.min(c.firstAt || at, at);
    c.lastAt = Math.max(c.lastAt, end);
  }
  // Access-log lines no addon record matched (the request never reached mitmdump, or the addon dropped it).
  for (const a of accessLines) {
    if (seenRids.has(a.rid)) continue;
    const key = a.client ? `client:${a.client}` : `conn:${a.conn}`;
    let c = byKey.get(key);
    if (!c) { c = fresh(key, a.conn, a.client, a.time); byKey.set(key, c); }
    if (c.conn === null) c.conn = a.conn;
    c.access.push(a); c.bytesIn += a.reqLen; c.bytesOut += a.respBytes;
    if (!c.legA.from) c.legA = legAFrom(a, null);
    c.firstAt = Math.min(c.firstAt || a.time, a.time);
    c.lastAt = Math.max(c.lastAt, a.time);
  }
  // Failed handshakes: one card each, red TLS flag, nothing else on the connection.
  errorLines.filter(isHandshakeFailure).forEach((e, i) => {
    const key = e.conn !== null ? `tls:${e.conn}` : `tls:t${e.time}:${i}`;
    const c = fresh(key, e.conn, e.client ?? '', e.time);
    c.tlsFailure = e;
    byKey.set(key, c);
  });
  const list = [...byKey.values()].sort((a, b) => a.firstAt - b.firstAt);
  if (now !== null && keepaliveS > 0) for (const c of list) c.closedByNginx = !c.tlsFailure && now - c.lastAt > keepaliveS * 1000;
  return list;
}

/** "closed by nginx after 600 s idle" / "idle 12 s · keep-alive 600 s" / "". */
export function idleText(c: TcpConnection, keepaliveS: number, now: number | null): string {
  if (c.tlsFailure || now === null) return '';
  if (c.closedByNginx) return `closed by nginx after ${keepaliveS} s idle`;
  const idle = Math.max(0, Math.round((now - c.lastAt) / 1000));
  return `idle ${idle} s · keep-alive ${keepaliveS} s`;
}

/** The alert name of a failed handshake line, from the §4.1 table, for the red TLS flag's title. */
export function explainHandshakeFailure(text: string): string {
  if (/unknown ca/i.test(text)) return 'alert unknown_ca (48): the served chain does not reach the trust anchor provisioned in the eUICC; check [front] chain and run the s_client line of A.7';
  if (/bad certificate/i.test(text)) return 'alert bad_certificate (42): SAN dNSName ≠ eimFqdn, EKU without serverAuth, or the registeredID entry';
  if (/certificate unknown/i.test(text)) return 'alert certificate_unknown (46): the eUICC rejected the certificate — SAN, EKU or the registeredID entry';
  if (/certificate expired/i.test(text)) return 'alert certificate_expired (45): the eUICC\'s clock against notBefore / notAfter';
  if (/no shared cipher/i.test(text)) return 'no shared cipher: ssl_ciphers, ssl_ecdh_curve ([front] curve) against what the eUICC offered';
  if (/no suitable signature algorithm/i.test(text)) return 'no suitable signature algorithm: SignatureAlgorithms ECDSA+SHA256 against the eUICC\'s list';
  if (/unsupported protocol|version too low|wrong version/i.test(text)) return 'the client asked for a TLS version nginx does not serve (ssl_protocols TLSv1.2)';
  if (/http request|plain http/i.test(text)) return 'a plaintext HTTP request hit the TLS port';
  return 'the handshake failed before any HTTP request — see the §4.1 table';
}
