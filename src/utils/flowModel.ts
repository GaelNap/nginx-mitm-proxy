/**
 * The ESipa exchanges as the page sees them (PLAN.md §4.3, §4.4): the addon's
 * records (one per request, response or error, schema 1) paired by flowId
 * into exchanges, the result pill of each exchange and the rule that blames
 * the component that produced an answer — the eIM, nginx or mitmproxy.
 */

/** One record of esipa_tap.py, as the bridge forwards it (SSE `flow` event, GET /flows, flows.jsonl). */
export interface FlowRecord {
  schema: number;
  n?: number;
  dropped?: number;
  flowId: string;
  phase: 'request' | 'response' | 'error';
  /** Seconds since the epoch, as Python's time.time(). */
  ts: number;
  /** Leg A facts lifted from nginx's headers (null when the request did not come through nginx). */
  front: Record<string, string | null> | null;
  method: string | null;
  path: string | null;
  host: string | null;
  status: number | null;
  reason?: string | null;
  httpVersion?: string;
  headers: [string, string][];
  contentType: string | null;
  tStart?: number | null;
  tEnd?: number | null;
  size: number;
  /** Base64 of the exact bytes; '' for a 204 and when bodyTruncated. */
  bodyB64: string;
  bodyTruncated?: boolean;
  bodyFile?: string | null;
  client?: (string | number)[];
  server?: {
    peer: (string | number)[];
    sni: string | null;
    tls: string | null;
    cipher: string | null;
    alpn: string;
    tlsSetup: number | null;
    certChainB64: string[];
  };
  /** The error record's message (mitmproxy), or the bridge's sentence for a 502/504 without ingest record. */
  error?: string | null;
  /** 'nginx' on the rows the bridge builds from the access log. */
  origin?: 'nginx';
  /** How the bridge got it: the addon's POST, the flows.jsonl tail, or the nginx log rule. */
  via?: 'post' | 'file' | 'nginx-log';
  /** The nginx access-log line behind a bridge-built row. */
  access?: Record<string, unknown>;
}

/** Who produced the answer of an exchange. */
export type FlowOrigin = 'eIM' | 'nginx' | 'mitmproxy' | 'pending';

export interface Exchange {
  flowId: string;
  /** Order of first appearance (the bridge's seq of the first record). */
  seq: number;
  request: FlowRecord | null;
  response: FlowRecord | null;
  error: FlowRecord | null;
  origin: FlowOrigin;
}

export type ResultTone = 'ok' | 'ko' | 'warn' | 'neutral';

export interface Result {
  text: string;
  tone: ResultTone;
  title?: string;
}

/** A request pending longer than nginx's proxy_read_timeout has no answer coming. */
export const PENDING_TIMEOUT_MS = 300_000;

const thousands = (n: number) => String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ' ');
/** "2 075 B". */
export const byteCountText = (n: number) => `${thousands(n)} B`;

/** Folds one record into the exchange map (a new map is returned so that React sees the change). */
export function mergeRecord(flows: Map<string, Exchange>, record: FlowRecord, seq: number): Map<string, Exchange> {
  const next = new Map(flows);
  const prev = next.get(record.flowId);
  const exchange: Exchange = prev ? { ...prev } : { flowId: record.flowId, seq, request: null, response: null, error: null, origin: 'pending' };
  exchange[record.phase] = record;
  exchange.origin = originOf(exchange);
  next.set(record.flowId, exchange);
  return next;
}

export function pairRecords(records: FlowRecord[]): Exchange[] {
  let flows = new Map<string, Exchange>();
  records.forEach((r, i) => { flows = mergeRecord(flows, r, i + 1); });
  return [...flows.values()].sort((a, b) => a.seq - b.seq);
}

/** An exchange built by the bridge from a flows.jsonl-style exchange object (GET /flows). */
export function fromBridgeExchange(x: { flowId: string; seq: number; request: FlowRecord | null; response: FlowRecord | null; error: FlowRecord | null }): Exchange {
  const exchange: Exchange = { flowId: x.flowId, seq: x.seq, request: x.request, response: x.response, error: x.error, origin: 'pending' };
  exchange.origin = originOf(exchange);
  return exchange;
}

export function originOf(x: Pick<Exchange, 'request' | 'response' | 'error'>): FlowOrigin {
  if (x.error?.origin === 'nginx') return 'nginx';
  if (x.error) return 'mitmproxy';
  if (x.response) return 'eIM';
  return 'pending';
}

/** The record that carries the HTTP method, path and host: the request, else what there is. */
export const anyRecord = (x: Exchange): FlowRecord | null => x.request ?? x.response ?? x.error;

/**
 * The catalogue sentence (PLAN A.9, §4.2) behind a mitmproxy error record: fact — consequence — fix.
 */
export function explainMitmError(message: string | null | undefined): string {
  const m = message ?? '';
  if (/IP address mismatch/i.test(m)) return `${m} — mitmproxy verified the eIM's certificate against an IP instead of eimFqdn: the addon's esipa_sni option is empty; the bridge sets it from lab.ini [eim] fqdn (restart mitmdump from the Proxy tab).`;
  if (/hostname mismatch|doesn't match|does not match/i.test(m)) return `${m} — the eIM's certificate carries another name than lab.ini [eim] fqdn: check the SAN of the real CERT.EIM.TLS and the fqdn.`;
  if (/unable to get (local )?issuer|self.signed|certificate verify failed|verify failed/i.test(m)) return `${m} — lab.ini [eim] trusted_ca does not reach the eIM's chain: against the stand-in it is ci-root.pem, against the real eIM the eIM's CI certificate copied into pki/.`;
  if (/Connection refused|ECONNREFUSED/i.test(m)) return `${m} — nothing listens at lab.ini [eim] upstream: the eIM is stopped, the Wi-Fi is down, or the stand-in (node tools/eim-stub.mjs) is not running.`;
  if (/timed out|timeout/i.test(m)) return `${m} — the eIM did not answer in time: Wi-Fi, firewall, or the eIM itself.`;
  if (/Name or service not known|getaddrinfo|resolve/i.test(m)) return `${m} — the PC cannot resolve lab.ini [eim] upstream: use the eIM's IP in upstream (the addon still sends eimFqdn as SNI).`;
  if (/unrecognized_name|unrecognized name/i.test(m)) return `${m} — the real eIM refused the SNI mitmproxy sent (leg B): lab.ini [eim] fqdn is not a name this eIM serves.`;
  return m || 'mitmproxy could not reach the eIM';
}

/** The ESipa result pill of PLAN §4.4 (HTTP 200, 204, 4xx/5xx, 502 · nginx, 502 · mitmproxy, timeout, pending). */
export function exchangeResult(x: Exchange, now = Date.now()): Result {
  if (x.error?.origin === 'nginx') {
    const status = x.error.status ?? 502;
    return { text: `HTTP ${status} · nginx`, tone: 'ko', title: x.error.error ?? '' };
  }
  if (x.error) {
    return { text: 'HTTP 502 · mitmproxy', tone: 'ko', title: explainMitmError(x.error.error) };
  }
  if (x.response) {
    const s = x.response.status ?? 0;
    if (s === 204) return { text: 'HTTP 204 · notification acknowledged', tone: 'ok', title: 'The eIM answered HTTP/1.1 204 No Content — the normal answer to a HandleNotificationEsipa' };
    if (s >= 200 && s < 300) return { text: `HTTP ${s}`, tone: 'ok' };
    return { text: `HTTP ${s}`, tone: 'ko', title: `The eIM answered ${s}${x.response.reason ? ` ${x.response.reason}` : ''}` };
  }
  const started = x.request ? x.request.ts * 1000 : now;
  if (now - started > PENDING_TIMEOUT_MS) return { text: 'timeout', tone: 'ko', title: 'No response within proxy_read_timeout (300 s)' };
  return { text: 'waiting for the eIM', tone: 'warn' };
}

/** The ESipa path of a request: "/gsma/rsp2/asn1". */
export const pathOf = (x: Exchange) => anyRecord(x)?.path ?? '';
export const hostOf = (x: Exchange) => anyRecord(x)?.host ?? '';

/** Round trip of an exchange in ms (request start to response end), undefined while pending. */
export function roundTripMs(x: Exchange): number | undefined {
  const a = x.request?.tStart ?? x.request?.ts;
  const b = x.response?.tEnd ?? x.response?.ts ?? x.error?.ts;
  return a && b && b >= a ? Math.round((b - a) * 1000) : undefined;
}

/** "10:15:00.580" from a record's time (seconds since the epoch). */
export function clockOf(seconds: number | null | undefined): string {
  if (!seconds) return '';
  const d = new Date(seconds * 1000);
  const p = (n: number, w = 2) => String(n).padStart(w, '0');
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${p(d.getMilliseconds(), 3)}`;
}

/** The header value of a record, case-insensitively. */
export function headerOf(record: FlowRecord | null, name: string): string | undefined {
  if (!record) return undefined;
  const lower = name.toLowerCase();
  const hit = record.headers.find(([k]) => k.toLowerCase() === lower);
  return hit?.[1];
}

/** The eUICC-side TLS facts of an exchange as one line: "TLSv1.2 · ECDHE-ECDSA-AES128-GCM-SHA256 · prime256v1 · SNI eim.test.example". */
export function frontTlsText(record: FlowRecord | null): string {
  const f = record?.front;
  if (!f || !f['x-tls-protocol']) return '';
  return [f['x-tls-protocol'], f['x-tls-cipher'], f['x-tls-curve'], f['x-tls-sni'] ? `SNI ${f['x-tls-sni']}` : ''].filter(Boolean).join(' · ');
}

/** The eIM-side TLS facts, present on the response (and error) record only (connection_strategy=lazy). */
export function serverTlsText(x: Exchange): string {
  const s = x.response?.server ?? x.error?.server;
  if (!s || !s.tls) return '';
  const peer = s.peer.length ? `${s.peer[0]}:${s.peer[1]}` : '';
  return [s.tls, s.cipher, s.sni ? `SNI ${s.sni}` : '', peer].filter(Boolean).join(' · ');
}
