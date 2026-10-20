/**
 * The proxy bridge's memory of the current session (PLAN.md §4.3, POST /ingest):
 * the addon's records paired by flowId, de-duplicated by flowId + phase,
 * numbered with an in-memory seq, large bodies kept out of the SSE copy, the
 * bounded event backlog that GET /events replays from Last-Event-ID, the log
 * ring buffer, and the two rules that blame nginx: an access-log line with
 * status 502/504 that no ingest record claims within 2 s becomes a red row,
 * and `addonSeenAt` tells how long ago the addon last spoke.
 *
 * Pure in-memory logic, no I/O: proxy-bridge.mjs feeds it and writes nothing
 * here (the addon owns flows.jsonl).
 */

export const ESIPA_SCHEMA = 1;
export const BACKLOG_MAX = 5000;
export const LOG_RING_MAX = 2000;
/** Bodies above this many bytes stay on disk; the SSE copy carries bodyFile + bodyTruncated. */
export const BODY_INLINE_MAX = 256 * 1024;
/** A 502/504 access-log line with no ingest record within this long is nginx's own answer. */
export const NGINX_ERROR_GRACE_MS = 2000;

export class FlowStore {
  constructor({ now = () => Date.now(), bodyFile = () => null } = {}) {
    this.now = now;
    this.bodyFile = bodyFile;
    this.seq = 0;
    this.backlog = [];          // [{ seq, event, data }]
    this.flows = new Map();     // flowId → exchange
    this.order = [];            // flowIds in first-seen order
    this.seen = new Set();      // `${flowId}:${phase}`
    this.logs = [];             // ring buffer of { seq, source, line, time }
    this.addonSeenAt = null;
    this.lastN = null;
    this.gaps = 0;
    this.dropped = 0;
    this.listeners = new Set();
    this.pendingNginxErrors = new Map();   // rid → { timer, line }
    this.ridToFlow = new Map();            // X-Request-ID → flowId
  }

  onEvent(fn) { this.listeners.add(fn); return () => this.listeners.delete(fn); }

  emit(event, data) {
    const entry = { seq: ++this.seq, event, data };
    this.backlog.push(entry);
    if (this.backlog.length > BACKLOG_MAX) this.backlog.shift();
    for (const fn of this.listeners) fn(entry);
    return entry;
  }

  /** Events after `since` (the SSE Last-Event-ID), oldest first. */
  since(seq) { return this.backlog.filter((e) => e.seq > seq); }

  // ---- ingest

  /**
   * One record of the addon (schema 1). Returns { accepted: boolean, exchange }.
   * `via` says how it arrived: 'post' (the addon's POST) or 'file' (the flows.jsonl tail).
   */
  ingest(record, via = 'post') {
    if (!record || typeof record !== 'object') throw new IngestError(400, 'BAD_REQUEST', 'a record must be a JSON object');
    if (record.schema !== ESIPA_SCHEMA) throw new IngestError(409, 'SCHEMA_MISMATCH', `the addon writes schema ${record.schema ?? 'none'}, this bridge reads ${ESIPA_SCHEMA}`);
    const { flowId, phase } = record;
    if (typeof flowId !== 'string' || !['request', 'response', 'error'].includes(phase)) throw new IngestError(400, 'BAD_REQUEST', 'a record needs a flowId and a phase of request, response or error');
    if (via === 'post') {
      this.addonSeenAt = this.now();
      if (typeof record.n === 'number') {
        if (this.lastN !== null && record.n > this.lastN + 1) this.gaps += record.n - this.lastN - 1;
        this.lastN = Math.max(this.lastN ?? 0, record.n);
      }
      if (record.dropped) this.dropped += record.dropped;
    }
    const key = `${flowId}:${phase}`;
    if (this.seen.has(key)) return { accepted: false, exchange: this.flows.get(flowId) };
    this.seen.add(key);

    let exchange = this.flows.get(flowId);
    if (!exchange) {
      exchange = { flowId, seq: 0, request: null, response: null, error: null, origin: null, firstSeen: this.now() };
      this.flows.set(flowId, exchange);
      this.order.push(flowId);
    }
    const copy = this.trim(record, phase);
    exchange[phase] = copy;
    if (phase === 'error') exchange.origin = 'mitmproxy';
    else if (phase === 'response') exchange.origin = 'eIM';
    const rid = record.front?.['x-request-id'];
    if (rid) {
      this.ridToFlow.set(rid, flowId);
      const pending = this.pendingNginxErrors.get(rid);
      if (pending) { clearTimeout(pending.timer); this.pendingNginxErrors.delete(rid); }
    }
    exchange.seq = this.emit('flow', { ...copy, via }).seq;
    return { accepted: true, exchange };
  }

  /** The SSE copy of a record: bodies over BODY_INLINE_MAX replaced by a file reference. */
  trim(record, phase) {
    const copy = { ...record };
    if (typeof copy.bodyB64 === 'string' && copy.size > BODY_INLINE_MAX) {
      copy.bodyB64 = '';
      copy.bodyTruncated = true;
      copy.bodyFile = this.bodyFile(record.flowId, phase);
    }
    return copy;
  }

  // ---- logs

  log(source, line, time = this.now()) {
    const entry = this.emit('log', { source, line, time });
    this.logs.push(entry.data);
    if (this.logs.length > LOG_RING_MAX) this.logs.shift();
    if (source === 'nginx-access') this.watchNginxStatus(line, time);
    return entry;
  }

  /** The 502/504-without-ingest rule (PLAN §4.2, §4.4). */
  watchNginxStatus(line, time) {
    let parsed;
    try { parsed = JSON.parse(line); } catch { return; }
    if (!parsed || typeof parsed !== 'object' || !parsed.rid) return;
    if (parsed.status !== 502 && parsed.status !== 504) return;
    if (this.ridToFlow.has(parsed.rid)) return;        // the addon saw it: a 502 produced by mitmproxy, shown from its error record
    const timer = setTimeout(() => {
      this.pendingNginxErrors.delete(parsed.rid);
      if (this.ridToFlow.has(parsed.rid)) return;
      const flowId = `nginx:${parsed.rid}`;
      const data = {
        schema: ESIPA_SCHEMA, flowId, phase: 'error', ts: time / 1000, origin: 'nginx', status: parsed.status,
        method: (parsed.req || '').split(' ')[0] || null, path: (parsed.req || '').split(' ')[1] || null,
        front: { 'x-request-id': parsed.rid, 'x-tls-protocol': parsed.proto, 'x-tls-cipher': parsed.cipher, 'x-tls-curve': parsed.curve, 'x-tls-sni': parsed.sni, 'x-client-addr': (parsed.client || '').split(':')[0], 'x-client-port': (parsed.client || '').split(':')[1] },
        client: (parsed.client || '').split(':'),
        error: parsed.status === 502
          ? 'HTTP 502 from nginx — mitmdump not reachable on 127.0.0.1:8080; the eUICC received nginx\'s error page instead of an ESipa response'
          : 'HTTP 504 from nginx — mitmdump did not answer within proxy_read_timeout; the eUICC received nginx\'s error page instead of an ESipa response',
        access: parsed,
      };
      const exchange = { flowId, seq: 0, request: null, response: null, error: data, origin: 'nginx', firstSeen: time };
      this.flows.set(flowId, exchange);
      this.order.push(flowId);
      exchange.seq = this.emit('flow', { ...data, via: 'nginx-log' }).seq;
    }, NGINX_ERROR_GRACE_MS);
    timer.unref?.();
    this.pendingNginxErrors.set(parsed.rid, { timer, line });
  }

  // ---- views

  /** The addon's liveness for the mitmproxy card: { addonSeenAt, silentMs, state }. */
  addonStatus(silentAfterMs = 10000) {
    if (this.addonSeenAt === null) return { addonSeenAt: null, silentMs: null, state: 'never' };
    const silentMs = this.now() - this.addonSeenAt;
    return { addonSeenAt: this.addonSeenAt, silentMs, state: silentMs > silentAfterMs ? 'silent' : 'ok' };
  }

  summary() {
    return { count: this.flows.size, lastSeq: this.seq, gaps: this.gaps, dropped: this.dropped };
  }

  /** Every exchange in first-seen order (GET /flows). */
  exchanges() { return this.order.map((id) => this.flows.get(id)); }

  clear() {
    for (const p of this.pendingNginxErrors.values()) clearTimeout(p.timer);
    this.pendingNginxErrors.clear();
    this.flows.clear();
    this.order.length = 0;
    this.seen.clear();
    this.ridToFlow.clear();
    this.backlog.length = 0;
    this.logs.length = 0;
    this.lastN = null;
    this.gaps = 0;
    this.dropped = 0;
  }
}

export class IngestError extends Error {
  constructor(status, error, message) {
    super(message);
    this.status = status;
    this.error = error;
  }
}
