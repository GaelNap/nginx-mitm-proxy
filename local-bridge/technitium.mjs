/**
 * technitium.mjs — the Technitium DNS Server fallback of PLAN.md §4.6 (`lab.ini [dns] mode = technitium`): the
 * server (bound to the Wi-Fi IP by its own configuration) answers the eUICC's queries from a Primary zone for
 * eimFqdn; this poller logs in to its console API, makes sure the zone and its apex A record exist, checks that the
 * "Query Logs (Sqlite)" DNS app is installed, and polls /api/logs/query once per second into the same `dns` events
 * the in-bridge responder emits (source 'technitium', no query / answer bytes, no 16-bit ID — the correlation chip
 * stays empty in this mode). The API shapes follow Technitium's HTTP API reference (v13+): /api/user/login,
 * /api/zones/list, /api/zones/create, /api/zones/records/add, /api/apps/list, /api/logs/query with the required
 * `name` and `classPath` parameters; to verify against the installed version on the PC.
 */

export const QUERY_LOGS_APP = 'Query Logs (Sqlite)';
export const QUERY_LOGS_CLASS = 'QueryLogsSqlite.App';

export class TechnitiumPoller {
  constructor({ url = 'http://localhost:5380', user = 'admin', pass = '', zone, fqdn, answerIp, ttl = 60, pollMs = 1000, onEvent = () => {}, log = () => {}, fetchFn = globalThis.fetch }) {
    this.url = url.replace(/\/+$/, '');
    this.user = user;
    this.pass = pass;
    this.zone = zone || fqdn;
    this.fqdn = fqdn;
    this.answerIp = answerIp;
    this.ttl = ttl;
    this.pollMs = pollMs;
    this.onEvent = onEvent;
    this.log = log;
    this.fetchFn = fetchFn;
    this.token = '';
    this.timer = null;
    this.state = 'off';
    this.error = '';
    this.lastRow = 0;
    this.seq = 0;
    this.counts = { queries: 0, local: 0, forwarded: 0, shadow: 0, servfail: 0 };
    this.appInstalled = null;
    this.polling = false;
  }

  async api(path, params = {}) {
    const q = new URLSearchParams({ ...(this.token ? { token: this.token } : {}), ...params });
    const res = await this.fetchFn(`${this.url}${path}?${q}`, { method: 'POST' });
    const body = await res.json();
    if (body.status !== 'ok') throw new Error(`${path}: ${body.errorMessage ?? body.status ?? `HTTP ${res.status}`}`);
    return body;
  }

  async start() {
    try {
      const login = await this.api('/api/user/login', { user: this.user, pass: this.pass, includeInfo: 'false' });
      this.token = login.token;
      const zones = await this.api('/api/zones/list');
      const names = (zones.response?.zones ?? []).map((z) => z.name);
      if (!names.includes(this.zone)) {
        await this.api('/api/zones/create', { zone: this.zone, type: 'Primary' });
        this.log(`Technitium: Primary zone ${this.zone} created`);
      }
      const records = await this.api('/api/zones/records/get', { domain: this.fqdn, zone: this.zone, listZone: 'false' }).catch(() => ({ response: { records: [] } }));
      const hasA = (records.response?.records ?? []).some((r) => r.type === 'A' && r.name === this.fqdn && r.rData?.ipAddress === this.answerIp);
      if (!hasA) {
        await this.api('/api/zones/records/add', { domain: this.fqdn, zone: this.zone, type: 'A', ipAddress: this.answerIp, ttl: String(this.ttl), overwrite: 'true' });
        this.log(`Technitium: ${this.fqdn} A ${this.answerIp} (TTL ${this.ttl}) written`);
      }
      const apps = await this.api('/api/apps/list');
      this.appInstalled = (apps.response?.apps ?? []).some((a) => a.name === QUERY_LOGS_APP);
      if (!this.appInstalled) this.log(`Technitium: the "${QUERY_LOGS_APP}" DNS app is not installed — install it from the console's App Store (/api/apps/downloadAndInstall); without it no query reaches the DNS tab`);
      this.state = 'running';
      this.error = '';
      this.timer = setInterval(() => void this.poll(), this.pollMs);
      this.timer.unref?.();
      this.log(`Technitium fallback on ${this.url}: zone ${this.zone}, ${this.fqdn} → ${this.answerIp}, polling ${QUERY_LOGS_APP} every ${this.pollMs} ms`);
      return { ok: true };
    } catch (e) {
      this.state = 'failed';
      this.error = `Technitium at ${this.url}: ${e.message} — is the service running and [dns] technitium_user / technitium_pass right?`;
      return { ok: false, error: this.error };
    }
  }

  async poll() {
    if (this.polling || !this.appInstalled) return;
    this.polling = true;
    try {
      const r = await this.api('/api/logs/query', { name: QUERY_LOGS_APP, classPath: QUERY_LOGS_CLASS, pageNumber: '1', entriesPerPage: '100', descendingOrder: 'true' });
      const entries = [...(r.response?.entries ?? [])].sort((a, b) => a.rowNumber - b.rowNumber);
      for (const e of entries) {
        if (e.rowNumber <= this.lastRow) continue;
        this.lastRow = e.rowNumber;
        const local = (e.qname ?? '').toLowerCase() === this.fqdn.toLowerCase();
        const rcode = String(e.rcode ?? 'NoError').toUpperCase().replace('NOERROR', 'NOERROR');
        this.counts.queries++;
        if (local) this.counts.local++; else this.counts.forwarded++;
        if (rcode === 'SERVFAIL') this.counts.servfail++;
        this.onEvent({ id: ++this.seq, time: Date.parse(e.timestamp) || Date.now(), from: `${e.clientIpAddress ?? '?'}`, dnsId: null, qname: e.qname, qtype: e.qtype, answer: e.answer || (rcode === 'NOERROR' ? 'NODATA' : rcode), source: local ? 'local' : 'forwarded', upstream: 'technitium', rcode, ttl: local ? this.ttl : null, flags: '', ms: 0, queryHex: '', answerHex: '', technitium: { rowNumber: e.rowNumber, protocol: e.protocol, responseType: e.responseType } });
      }
    } catch (e) {
      this.error = `Technitium poll: ${e.message}`;
    } finally {
      this.polling = false;
    }
  }

  stop() {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
    this.state = 'off';
    return { ok: true };
  }

  snapshot() {
    return { state: this.state, bind: `${this.url} (Technitium)`, port: null, fqdn: this.fqdn, answers: this.answerIp, upstream: 'Technitium forwarders', upstreamInfo: this.appInstalled === false ? `${QUERY_LOGS_APP} not installed` : '', queries: this.counts.queries, counts: this.counts, error: this.error };
  }
}
