/**
 * cat-emulator.mjs — the mobile equipment and the network for an eUICC in a PC/SC reader (PLAN.md §4.7): TERMINAL
 * PROFILE, STATUS polling, the FETCH → handle → TERMINAL RESPONSE loop, the events the IPAe waits for, real sockets
 * behind OPEN CHANNEL, the DNS server address in the qualifier-09 terminal response, timers, REFRESH by mode, the
 * `93 00` retry rule for envelopes, and the policies of network.ini — flagged `rewritten` when not faithful.
 *
 * The card is an object { transmit(bytes) → Promise<bytes>, reset(cold) → Promise<{ atr }> }: the PC/SC helper on the
 * PC, tools/fake-euicc.mjs in node --test. Every APDU becomes an `apdu` item (card-trace's TraceItem fields plus
 * durationMs and auto), every state change a `cat` event; both go to the callbacks the bridge streams and records.
 */
import net from 'node:net';
import dgram from 'node:dgram';
import * as C from './ctlv-codec.mjs';
import { iniGet } from './ini.mjs';

export const RECEIVE_CHUNK_MAX = 237;        // 36 81 ED … + 37 01 xx fits the 255-byte Lc of a TERMINAL RESPONSE
export const ENVELOPE_RETRY_MS = 500;
export const ENVELOPE_RETRIES = 20;
export const IDLE_AMBER_TICKS = 3;
export const IDLE_OFFER_TICKS = 10;
export const CONNECT_TIMEOUT_MS = 10000;

const pad = (n, w = 2) => String(n).padStart(w, '0');
export const clockOf = (ms) => { const d = new Date(ms); return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}`; };

/** The emulator's settings from network.ini (parsed by ini.mjs) and the lab (bind_ip, dns port, https port). */
export function emulatorSettings(network, lab = {}) {
  const g = (s, k, d) => iniGet(network, s, k, d);
  const profileHex = (name) => g('terminal', name, '').replace(/[^0-9A-Fa-f]/g, '');
  const active = g('terminal', 'profile_active', 'authored') === 'reference' ? 'reference' : 'authored';
  const authored = profileHex('profile') || '2301E961111C0007880000' + '1F42000000' + '4340' + '0000000000000000000000000000' + '03';
  const reference = profileHex('profile_reference') || 'FFFFFFFF7F9F00DFFF03021FE2000000C3FB000704117800710100000038428003';
  const dnsList = g('bearer', 'dns', '').split(/[\s,]+/).filter(Boolean);
  const destination = g('policy', 'destination', 'follow');
  const map = /^map:(.+)$/.exec(destination);
  return {
    profileActive: active,
    profile: C.bytesOf(active === 'reference' ? reference : authored),
    profiles: { authored, reference },
    imei: g('terminal', 'imei', '350295609433943'),
    language: g('terminal', 'language', 'en'),
    pollIntervalS: Number(g('terminal', 'poll_interval_s', '30')) || 30,
    channels: Number(g('terminal', 'channels', '2')) || 2,
    bufferSize: Number(g('terminal', 'buffer_size', '1400')) || 1400,
    forcePolling: g('terminal', 'force_polling', 'off') === 'on',
    plmn: { mcc: g('plmn', 'mcc', '001'), mnc: g('plmn', 'mnc', '01'), tac: g('plmn', 'tac', '0001'), cellId: g('plmn', 'cell_id', '00000001'), accessTechnology: parseInt(g('plmn', 'access_technology', '08'), 16) || 0 },
    locationStatus: C.LOCATION_STATUS[g('plmn', 'location_status', 'normal')] ?? 0,
    apnAccept: g('bearer', 'apn_accept', '*'),
    localIp: g('bearer', 'local_ip', lab.bindIp ?? '192.168.1.10'),
    dns: dnsList.length ? dnsList : [lab.bindIp ?? '192.168.1.10'],
    proxyIp: g('bearer', 'proxy_ip', lab.bindIp ?? '192.168.1.10'),
    policyDestination: map ? 'map' : ['follow', 'force-nginx'].includes(destination) ? destination : 'follow',
    destinationMap: map ? Object.fromEntries(map[1].split(/[,\s]+/).filter(Boolean).map((p) => p.split('=').map((s) => s.trim()))) : {},
    policyDns: ['resolver', 'redirect', 'answer-in-emulator', 'none'].includes(g('policy', 'dns', 'resolver')) ? g('policy', 'dns', 'resolver') : 'resolver',
    bindIp: lab.bindIp ?? '192.168.1.10',
    dnsPort: lab.dnsPort ?? 53,
    httpsPort: lab.httpsPort ?? 443,
    fqdn: lab.fqdn ?? 'eim.test.example',
  };
}

/** True when the terminal profile is not the one the eUICC would see from a real device (§4.7 `not faithful`). */
export const notFaithful = (s) => s.policyDestination !== 'follow' || s.policyDns !== 'resolver' || s.forcePolling || s.profileActive === 'reference';

const SW = { ok: '9000' };
const isProactivePending = (sw1) => sw1 === 0x91;

export class CatEmulator {
  constructor({ card, settings, onApdu = () => {}, onEvent = () => {}, log = () => {}, statusIntervalMs = null, nowFn = Date.now }) {
    this.card = card;
    this.settings = settings;
    this.onApdu = onApdu;
    this.onEvent = onEvent;
    this.log = log;
    this.now = nowFn;
    this.statusIntervalMs = statusIntervalMs;      // tests shorten it; null = poll_interval_s
    this.state = 'idle';
    this.apduId = 0;
    this.queue = Promise.resolve();                 // one APDU at a time
    this.channels = new Map();
    this.timers = new Map();                        // id → { id, seconds, startedAt, handle }
    this.envelopes = [];                            // queued envelopes { bytes, name, retries }
    this.envelopeTimer = null;
    this.statusTimer = null;
    this.pollingOff = false;
    this.pollIntervalS = settings.pollIntervalS;
    this.eventList = [];
    this.statusTicks = 0;
    this.statusSinceProactive = 0;
    this.proactiveCount = 0;
    this.lastProactiveAt = null;
    this.registered = false;
    this.inLoop = false;
    this.lastError = '';
    this.profileSw = '';
    this.counters = { apdus: 0, fetches: 0, envelopes: 0, dataAvailable: 0, retries93: 0 };
    this.idleOffered = false;
  }

  // ---- events ----------------------------------------------------------------------------------------------------

  event(kind, text, extra = {}) {
    const e = { kind, text, time: this.now(), state: this.state, ...extra };
    this.log(`${kind}: ${text}`);
    this.onEvent(e);
    return e;
  }
  setState(state, why = '') {
    if (this.state === state) return;
    const from = this.state;
    this.state = state;
    this.event('state', `${from} → ${state}${why ? ` — ${why}` : ''}`);
  }

  // ---- APDUs -----------------------------------------------------------------------------------------------------

  /** Sends one APDU through the serial queue; resolves { data, sw, sw1, sw2, bytes }. Handles 61 xx / 6C xx itself. */
  transmit(apdu, { auto = false, name } = {}) {
    const run = async () => {
      const t0 = this.now();
      const instructionName = name ?? C.apduInstructionName(apdu);
      let responseBytes;
      try {
        responseBytes = Array.from(await this.card.transmit(apdu));
      } catch (err) {
        this.counters.apdus++;
        this.onApdu({ id: ++this.apduId, kind: 'apdu', source: 'app', instructionName, commandHex: C.hexOf(apdu), responseHex: '', timestamp: t0, formattedTime: clockOf(t0), durationMs: this.now() - t0, auto, error: err.message });
        throw err;
      }
      this.counters.apdus++;
      this.onApdu({ id: ++this.apduId, kind: 'apdu', source: 'app', instructionName, commandHex: C.hexOf(apdu), responseHex: C.hexOf(responseBytes), timestamp: t0, formattedTime: clockOf(t0), durationMs: this.now() - t0, auto });
      let r = C.splitResponse(responseBytes);
      // A TPDU-level reader hands 61 xx / 6C xx to the application (§4.7 APDU layer); an APDU-level reader already resolved them.
      if (r.sw1 === 0x6c && apdu.length === 5) return this.transmitNow(apdu.slice(0, 4).concat([r.sw2]), { auto: true, name: instructionName });
      if (r.sw1 === 0x61) {
        const more = await this.transmitNow(C.getResponseApdu(r.sw2), { auto: true, name: 'GET RESPONSE' });
        r = { ...more, data: [...r.data, ...more.data] };
      }
      return r;
    };
    const p = this.queue.then(run, run);
    this.queue = p.catch(() => {});
    return p;
  }
  /** Inside the queue (for the 6C / 61 follow-ups). */
  async transmitNow(apdu, opts) {
    const t0 = this.now();
    const responseBytes = Array.from(await this.card.transmit(apdu));
    this.counters.apdus++;
    this.onApdu({ id: ++this.apduId, kind: 'apdu', source: 'app', instructionName: opts.name, commandHex: C.hexOf(apdu), responseHex: C.hexOf(responseBytes), timestamp: t0, formattedTime: clockOf(t0), durationMs: this.now() - t0, auto: opts.auto });
    const r = C.splitResponse(responseBytes);
    if (r.sw1 === 0x61) { const more = await this.transmitNow(C.getResponseApdu(r.sw2), { auto: true, name: 'GET RESPONSE' }); return { ...more, data: [...r.data, ...more.data] }; }
    return r;
  }

  // ---- lifecycle -------------------------------------------------------------------------------------------------

  /** TERMINAL PROFILE, then STATUS polling or the FETCH loop (§4.7 state machine). */
  async start() {
    this.stopTimers();
    this.setState('profile-sent', `TERMINAL PROFILE ${this.settings.profileActive} (${this.settings.profile.length} bytes)`);
    const r = await this.transmit(C.terminalProfileApdu(this.settings.profile));
    this.profileSw = r.sw;
    if (isProactivePending(r.sw1)) {
      this.setState('cat-ready', `TERMINAL PROFILE accepted, ${r.sw2} byte(s) of proactive command pending`);
      this.startPolling();
      await this.fetchLoop(r.sw2);
      return { ok: true, sw: r.sw };
    }
    if (r.sw === SW.ok) {
      this.setState('cat-ready', 'TERMINAL PROFILE accepted (90 00) — STATUS polling');
      this.startPolling();
      return { ok: true, sw: r.sw };
    }
    const text = `The card rejected TERMINAL PROFILE (SW ${r.sw.replace(/(..)(..)/, '$1 $2')}) — CAT is not available on this logical channel or protocol; check T=0/T=1 in the reader picker and that no other LPA holds the reader.`;
    this.lastError = text;
    this.event('error', text, { sw: r.sw });
    this.setState('failed', `SW ${r.sw}`);
    return { ok: false, sw: r.sw, error: text };
  }

  /** Stops polling, closes every channel and timer, leaves the card as it is (*Release the eUICC*). */
  async stop(why = 'stopped') {
    this.stopTimers();
    for (const ch of [...this.channels.values()]) this.closeChannel(ch, why);
    this.envelopes = [];
    this.setState('idle', why);
  }

  stopTimers() {
    if (this.statusTimer) clearInterval(this.statusTimer);
    this.statusTimer = null;
    if (this.envelopeTimer) clearTimeout(this.envelopeTimer);
    this.envelopeTimer = null;
    for (const t of this.timers.values()) clearTimeout(t.handle);
    this.timers.clear();
  }

  startPolling() {
    if (this.statusTimer) clearInterval(this.statusTimer);
    if (this.pollingOff) return;
    const ms = this.statusIntervalMs ?? this.pollIntervalS * 1000;
    this.statusTimer = setInterval(() => void this.statusTick().catch((e) => this.lost(e.message)), ms);
    this.statusTimer.unref?.();
  }

  /** One STATUS (§4.7): 90 00 counts an idle tick, 91 xx enters the FETCH loop. */
  async statusTick() {
    if (this.inLoop || this.state === 'idle' || this.state === 'failed' || this.state === 'lost') return;
    const r = await this.transmit(C.statusApdu());
    this.statusTicks++;
    if (isProactivePending(r.sw1)) { await this.fetchLoop(r.sw2); return; }
    this.statusSinceProactive++;
    if (this.statusSinceProactive === IDLE_AMBER_TICKS) this.event('idle', `${this.registered ? `Registered on ${this.settings.plmn.mcc}-${this.settings.plmn.mnc}` : 'Profile sent'} · ${this.statusTicks} STATUS, no proactive command yet — the IPAe has not started a session.`, { ticks: this.statusSinceProactive });
    if (this.statusSinceProactive === IDLE_OFFER_TICKS && !this.idleOffered) {
      this.idleOffered = true;
      this.event('idle-offer', 'No proactive command after 10 STATUS — the IPAe may be deactivated (an LPA must send BF42 IpaeActivationRequest), the eIM may not be configured on the card (BF55 GetEimConfigurationDataResponse returns an empty list), or the enabled profile may have no IPAe polling.', { ticks: this.statusSinceProactive });
    }
  }

  lost(text) {
    this.lastError = text;
    this.event('error', text);
    this.setState('lost', text);
    this.stopTimers();
  }

  // ---- the FETCH loop --------------------------------------------------------------------------------------------

  async fetchLoop(length) {
    if (this.inLoop) return;
    this.inLoop = true;
    try {
      let pending = length;
      while (pending !== null && pending !== undefined) {
        const f = await this.transmit(C.fetchApdu(pending));
        this.counters.fetches++;
        if (f.sw !== SW.ok || !f.data.length) { this.event('warn', `FETCH answered ${f.sw} with ${f.data.length} byte(s) — loop ended`); break; }
        let cmd;
        try { cmd = C.parseProactiveCommand(f.data); } catch (e) { this.event('error', `proactive command not understood (${e.message}): ${C.hexOf(f.data)}`); break; }
        this.proactiveCount++;
        this.statusSinceProactive = 0;
        this.lastProactiveAt = this.now();
        this.event('proactive', C.describeProactive(cmd), { command: cmd.name, number: cmd.number, qualifier: cmd.qualifier, hex: C.hexOf(f.data) });
        const tr = await this.handle(cmd);
        const r = await this.transmit(tr, { name: 'TERMINAL RESPONSE' });
        pending = this.afterTerminalResponse(r, cmd);
        if (cmd.type === 0x01 && this.refreshRestart) { this.refreshRestart = false; break; }
        if (pending === null) pending = await this.flushEnvelopes();
      }
    } finally {
      this.inLoop = false;
    }
    if (this.afterRefresh) { await this.completeRefresh(); return; }
    if (this.state === 'cat-ready' || this.state === 'registered') {
      const again = await this.flushEnvelopes();
      if (again !== null) await this.fetchLoop(again);
    }
  }

  /** The SW after a TERMINAL RESPONSE (§4.7 busy and refused): 91 xx continues, 62/63 warn, 90 00 ends, else the session is lost. */
  afterTerminalResponse(r, cmd) {
    if (isProactivePending(r.sw1)) return r.sw2;
    if (r.sw === SW.ok) return null;
    if (r.sw1 === 0x62 || r.sw1 === 0x63) { this.event('warn', `TERMINAL RESPONSE to ${cmd.name} answered ${r.sw} (warning) — the loop continues`); return null; }
    this.lost(`Unexpected SW ${r.sw.replace(/(..)(..)/, '$1 $2')} after TERMINAL RESPONSE to ${cmd.name} — the proactive session is lost; *Reset the card* restarts at TERMINAL PROFILE`);
    return undefined;
  }

  // ---- handlers --------------------------------------------------------------------------------------------------

  async handle(cmd) {
    const ok = (extras = []) => C.terminalResponse(cmd.details, C.result(C.RESULT.ok), extras);
    const fail = (general, additional = [], extras = []) => C.terminalResponse(cmd.details, C.result(general, additional), extras);
    switch (cmd.type) {
      case 0x03: {                                                                 // POLL INTERVAL: grant what the card asks
        const s = C.decodePollInterval(cmd) ?? this.pollIntervalS;
        this.pollIntervalS = Math.max(1, Math.round(s));
        this.pollingOff = false;
        this.startPolling();
        this.event('poll', `POLL INTERVAL ${this.pollIntervalS} s granted`);
        return ok([C.duration(0x01, this.pollIntervalS)]);
      }
      case 0x04:                                                                   // POLLING OFF
        this.pollingOff = true;
        if (this.statusTimer) clearInterval(this.statusTimer);
        this.statusTimer = null;
        this.event('poll', 'POLLING OFF — STATUS polling stopped (envelopes and *Poll now* still reach the card)');
        return ok();
      case 0x05: {                                                                 // SET UP EVENT LIST
        this.eventList = C.decodeSetUpEventList(cmd);
        const tr = ok();
        if (this.eventList.includes(0x03)) this.queueLocationStatus('SET UP EVENT LIST asked for Location status');
        return tr;
      }
      case 0x26: return this.providedLocalInformation(cmd, ok, fail);
      case 0x27: return this.timerManagement(cmd, ok, fail);
      case 0x40: return this.openChannel(cmd, ok, fail);
      case 0x41: {
        const id = C.channelOf(cmd);
        const ch = id ? this.channels.get(id) : null;
        if (!ch) return fail(C.RESULT.bearerError, [C.BIP_ERROR.channelIdNotValid]);
        this.closeChannel(ch, 'CLOSE CHANNEL');
        return ok();
      }
      case 0x42: return this.receiveData(cmd, ok, fail);
      case 0x43: return this.sendData(cmd, ok, fail);
      case 0x44: return ok([...this.channels.values()].map((ch) => C.channelStatus(ch.id, ch.established, ch.dropped ? 0x05 : 0x00)));
      case 0x01: return this.refresh(cmd, ok, fail);
      case 0x02: return ok();                                                      // MORE TIME
      case 0x21: case 0x25: case 0x24: case 0x28: case 0x35: return ok();          // DISPLAY TEXT, SET UP MENU, SELECT ITEM, IDLE MODE TEXT, LANGUAGE NOTIFICATION: acknowledged, nothing to show
      default:
        this.event('warn', `${cmd.name} is beyond this terminal's capabilities — answered 83 01 30`);
        return fail(C.RESULT.beyondCapabilities);
    }
  }

  location() { return C.locationInformation(this.settings.plmn); }

  providedLocalInformation(cmd, ok, fail) {
    const p = this.settings;
    switch (cmd.qualifier) {
      case 0x00: return ok([this.location()]);
      case 0x01: return ok([C.imei(p.imei)]);
      case 0x03: return ok([C.dateTime(new Date(this.now()))]);
      case 0x04: return ok([C.language(p.language)]);
      case 0x06: return ok([C.accessTechnology(p.plmn.accessTechnology)]);
      case 0x08: return ok([C.imeisv(p.imei + '01')]);
      default:
        this.event('warn', `PROVIDE LOCAL INFORMATION (${C.PLI_KINDS[cmd.qualifier] ?? 'unknown kind'}) — answered 83 01 30`);
        return fail(C.RESULT.beyondCapabilities);
    }
  }

  timerManagement(cmd, ok, fail) {
    const t = C.decodeTimerManagement(cmd);
    if (t.timerId < 1 || t.timerId > 8) return fail(C.RESULT.dataNotUnderstood);
    const existing = this.timers.get(t.timerId);
    if (t.action === 'start') {
      if (existing) clearTimeout(existing.handle);
      const seconds = t.seconds ?? 0;
      const timer = { id: t.timerId, seconds, startedAt: this.now(), handle: null };
      timer.handle = setTimeout(() => this.timerExpired(timer), seconds * 1000);
      timer.handle.unref?.();
      this.timers.set(t.timerId, timer);
      this.event('timer', `timer ${t.timerId} started for ${seconds} s`, { timerId: t.timerId, seconds });
      return ok([C.timerIdentifier(t.timerId)]);
    }
    if (!existing) return fail(C.RESULT.meUnable, [0x00]);                        // "action in contradiction with the current timer state"
    const remaining = Math.max(0, Math.round(existing.seconds - (this.now() - existing.startedAt) / 1000));
    if (t.action === 'deactivate') {
      clearTimeout(existing.handle);
      this.timers.delete(t.timerId);
      this.event('timer', `timer ${t.timerId} deactivated with ${remaining} s left`, { timerId: t.timerId });
    }
    return ok([C.timerIdentifier(t.timerId), C.timerValue(remaining)]);
  }

  timerExpired(timer) {
    if (this.timers.get(timer.id) !== timer) return;
    this.timers.delete(timer.id);
    this.event('timer', `timer ${timer.id} expired after ${timer.seconds} s — Timer expiration envelope queued`, { timerId: timer.id });
    this.queueEnvelope(C.timerExpirationEnvelope(timer.id, timer.seconds), `Timer expiration (timer ${timer.id})`, { untilAccepted: true });
  }

  /** Fires every running timer now (*Fire the timers*, §4.7 (b)). */
  fireTimers() {
    const ids = [...this.timers.keys()];
    for (const id of ids) { const t = this.timers.get(id); clearTimeout(t.handle); this.timerExpired(t); }
    return ids;
  }

  queueLocationStatus(why) {
    this.queueEnvelope(C.locationStatusEnvelope(this.settings.locationStatus, this.location()), 'Location status', { why });
  }

  /** *Send Location status again* (§4.7 (a)); also used after POST /network. */
  async sendLocationStatus(why = 'requested') {
    this.queueLocationStatus(why);
    const pending = await this.flushEnvelopes();
    if (pending !== null) await this.fetchLoop(pending);
  }

  /** *Force polling* (§4.7 (d)): the proprietary APDU of the LE910 trace, only with force_polling = on. */
  async forcePolling() {
    if (!this.settings.forcePolling) throw new Error('force_polling is off in network.ini [terminal]');
    const r = await this.transmit(C.FORCE_POLLING_APDU, { name: 'FORCE POLLING (proprietary)' });
    this.event('poll', `force polling sent — SW ${r.sw} (not faithful)`, { rewritten: true });
    if (isProactivePending(r.sw1)) await this.fetchLoop(r.sw2);
    return r.sw;
  }

  /** *Poll now*: one STATUS outside the interval. */
  async pollNow() { await this.statusTick(); }

  // ---- REFRESH (§4.7 table) --------------------------------------------------------------------------------------

  async refresh(cmd, ok, fail) {
    const r = C.decodeRefresh(cmd);
    const released = this.channels.size;
    const stopped = this.timers.size;
    const summary = () => `${released} channel(s) released, ${stopped} timer(s) stopped`;
    switch (r.mode) {
      case 0x04:                                                                   // UICC Reset: TR, cold reset, restart at TERMINAL PROFILE
        this.event('refresh', `REFRESH mode 04 (UICC Reset) — TERMINAL RESPONSE, cold reset, TERMINAL PROFILE again; ${summary()}`, { mode: 4 });
        this.afterRefresh = 'reset';
        this.refreshRestart = true;
        return ok();
      case 0x09:                                                                   // eUICC Profile State Change: no reset, TERMINAL PROFILE again at once
        this.event('refresh', `REFRESH mode 09 (eUICC Profile State Change) — TERMINAL PROFILE re-sent, ${summary()}`, { mode: 9 });
        this.afterRefresh = 'profile';
        this.refreshRestart = true;
        return ok();
      case 0x00: case 0x01: case 0x02: case 0x03: case 0x06:
        this.event('refresh', `REFRESH mode ${C.hexOf([r.mode])} (${r.name}) — file list ${C.hexOf(r.files) || '(none)'} logged, nothing re-read (no NAA on the PC)`, { mode: r.mode });
        return ok();
      case 0x05:
        this.event('refresh', 'REFRESH mode 05 (NAA Application Reset) — acknowledged, no TERMINAL PROFILE needed', { mode: 5 });
        return ok();
      default:
        this.event('refresh', `REFRESH mode ${C.hexOf([r.mode])} (${r.name}) — beyond terminal capabilities (83 01 30)`, { mode: r.mode });
        return fail(C.RESULT.beyondCapabilities);
    }
  }

  /** After a REFRESH ended the loop (§4.7 table): cold reset and/or TERMINAL PROFILE again. */
  async completeRefresh() {
    const what = this.afterRefresh;
    this.afterRefresh = null;
    if (!what) return;
    for (const ch of [...this.channels.values()]) this.closeChannel(ch, 'REFRESH');
    for (const t of this.timers.values()) clearTimeout(t.handle);
    this.timers.clear();
    this.envelopes = [];
    if (what === 'reset') {
      if (this.card.reset) { const r = await this.card.reset(true); this.event('reset', `cold reset — ATR ${r?.atr ?? '?'}`); }
    }
    await this.start();
  }

  // ---- channels ---------------------------------------------------------------------------------------------------

  freeChannelId() {
    for (let id = 1; id <= Math.min(this.settings.channels, 7); id++) if (!this.channels.has(id)) return id;
    return null;
  }

  /** Where a channel really goes, after the policies (§4.7): { host, port, rewritten, why }. */
  route(open) {
    const s = this.settings;
    const dest = open.destination?.address ?? '';
    const port = open.transport?.port ?? 0;
    if (open.transport?.protocol === 'udp' && port === 53) {
      if (s.policyDns === 'redirect' && (dest !== s.bindIp || port !== s.dnsPort)) return { host: s.bindIp, port: s.dnsPort, rewritten: true, why: `The eUICC queried ${dest} — redirected to the lab responder ${s.bindIp}:${s.dnsPort} ([policy] dns = redirect)` };
      if (s.policyDns === 'answer-in-emulator') return { host: dest, port, rewritten: true, why: 'DNS answered in the emulator ([policy] dns = answer-in-emulator)', inEmulator: true };
      if (s.policyDns === 'none') return { host: dest, port, rewritten: false, why: '' };
      return { host: dest, port, rewritten: false, why: dest === s.bindIp ? '' : `The eUICC queried ${dest} — it kept its cached DNS address` };
    }
    if (open.transport?.protocol === 'tcp') {
      if (s.policyDestination === 'force-nginx' && (dest !== s.proxyIp || port !== s.httpsPort)) return { host: s.proxyIp, port: s.httpsPort, rewritten: true, why: `TCP to ${dest}:${port} forced to nginx ${s.proxyIp}:${s.httpsPort} ([policy] destination = force-nginx)` };
      if (s.policyDestination === 'map' && s.destinationMap[dest]) return { host: s.destinationMap[dest], port, rewritten: true, why: `TCP to ${dest} mapped to ${s.destinationMap[dest]} ([policy] destination = map)` };
      return { host: dest, port, rewritten: false, why: dest === s.proxyIp ? '' : `The eUICC opened TCP to ${dest}:${port} — not the lab's nginx ${s.proxyIp}:${s.httpsPort}` };
    }
    return { host: dest, port, rewritten: false, why: '' };
  }

  async openChannel(cmd, ok, fail) {
    const open = C.decodeOpenChannel(cmd);
    const s = this.settings;
    if (open.apn && s.apnAccept !== '*' && open.apn !== s.apnAccept) {
      this.event('channel', `OPEN CHANNEL refused: APN ${open.apn} is not ${s.apnAccept}`);
      return fail(C.RESULT.bearerError, [C.BIP_ERROR.noInfo]);
    }
    const id = this.freeChannelId();
    if (id === null) { this.event('channel', `OPEN CHANNEL refused: ${s.channels} channel(s) already open`); return fail(C.RESULT.bearerError, [C.BIP_ERROR.noChannel]); }
    const buffer = Math.min(open.bufferSize ?? s.bufferSize, s.bufferSize);
    const modified = buffer !== (open.bufferSize ?? buffer);
    const bearer = open.bearerBytes.length ? open.bearerBytes : [0x03];
    // Qualifier 09 without transport level: the DNS terminal response, nothing to connect (§4.7).
    if (!open.transport) {
      const ch = { id, protocol: 'bearer', host: '', port: 0, established: true, bytesIn: 0, bytesOut: 0, rx: Buffer.alloc(0), tx: [], localPort: null, openedAt: this.now(), rewritten: false, dnsRequested: open.dnsRequested };
      this.channels.set(id, ch);
      this.event('channel', `channel ${id} opened (bearer only${open.dnsRequested ? `, DNS server address ${s.dns.join(' / ')} handed out` : ''})`, { channel: id, dns: open.dnsRequested ? s.dns : [] });
      return C.terminalResponse(cmd.details, C.result(modified ? C.RESULT.okWithModification : C.RESULT.ok), [
        C.channelStatus(id, true), C.bearerDescription(bearer), C.bufferSize(buffer), ...(open.dnsRequested ? s.dns.map((ip) => C.dnsServerAddress(ip)) : []),
      ]);
    }
    const proto = open.transport.protocol;
    if (proto !== 'udp' && proto !== 'tcp') { this.event('channel', `OPEN CHANNEL ${proto} is not supported`); return fail(C.RESULT.bearerError, [C.BIP_ERROR.transportNotAvailable]); }
    const route = this.route(open);
    if (route.why) this.event(route.rewritten ? 'rewritten' : 'notice', route.why, { channel: id, rewritten: route.rewritten });
    const ch = { id, protocol: proto, host: route.host, port: route.port, cardHost: open.destination?.address ?? '', cardPort: open.transport.port, established: false, dropped: false, bytesIn: 0, bytesOut: 0, rx: Buffer.alloc(0), tx: [], localPort: null, openedAt: this.now(), rewritten: route.rewritten, inEmulator: !!route.inEmulator, dnsIds: [], socket: null };
    this.channels.set(id, ch);
    const extras = [C.channelStatus(id, true), C.bearerDescription(bearer), C.bufferSize(buffer)];
    try {
      if (ch.inEmulator) { ch.established = true; }
      else if (proto === 'tcp') await this.connectTcp(ch);
      else await this.bindUdp(ch);
      this.event('channel', `channel ${id} ${proto.toUpperCase()} → ${ch.host}:${ch.port} established (local port ${ch.localPort ?? '—'})${ch.rewritten ? ' · rewritten' : ''}`, { channel: id, protocol: proto, host: ch.host, port: ch.port, localPort: ch.localPort, rewritten: ch.rewritten });
      return C.terminalResponse(cmd.details, C.result(modified ? C.RESULT.okWithModification : C.RESULT.ok), extras);
    } catch (err) {
      this.channels.delete(id);
      this.event('channel', `channel ${id} ${proto.toUpperCase()} → ${ch.host}:${ch.port} failed: ${err.message} — remote device not reachable (3A 07)`, { channel: id, error: err.message });
      return C.terminalResponse(cmd.details, C.result(C.RESULT.bearerError, [C.BIP_ERROR.remoteNotReachable]), [C.channelStatus(id, false), C.bearerDescription(bearer), C.bufferSize(buffer)]);
    }
  }

  connectTcp(ch) {
    return new Promise((resolve, reject) => {
      const sock = net.connect({ host: ch.host, port: ch.port });
      const timer = setTimeout(() => { sock.destroy(); reject(new Error(`connect timeout after ${CONNECT_TIMEOUT_MS / 1000} s`)); }, CONNECT_TIMEOUT_MS);
      sock.setNoDelay(true);
      sock.once('connect', () => { clearTimeout(timer); ch.socket = sock; ch.established = true; ch.localPort = sock.localPort; resolve(); });
      sock.once('error', (e) => { clearTimeout(timer); if (!ch.established) reject(e); else this.event('channel', `channel ${ch.id}: ${e.message}`); });
      sock.on('data', (buf) => this.dataArrived(ch, buf));
      sock.on('close', () => this.peerClosed(ch));
    });
  }

  bindUdp(ch) {
    return new Promise((resolve, reject) => {
      const sock = dgram.createSocket('udp4');
      sock.once('error', (e) => { if (!ch.established) reject(e); else this.event('channel', `channel ${ch.id}: ${e.message}`); });
      sock.on('message', (msg) => this.dataArrived(ch, msg));
      sock.bind(0, () => { ch.socket = sock; ch.established = true; ch.localPort = sock.address().port; resolve(); });
    });
  }

  /** Socket data: Data available is raised only on empty → non-empty (§4.7 data loop). */
  dataArrived(ch, buf) {
    const wasEmpty = ch.rx.length === 0;
    ch.rx = Buffer.concat([ch.rx, buf]);
    ch.bytesIn += buf.length;
    if (wasEmpty) {
      this.counters.dataAvailable++;
      this.queueEnvelope(C.dataAvailableEnvelope(ch.id, ch.rx.length), `Data available (channel ${ch.id})`, { channel: ch.id });
    }
  }

  peerClosed(ch) {
    if (!this.channels.has(ch.id) || ch.dropped) return;
    ch.dropped = true;
    ch.established = false;
    const say = () => { this.event('channel', `channel ${ch.id}: closed by the peer — Channel status 05 (link dropped) queued`, { channel: ch.id }); this.queueEnvelope(C.channelStatusEnvelope(ch.id, false, 0x05), `Channel status (channel ${ch.id} link dropped)`, { channel: ch.id }); };
    if (ch.rx.length === 0) say(); else ch.onDrained = say;
  }

  closeChannel(ch, why) {
    if (ch.socket) { try { ch.protocol === 'tcp' ? ch.socket.destroy() : ch.socket.close(); } catch { /* closed */ } }
    this.channels.delete(ch.id);
    this.event('channel', `channel ${ch.id} closed (${why}) — ${ch.bytesOut} B out, ${ch.bytesIn} B in`, { channel: ch.id, bytesIn: ch.bytesIn, bytesOut: ch.bytesOut });
  }

  async sendData(cmd, ok, fail) {
    const s = C.decodeSendData(cmd);
    const ch = s.channel ? this.channels.get(s.channel) : null;
    if (!ch) return fail(C.RESULT.bearerError, [C.BIP_ERROR.channelIdNotValid]);
    if (!ch.established && !ch.inEmulator) return fail(C.RESULT.bearerError, [C.BIP_ERROR.channelClosed]);
    ch.tx.push(Buffer.from(s.data));
    if (s.immediate) {
      const payload = Buffer.concat(ch.tx);
      ch.tx = [];
      ch.bytesOut += payload.length;
      if (ch.protocol === 'udp' && payload.length >= 2) ch.dnsIds.push(payload.readUInt16BE(0));
      if (ch.inEmulator) this.answerDnsInEmulator(ch, payload);
      else if (ch.protocol === 'tcp') ch.socket.write(payload);
      else ch.socket.send(payload, ch.port, ch.host);
      this.event('data', `channel ${ch.id}: ${payload.length} B sent${ch.protocol === 'udp' && payload.length >= 2 ? ` (DNS ID 0x${payload.readUInt16BE(0).toString(16).toUpperCase().padStart(4, '0')})` : ''}`, { channel: ch.id, bytes: payload.length });
    }
    return ok([C.channelDataLength(Math.max(0, this.settings.bufferSize - ch.tx.reduce((n, b) => n + b.length, 0)))]);
  }

  async receiveData(cmd, ok, fail) {
    const r = C.decodeReceiveData(cmd);
    const ch = r.channel ? this.channels.get(r.channel) : null;
    if (!ch) return fail(C.RESULT.bearerError, [C.BIP_ERROR.channelIdNotValid]);
    const n = Math.min(r.length, ch.rx.length, RECEIVE_CHUNK_MAX);
    const chunk = ch.rx.subarray(0, n);
    ch.rx = ch.rx.subarray(n);
    const remaining = ch.rx.length;
    if (remaining === 0 && ch.onDrained) { const f = ch.onDrained; ch.onDrained = null; f(); }
    this.event('data', `channel ${ch.id}: ${n} B delivered, ${remaining} B left`, { channel: ch.id, bytes: n, remaining });
    return ok([C.channelData(Array.from(chunk)), C.channelDataLength(remaining)]);
  }

  /** [policy] dns = answer-in-emulator: A for the eIM FQDN → proxy_ip, everything else NXDOMAIN, in-process. */
  answerDnsInEmulator(ch, query) {
    if (query.length < 12) return;
    let pos = 12; const labels = [];
    while (pos < query.length && query[pos]) { labels.push(query.subarray(pos + 1, pos + 1 + query[pos]).toString()); pos += 1 + query[pos]; }
    const qname = labels.join('.'); const qtype = query.readUInt16BE(pos + 1);
    const question = query.subarray(12, pos + 5);
    const isFqdn = qname.toLowerCase() === this.settings.fqdn.toLowerCase();
    const answer = isFqdn && qtype === 1 ? [0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, ...C.ipv4Bytes(this.settings.proxyIp)] : [];
    const header = Buffer.alloc(12);
    query.copy(header, 0, 0, 2);
    header.writeUInt16BE(0x8180 | (isFqdn ? 0 : 3), 2); header.writeUInt16BE(1, 4); header.writeUInt16BE(answer.length ? 1 : 0, 6);
    setTimeout(() => this.dataArrived(ch, Buffer.concat([header, question, Buffer.from(answer)])), 1);
  }

  // ---- envelopes (§4.7 busy and refused) --------------------------------------------------------------------------

  queueEnvelope(bytes, name, extra = {}) {
    this.envelopes.push({ bytes, name, retries: 0, ...extra });
    if (!this.inLoop) this.scheduleFlush(0);
  }
  scheduleFlush(ms) {
    if (this.envelopeTimer) clearTimeout(this.envelopeTimer);
    this.envelopeTimer = setTimeout(() => { this.envelopeTimer = null; void this.flushEnvelopes().then((p) => (p !== null ? this.fetchLoop(p) : undefined)).catch((e) => this.lost(e.message)); }, ms);
    this.envelopeTimer.unref?.();
  }

  /** Sends the queued envelopes in order; returns the pending FETCH length when the card answered 91 xx, else null. */
  async flushEnvelopes() {
    while (this.envelopes.length && (this.state === 'cat-ready' || this.state === 'registered')) {
      const env = this.envelopes[0];
      const r = await this.transmit(env.bytes, { name: 'ENVELOPE' });
      this.counters.envelopes++;
      if (r.sw === '9300') {
        env.retries++;
        this.counters.retries93++;
        if (!env.untilAccepted && env.retries >= ENVELOPE_RETRIES) {
          this.envelopes.shift();
          this.event('error', `ENVELOPE ${env.name} not accepted after ${ENVELOPE_RETRIES} retries — the card stayed busy`);
          continue;
        }
        this.scheduleFlush(ENVELOPE_RETRY_MS);
        return null;
      }
      this.envelopes.shift();
      if (r.sw1 === 0x69 || r.sw1 === 0x6a) { this.event('error', `ENVELOPE ${env.name} refused with ${r.sw} — the card does not accept events in this state`); continue; }
      if (env.name === 'Location status' && !this.registered) { this.registered = true; this.setState('registered', `Location status sent — Registered on ${this.settings.plmn.mcc}-${this.settings.plmn.mnc}`); }
      this.event('envelope', `ENVELOPE ${env.name} → ${r.sw}`, { name: env.name, sw: r.sw });
      if (isProactivePending(r.sw1)) return r.sw2;
    }
    return null;
  }

  // ---- snapshot ---------------------------------------------------------------------------------------------------

  snapshot() {
    const s = this.settings;
    return {
      state: this.state,
      profile: { active: s.profileActive, hex: C.hexOf(s.profile), bytes: s.profile.length, sw: this.profileSw },
      pollIntervalS: this.pollIntervalS,
      pollingOff: this.pollingOff,
      statusTicks: this.statusTicks,
      statusSinceProactive: this.statusSinceProactive,
      proactiveCount: this.proactiveCount,
      lastProactiveAt: this.lastProactiveAt,
      registered: this.registered,
      plmn: `${s.plmn.mcc}-${s.plmn.mnc}`,
      eventList: this.eventList.map((e) => C.EVENT_NAMES[e] ?? C.hexOf([e])),
      channels: [...this.channels.values()].map((ch) => ({ id: ch.id, protocol: ch.protocol, host: ch.host, port: ch.port, cardHost: ch.cardHost, cardPort: ch.cardPort, localPort: ch.localPort, established: ch.established, dropped: !!ch.dropped, bytesIn: ch.bytesIn, bytesOut: ch.bytesOut, waiting: ch.rx.length, rewritten: ch.rewritten, openedAt: ch.openedAt, dnsIds: ch.dnsIds ?? [] })),
      timers: [...this.timers.values()].map((t) => ({ id: t.id, seconds: t.seconds, startedAt: t.startedAt, remainingS: Math.max(0, Math.round(t.seconds - (this.now() - t.startedAt) / 1000)) })),
      envelopesQueued: this.envelopes.length,
      counters: this.counters,
      notFaithful: notFaithful(s),
      policies: { destination: s.policyDestination, dns: s.policyDns, forcePolling: s.forcePolling },
      lastError: this.lastError,
      idleOffered: this.idleOffered,
    };
  }
}
