#!/usr/bin/env node
/**
 * cat-bridge.mjs — the CAT local bridge of esipaXplorer (PLAN.md §4.3, §4.7, Appendix A.4): the one process that
 * owns the eUICC in its PC/SC reader. It drives card-trace's pcsc-helper.cs in exclusive mode, runs the terminal
 * emulator (cat-emulator.mjs) — TERMINAL PROFILE, STATUS polling, the FETCH loop, the channels' sockets, the timers,
 * the envelopes — and streams every APDU and every emulator event to the page on http://127.0.0.1:8735.
 *
 * Why its own process (§4.3): a restart of the proxy bridge leaves the card session, the STATUS polling and the open
 * channels untouched, and a parsing bug in a proactive command cannot take the flow backlog down. comXplorer's PC/SC
 * view can point VITE_PCSC_BRIDGE_URL at this port as a read-only cross-check: /state carries the fields its
 * usePcscReader reads (A.4), /events the `state` event, and /connect, /disconnect, /reset, /transmit exist.
 *
 *   GET  /state          { version, elevated, helper, helperError, platform, service, serviceError, readers, session,
 *                          capture, emulator, network, lab, session folder, apdus, events }
 *   GET  /events         SSE: `state` (now and on change), `apdu`, `cat`, with id: <seq>; Last-Event-ID replays
 *   GET  /network        network.ini as { path, text, values }
 *   GET  /apdus?since=   the APDU backlog as JSON
 *   POST /connect        { reader, protocol: 'any'|'t0'|'t1', share: 'exclusive' (default) }
 *   POST /disconnect     { disposition } — stops the loop, closes every channel, releases the reader (*Release the eUICC*)
 *   POST /start          TERMINAL PROFILE and the loop (connects first when a reader is named or remembered)
 *   POST /stop           stops the loop and the sockets, keeps the connection
 *   POST /reset          { cold } — SCardReconnect, then TERMINAL PROFILE again (*Reset the card*)
 *   POST /network        { section, key, value } or { values: [...] } — writes network.ini (comments kept), applies
 *                        the new settings, re-sends Location status when the loop runs
 *   POST /action         { name: 'location-status' | 'fire-timers' | 'force-polling' | 'poll-now' | 'reference-profile' }
 *   POST /transmit       { apdu } — a manual APDU while the loop is paused (as pcsc-bridge)
 *   POST /clear          empties the in-memory APDU and event backlog
 *
 * Environment: CAT_BRIDGE_PORT (8735), CAT_BRIDGE_LAB_INI (lab.ini; network.ini is read next to it), PCSC_HELPER
 * (pcsc-helper.cs or a .mjs stand-in; also lab.ini [paths] pcsc_helper), PROXY_BRIDGE_URL (http://127.0.0.1:8734, asked
 * for the current session folder so that apdus.jsonl lands next to flows.jsonl), CAT_BRIDGE_ORIGINS.
 */
import { createServer } from 'node:http';
import { existsSync, readFileSync, writeFileSync, appendFileSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { BridgeError, OriginGuard, corsHeaders, sendJson, sendError, readJsonBody, sseText, openSse, checkElevation } from './bridge-common.mjs';
import { parseIni, iniGet, setIniValue } from './ini.mjs';
import { resolveBindIp, fwd, REPO_ROOT } from './lab-conf.mjs';
import { PcscHelper, HELPER_SOURCE } from './pcsc-helper.mjs';
import { CatEmulator, emulatorSettings } from './cat-emulator.mjs';
import { newestSessionDir, newSessionDir } from './session-folder.mjs';
import * as C from './ctlv-codec.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const TAG = '[cat]';
const HOST = '127.0.0.1';
const PORT = Number(process.env.CAT_BRIDGE_PORT ?? 8735);
const LAB_INI = process.env.CAT_BRIDGE_LAB_INI ?? join(HERE, 'lab.ini');
const NETWORK_INI = join(dirname(LAB_INI), 'network.ini');
const PROXY_BRIDGE_URL = process.env.PROXY_BRIDGE_URL ?? 'http://127.0.0.1:8734';
const ALLOWED_FILE = join(HERE, 'cat-allowed-origins.txt');
const POLL_MS = 700;
const BACKLOG_MAX = 5000;
const APDU_RING = 5000;
const EVENT_RING = 2000;

/**
 * 3: the first version of this bridge. The counter starts at 3, not 1, so that the single `version` field of /state
 * also satisfies comXplorer's PCSC_BRIDGE_VERSION = 3 (§4.3 version table).
 */
const BRIDGE_VERSION = 3;

// ---- configuration ------------------------------------------------------------------------------------------------

let labText = '';
let lab = {};
let networkText = '';
let network = {};
function readConfig() {
  labText = existsSync(LAB_INI) ? readFileSync(LAB_INI, 'utf8') : '';
  lab = parseIni(labText);
  networkText = existsSync(NETWORK_INI) ? readFileSync(NETWORK_INI, 'utf8') : '';
  network = parseIni(networkText);
}
readConfig();

function labFacts() {
  let bindIp = iniGet(lab, 'front', 'bind_ip', '192.168.1.10');
  try { bindIp = resolveBindIp(labText).ip; } catch { /* the consistency check of the proxy bridge says why */ }
  return { bindIp, dnsPort: Number(iniGet(lab, 'dns', 'port', '53')) || 53, httpsPort: Number(iniGet(lab, 'front', 'https_port', '443')) || 443, fqdn: iniGet(lab, 'eim', 'fqdn', 'eim.test.example') };
}
const sessionsDir = () => fwd(iniGet(lab, 'paths', 'sessions_dir', join(REPO_ROOT, 'sessions')));
const helperSource = () => process.env.PCSC_HELPER ?? (iniGet(lab, 'paths', 'pcsc_helper', '') ? fwd(iniGet(lab, 'paths', 'pcsc_helper', '')) : HELPER_SOURCE);
const settingsNow = () => emulatorSettings(network, labFacts());

// ---- events --------------------------------------------------------------------------------------------------------

let seq = 0;
const backlog = [];
const apdus = [];
const catEvents = [];
const clients = new Set();
let lastPublished = '';
let elevated = null;

function emit(event, data) {
  const entry = { seq: ++seq, event, data };
  backlog.push(entry);
  if (backlog.length > BACKLOG_MAX) backlog.shift();
  const text = sseText(event, data, entry.seq);
  for (const res of clients) res.write(text);
  return entry;
}
const bridgeLog = (text) => { console.log(`${TAG} ${text}`); };

// ---- session folder (apdus.jsonl next to the proxy bridge's flows.jsonl) ---------------------------------------------

let sessionDir = null;
async function findSessionDir() {
  try {
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), 800);
    const r = await fetch(`${PROXY_BRIDGE_URL}/state`, { signal: ctl.signal });
    clearTimeout(t);
    const s = await r.json();
    if (s?.session?.dir) return s.session.dir;
  } catch { /* no proxy bridge: the newest folder, or a new one */ }
  const dir = sessionsDir();
  return newestSessionDir(dir) ?? newSessionDir(dir);
}
function record(kind, data) {
  if (!sessionDir) return;
  try { mkdirSync(sessionDir, { recursive: true }); appendFileSync(join(sessionDir, kind === 'apdu' ? 'apdus.jsonl' : 'cat.jsonl'), JSON.stringify(data) + '\n'); } catch (e) { bridgeLog(`cannot write ${kind} to ${sessionDir}: ${e.message}`); }
}

// ---- the helper and the emulator ------------------------------------------------------------------------------------

const helper = new PcscHelper({ source: helperSource(), log: (m) => bridgeLog(m), onChange: (what) => { if (what === 'card-gone') void cardGone(); publish(); } });

/** The catalogue sentence when the reader or the card goes away (PLAN §7 M4 acceptance, A.9). */
async function cardGone() {
  const reader = selectedReader || 'the reader';
  const text = `The card was pulled from ${reader} (or the reader unplugged) — the proactive session is lost: put it back and Connect the eUICC… again (TERMINAL PROFILE is sent by itself).`;
  if (emulator) { await stopEmulator('the card is gone'); emulator.lastError = text; emulator.state = 'lost'; emulator.event('error', text); }
  lastCardError = text;
  bridgeLog(text);
}
let lastCardError = '';
let emulator = null;
let selectedReader = iniGet(network, 'terminal', 'reader', '') || '';
let pollTimer = null;

const card = {
  transmit: async (bytes) => C.bytesOf((await helper.transmit(C.hexOf(bytes))).response),
  reset: async (cold) => helper.reset(cold),
};

function newEmulator() {
  const settings = settingsNow();
  const emu = new CatEmulator({
    card,
    settings,
    onApdu: (a) => { apdus.push(a); if (apdus.length > APDU_RING) apdus.shift(); record('apdu', a); emit('apdu', a); },
    onEvent: (e) => { const data = { ...e, seq: undefined }; catEvents.push(data); if (catEvents.length > EVENT_RING) catEvents.shift(); record('cat', data); emit('cat', data); publish(); },
    log: () => {},
  });
  return emu;
}

async function startEmulator() {
  if (!helper.session) throw new BridgeError(409, 'NO_CARD', 'no card connected — Connect the eUICC… first');
  if (emulator && ['cat-ready', 'registered', 'profile-sent'].includes(emulator.state)) return { ok: true, already: true, emulator: emulator.snapshot() };
  sessionDir = await findSessionDir();
  bridgeLog(`session folder: ${fwd(sessionDir)} (apdus.jsonl, cat.jsonl)`);
  emulator = newEmulator();
  const r = await emulator.start();
  publish();
  return { ...r, emulator: emulator.snapshot() };
}

async function stopEmulator(why) {
  if (!emulator) return { ok: true };
  await emulator.stop(why);
  publish();
  return { ok: true };
}

// ---- snapshot -------------------------------------------------------------------------------------------------------

function snapshot() {
  const s = settingsNow();
  return {
    version: BRIDGE_VERSION,
    elevated,
    ...helper.snapshot(),
    capture: { state: 'off', error: '', interfaces: [] },
    selectedReader,
    cardError: lastCardError,
    emulator: emulator ? emulator.snapshot() : null,
    settings: { profileActive: s.profileActive, pollIntervalS: s.pollIntervalS, channels: s.channels, bufferSize: s.bufferSize, dns: s.dns, localIp: s.localIp, proxyIp: s.proxyIp, plmn: s.plmn, locationStatus: s.locationStatus, policies: { destination: s.policyDestination, dns: s.policyDns, forcePolling: s.forcePolling }, imei: s.imei },
    lab: labFacts(),
    sessionDir: sessionDir ? fwd(sessionDir) : null,
    apdus: { count: apdus.length, lastSeq: seq },
    events: { count: catEvents.length },
    networkIni: fwd(NETWORK_INI),
    helperSource: fwd(helperSource()),
    clients: clients.size,
  };
}

function publish() {
  const payload = JSON.stringify(snapshot());
  if (payload === lastPublished) return;
  lastPublished = payload;
  for (const res of clients) res.write(sseText('state', JSON.parse(payload)));
}

function updatePolling() {
  if (clients.size > 0 && !pollTimer) { pollTimer = setInterval(() => void helper.poll(), POLL_MS); void helper.poll(); }
  if (clients.size === 0 && pollTimer && !helper.session) { clearInterval(pollTimer); pollTimer = null; }
}

// ---- HTTP -------------------------------------------------------------------------------------------------------------

const guard = new OriginGuard({ tag: TAG, file: ALLOWED_FILE, envVar: 'CAT_BRIDGE_ORIGINS', what: 'the smart card readers of this computer', onShutdown: shutdown });
for (const a of guard.rest) console.warn(`${TAG} unknown argument "${a}" ignored (usage: node cat-bridge.mjs [--allow <origin>]...)`);

async function handleGet(req, res, url) {
  const path = url.pathname;
  if (path === '/events') {
    openSse(req, res);
    const lastId = Number(req.headers['last-event-id'] ?? url.searchParams.get('lastEventId') ?? 0) || 0;
    res.write(sseText('state', snapshot()));
    for (const entry of backlog) if (entry.seq > lastId) res.write(sseText(entry.event, entry.data, entry.seq));
    clients.add(res);
    updatePolling();
    req.on('close', () => { clients.delete(res); updatePolling(); });
    return true;
  }
  if (path === '/state') { await helper.poll().catch(() => undefined); sendJson(req, res, 200, snapshot()); return true; }
  if (path === '/network') { readConfig(); sendJson(req, res, 200, { path: fwd(NETWORK_INI), text: networkText, values: network }); return true; }
  if (path === '/apdus') { const since = Number(url.searchParams.get('since') ?? 0) || 0; sendJson(req, res, 200, { lastSeq: seq, apdus: apdus.filter((a) => a.id > since), events: catEvents }); return true; }
  return false;
}

const HEX_RE = /^(?:[0-9a-fA-F]{2})+$/;

async function handlePost(req, res, url) {
  const path = url.pathname;
  const body = await readJsonBody(req);
  if (path === '/connect') {
    const reader = String(body.reader ?? selectedReader ?? '');
    if (!reader) throw new BridgeError(400, 'BAD_REQUEST', 'no reader given');
    const protocol = ['t0', 't1'].includes(body.protocol) ? body.protocol : 'any';
    const share = body.share === 'shared' ? 'shared' : 'exclusive';
    try {
      const session = await helper.connect(reader, protocol, share);
      selectedReader = reader;
      lastCardError = '';
      sendJson(req, res, 200, session);
    } catch (err) {
      if (err instanceof BridgeError && err.error === 'SCARD_E_SHARING_VIOLATION') throw new BridgeError(409, err.error, 'The reader is held by another program — close the PC/SC reader view in comXplorer (or any LPA) and connect again.', err.code);
      throw err;
    }
    return true;
  }
  if (path === '/disconnect') {
    await stopEmulator('released');
    await helper.disconnect(['reset', 'unpower'].includes(body.disposition) ? body.disposition : 'leave');
    sendJson(req, res, 200, {});
    return true;
  }
  if (path === '/start') {
    if (!helper.session && (body.reader || selectedReader)) await helper.connect(String(body.reader ?? selectedReader), 'any', 'exclusive');
    const r = await startEmulator();
    sendJson(req, res, r.ok ? 200 : 409, r);
    return true;
  }
  if (path === '/stop') { sendJson(req, res, 200, await stopEmulator('stopped')); return true; }
  if (path === '/reset') {
    if (!helper.session) throw new BridgeError(409, 'NO_CARD', 'no card connected');
    await stopEmulator('reset');
    const session = await helper.reset(body.cold === true);
    const r = await startEmulator();
    sendJson(req, res, 200, { session, ...r });
    return true;
  }
  if (path === '/transmit') {
    const apdu = String(body.apdu ?? '').replace(/\s+/g, '');
    if (!HEX_RE.test(apdu) || apdu.length < 8) throw new BridgeError(400, 'BAD_REQUEST', 'the APDU must be at least 4 hex bytes (CLA INS P1 P2)');
    if (emulator && emulator.state !== 'idle' && emulator.state !== 'failed' && emulator.state !== 'lost') throw new BridgeError(409, 'LOOP_RUNNING', 'stop the emulator (POST /stop) before sending APDUs by hand');
    const t0 = Date.now();
    const r = await helper.transmit(apdu);
    const item = { id: (emulator?.apduId ?? 0) + apdus.length + 1, kind: 'apdu', source: 'app', instructionName: C.apduInstructionName(C.bytesOf(apdu)), commandHex: apdu.toUpperCase(), responseHex: r.response, timestamp: t0, formattedTime: new Date(t0).toTimeString().slice(0, 8), durationMs: r.ms, auto: false, manual: true };
    apdus.push(item); record('apdu', item); emit('apdu', item);
    sendJson(req, res, 200, { response: r.response, ms: r.ms });
    return true;
  }
  if (path === '/network') {
    const edits = Array.isArray(body.values) ? body.values : [body];
    let text = networkText;
    for (const e of edits) {
      if (!e.section || !e.key) throw new BridgeError(400, 'BAD_REQUEST', '{ section, key, value } expected');
      text = setIniValue(text, String(e.section), String(e.key), String(e.value ?? ''));
    }
    writeFileSync(NETWORK_INI, text);
    readConfig();
    if (emulator) {
      emulator.settings = settingsNow();
      if (['cat-ready', 'registered'].includes(emulator.state)) await emulator.sendLocationStatus('network.ini changed').catch((e) => bridgeLog(`Location status after POST /network: ${e.message}`));
    }
    bridgeLog(`network.ini: ${edits.map((e) => `[${e.section}] ${e.key} = ${e.value}`).join(', ')}`);
    publish();
    sendJson(req, res, 200, { path: fwd(NETWORK_INI), text, values: network });
    return true;
  }
  if (path === '/action') {
    if (!emulator) throw new BridgeError(409, 'NOT_RUNNING', 'start the emulator first');
    const name = String(body.name ?? '');
    let result = {};
    if (name === 'location-status') await emulator.sendLocationStatus('requested from the page');
    else if (name === 'fire-timers') result = { fired: emulator.fireTimers() };
    else if (name === 'force-polling') { try { result = { sw: await emulator.forcePolling() }; } catch (e) { throw new BridgeError(409, 'FORCE_POLLING_OFF', `${e.message} — set [terminal] force_polling = on to allow the proprietary APDU (flagged not faithful)`); } }
    else if (name === 'poll-now') await emulator.pollNow();
    else if (name === 'reference-profile') {
      writeFileSync(NETWORK_INI, setIniValue(networkText, 'terminal', 'profile_active', 'reference'));
      readConfig();
      await stopEmulator('reference profile');
      await helper.reset(true);
      result = await startEmulator();
    } else throw new BridgeError(400, 'BAD_REQUEST', 'name: location-status | fire-timers | force-polling | poll-now | reference-profile');
    publish();
    sendJson(req, res, 200, { ok: true, ...result, emulator: emulator?.snapshot() ?? null });
    return true;
  }
  if (path === '/clear') { apdus.length = 0; catEvents.length = 0; publish(); sendJson(req, res, 200, { cleared: true }); return true; }
  return false;
}

const server = createServer(async (req, res) => {
  const refusal = guard.refusalOf(req);
  if (refusal === 'host') { res.writeHead(403, { 'Content-Type': 'text/plain' }); res.end('Forbidden: the CAT bridge only answers requests addressed to 127.0.0.1 or localhost.\n'); return; }
  if (refusal === 'origin') {
    const origin = String(req.headers.origin);
    const prompt = guard.noteRefused(origin);
    sendJson(req, res, 403, { error: 'ORIGIN_NOT_ALLOWED', origin, prompt, message: guard.refusalMessage(origin, prompt) });
    return;
  }
  if (req.method === 'OPTIONS') { res.writeHead(204, corsHeaders(req)); res.end(); return; }
  const url = new URL(req.url ?? '/', 'http://localhost');
  try {
    if (req.method === 'GET' && (await handleGet(req, res, url))) return;
    if (req.method === 'POST' && (await handlePost(req, res, url))) return;
  } catch (err) {
    if (!res.headersSent) sendError(req, res, err); else res.end();
    return;
  }
  res.writeHead(200, { ...corsHeaders(req), 'Content-Type': 'text/plain' });
  res.end(`esipaXplorer CAT bridge v${BRIDGE_VERSION} (${process.version})\nhelper: ${helper.state}${helper.platform ? ` (${helper.platform})` : ''}\nreaders: ${helper.readers.map((r) => r.name).join(', ') || '-'}\nemulator: ${emulator?.state ?? 'idle'}\n` +
    'endpoints: GET /state, GET /events (SSE), GET /network, GET /apdus?since=, POST /connect, POST /disconnect, POST /start, POST /stop, POST /reset, POST /network, POST /action, POST /transmit, POST /clear\n');
});

server.on('error', (err) => {
  console.error(`${TAG} cannot listen on ${HOST}:${PORT}: ${err.message}${err.code === 'EADDRINUSE' ? ' — another CAT bridge is running' : ''}`);
  process.exit(1);
});

function shutdown() {
  if (emulator) emulator.stopTimers();
  for (const ch of emulator ? [...emulator.channels.values()] : []) emulator.closeChannel(ch, 'bridge stopped');
  helper.stop();
  for (const res of clients) res.end();
  server.close();
  process.exit(0);
}

server.listen(PORT, HOST, () => {
  console.log(`${TAG} CAT bridge v${BRIDGE_VERSION} listening on http://${HOST}:${PORT} (${process.version})`);
  console.log(`${TAG} lab.ini: ${fwd(LAB_INI)} · network.ini: ${fwd(NETWORK_INI)} · helper: ${fwd(helperSource())}`);
  guard.announce();
  checkElevation((value) => { elevated = value; publish(); });
  // Compile the helper now, so the first click in the web app does not wait for it.
  void helper.start().then(() => helper.poll()).then(() => {
    if (helper.serviceError) console.error(`${TAG} cannot read the readers: ${helper.serviceError}`);
    else if (helper.state === 'ready') console.log(`${TAG} readers: ${helper.readers.length ? helper.readers.map((r) => `${r.name} (${r.card})`).join(', ') : 'none plugged in'}`);
  }).catch(() => undefined);
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
});
