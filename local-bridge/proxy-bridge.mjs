#!/usr/bin/env node
/**
 * Proxy local bridge for the esipaXplorer web app (PLAN.md §4.3).
 *
 * A browser cannot read a session folder, tail nginx's logs or receive the
 * mitmproxy addon's records, so this zero-dependency bridge does it: it
 * receives every request / response / error record the esipa_tap.py addon
 * POSTs, pairs them by flow id, tails nginx's access and error logs and the
 * session's flows.jsonl (the record of truth, so a record the POST missed is
 * picked up from the file), owns the session folder, and streams everything to
 * the page as Server-Sent Events. In M1 nginx and mitmdump are started by
 * start-proxy.bat; the bridge reports what it sees (nginx's pid file, the
 * addon's last record). Process control (/nginx/*, /mitm/*, /dns/*, /start,
 * /stop) comes with M2.
 *
 * Usage:
 *   node proxy-bridge.mjs [--allow <origin>]... [--session <dir>]
 *
 * Pages served from this computer (localhost, *.localhost, 127.0.0.1, [::1])
 * may always use the bridge. A page served from anywhere else is refused
 * until it is allowed — when such a page knocks, the bridge names it in its
 * window and, in a console, asks whether to allow it ("y" is remembered in
 * proxy-allowed-origins.txt, next to this file). An origin can also be given
 * with --allow, PROXY_BRIDGE_ORIGINS or a line of that file. The addon's
 * POST /ingest carries no Origin and is let through (loopback only).
 *
 * Environment:
 *   PROXY_BRIDGE_PORT     HTTP port (default 8734)
 *   PROXY_BRIDGE_ORIGINS  web app origins allowed besides the pages of this computer, comma separated
 *   PROXY_BRIDGE_LAB_INI  another lab.ini (default: lab.ini next to this file; network.ini is read next to it)
 *   PROXY_BRIDGE_LAB_CONF another path for the rendered lab.conf (default: nginx/conf/lab.conf)
 *
 * Endpoints (for allowed pages; any other page gets 403 { error: "ORIGIN_NOT_ALLOWED", origin, prompt, message }):
 *   GET  /state                 { version, elevated, session, nginx, mitm, dns, consistency, lab, flows, logs, clients }
 *   GET  /events                SSE: retry 2000, a "state" event first (re-sent whenever it changes), then "flow", "dns" and
 *                               "log" events with id: <seq>; Last-Event-ID replays what was missed (5 000-event backlog)
 *   GET  /flows?since=<seq>     the exchanges (paired records) with a seq above since, for a page without SSE
 *   GET  /body?flow=<id>&phase=request|response   the exact bytes of one message (application/octet-stream)
 *   GET  /sessions              [{ dir, stamp, startedAt, flows, dns, apdus, bytes }] newest first
 *   GET  /sessions/<stamp>/<file>   one file of a past session as on disk
 *   GET  /config                lab.ini as { text, values }
 *   POST /ingest                the addon's records (schema 1); 409 SCHEMA_MISMATCH to any other schema
 *   POST /session/new           closes the current session folder (nginx logs copied in) and opens a new one;
 *                               with Accept: text/plain the answer is the new folder's path alone (for start-proxy.bat)
 *   POST /config                { section, key, value } or { values: [...] }: edits lab.ini (comments kept), renders lab.conf
 *   POST /clear                 empties the in-memory backlog (the session folder is untouched)
 *   POST /nginx/test · /start · /stop · /reload   nginx -t → { ok, output }; spawn; -s stop then taskkill; -s reload
 *   POST /nginx/debug { on }    server-level error_log debug in the rendered lab.conf and a reload (Debug handshake)
 *   GET  /nginx/effective       nginx -T (Show effective config)
 *   POST /mitm/start · /stop    mitmdump with the A.2 command line, MITMPROXY_SSLKEYLOGFILE in the session folder
 *   POST /dns/start · /stop     the DNS responder on [front] bind_ip:[dns] port (A → proxy_ip, AAAA → NODATA, others forwarded, shadow)
 *   POST /start · /stop         the whole lab in order: consistency check, lab.conf render, nginx -t, session folder,
 *                               DNS bind, mitmdump, nginx — stop in reverse
 */
import { createServer } from 'node:http';
import { existsSync, readFileSync, writeFileSync, createReadStream, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import { BridgeError, OriginGuard, corsHeaders, sendJson, sendText, sendError, readRawBody, readJsonBody, sseText, openSse, checkElevation } from './bridge-common.mjs';
import { FlowStore, IngestError, ESIPA_SCHEMA } from './flow-store.mjs';
import { LogTail } from './log-tail.mjs';
import { newSessionDir, newestSessionDir, listSessions, describeSession, sessionFilePath, archiveNginxLogs } from './session-folder.mjs';
import { parseIni, iniGet, setIniValue } from './ini.mjs';
import { renderLabConf, resolveBindIp, syncNetworkIni, labConfIsCurrent, labSettings, fwd, DEFAULT_LAB_CONF, REPO_ROOT } from './lab-conf.mjs';
import { NginxRunner } from './nginx-runner.mjs';
import { MitmRunner, mitmArgs } from './mitm-runner.mjs';
import { listeners, excludedRanges, portHints } from './ports.mjs';
import { DnsResponder, isLocalAddress } from './dns-responder.mjs';
import { TechnitiumPoller } from './technitium.mjs';
import { appendFileSync } from 'node:fs';

const HERE = dirname(fileURLToPath(import.meta.url));
const TAG = '[proxy]';
const HOST = '127.0.0.1';
const PORT = Number(process.env.PROXY_BRIDGE_PORT ?? 8734);
const LAB_INI = process.env.PROXY_BRIDGE_LAB_INI ?? join(HERE, 'lab.ini');
/** network.ini sits next to the lab.ini in use (both bridges read it). */
const NETWORK_INI = join(dirname(LAB_INI), 'network.ini');
/** The rendered include nginx.conf pulls in (PROXY_BRIDGE_LAB_CONF: elsewhere, for tests). */
const LAB_CONF = process.env.PROXY_BRIDGE_LAB_CONF ?? DEFAULT_LAB_CONF;
const ALLOWED_FILE = join(HERE, 'proxy-allowed-origins.txt');
/** The addon's records: a GetBoundProfilePackageResponseEsipa is a few hundred kB; base64 and JSON on top. */
const MAX_INGEST_BODY = 16 << 20;
const MAX_BODY = 1 << 20;
/** How long the addon may stay silent while mitmdump runs before the card says so. */
const ADDON_SILENT_MS = 10000;

/**
 * Raised whenever the web app needs something new from the bridge: a page
 * newer than the running bridge asks for a restart instead of misreading it.
 * 1: ingest (schema 1), SSE with Last-Event-ID replay, log tail, session folder, lab.ini editing;
 *    process control (/nginx/*, /mitm/*, /start, /stop), port hints — same snapshot shape, so still 1.
 */
export const BRIDGE_VERSION = 1;

// ---- Configuration

let labText = '';
let lab = {};
let elevated = null;

function readLab() {
  labText = existsSync(LAB_INI) ? readFileSync(LAB_INI, 'utf8') : '';
  lab = parseIni(labText);
}
readLab();

const sessionsDir = () => fwd(iniGet(lab, 'paths', 'sessions_dir', join(REPO_ROOT, 'sessions')));
const nginxPrefix = () => fwd(iniGet(lab, 'paths', 'nginx_prefix', 'C:/esipa-lab/nginx'));
const nginxLog = (name) => join(nginxPrefix(), 'logs', name);

/** The certificates of a PEM file as base64 DER, in file order (cached by size and mtime); [] when the file is missing. */
const pemCache = new Map();
function pemChainB64(path) {
  if (!path) return [];
  let st;
  try { st = statSync(path); } catch { return []; }
  const key = `${st.size}:${st.mtimeMs}`;
  const hit = pemCache.get(path);
  if (hit && hit.key === key) return hit.chain;
  const chain = [];
  for (const m of readFileSync(path, 'utf8').matchAll(/-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g)) chain.push(m[1].replace(/\s+/g, ''));
  pemCache.set(path, { key, chain });
  return chain;
}

/**
 * The lab as one block of GET /state (PLAN §4.4: the Lab setup dialog, the Wireshark card and the TLS & HTTP
 * list read it): the addresses and names of lab.ini, the file nginx serves and its certificates, the CI root.
 */
function labSummary() {
  const s = safeSettings();
  const bindIp = s?.bindIp ?? iniGet(lab, 'front', 'bind_ip', 'auto');
  const pkiDir = s?.pkiDir ?? fwd(iniGet(lab, 'paths', 'pki_dir', join(REPO_ROOT, 'pki')));
  const trustedCa = iniGet(lab, 'eim', 'trusted_ca', 'ci-root.pem');
  return {
    bindIp,
    httpsPort: s?.port ?? Number(iniGet(lab, 'front', 'https_port', '443')),
    fqdn: iniGet(lab, 'eim', 'fqdn', 'eim.test.example'),
    eimId: iniGet(lab, 'eim', 'eim_id', iniGet(lab, 'eim', 'fqdn', 'eim.test.example')),
    upstream: iniGet(lab, 'eim', 'upstream', ''),
    adminProtocol: iniGet(lab, 'eim', 'admin_protocol', 'gsma/rsp/v1.3.0'),
    pkiDir,
    chain: s?.chain ?? iniGet(lab, 'front', 'chain', 'leaf'),
    curve: s?.curve ?? iniGet(lab, 'front', 'curve', 'prime256v1'),
    tls13: s?.tls13 ?? false,
    keepaliveS: s?.keepalive ?? Number(iniGet(lab, 'front', 'keepalive_s', '600')),
    mitmListen: s?.mitmListen ?? iniGet(lab, 'mitm', 'listen', '127.0.0.1:8080'),
    dnsPort: Number(iniGet(lab, 'dns', 'port', '53')) || 53,
    nginxPrefix: nginxPrefix(),
    nginxConf: fwd(join(REPO_ROOT, 'nginx', 'conf', 'nginx.conf')),
    repoRoot: fwd(REPO_ROOT),
    sessionsDir: fwd(sessionsDir()),
    servedChainFile: s?.certificate ?? null,
    servedChainB64: pemChainB64(s?.certificate ?? null),
    ciRootFile: `${pkiDir}/ci-root.pem`,
    ciRootB64: pemChainB64(`${pkiDir}/ci-root.pem`),
    trustedCa: /[\\/]/.test(trustedCa) ? fwd(trustedCa) : `${pkiDir}/${trustedCa}`,
  };
}

// ---- State

const store = new FlowStore({ bodyFile: (flowId, phase) => (session.dir ? `${fwd(session.dir)}/flows.jsonl#${flowId}:${phase}` : null) });
const clients = new Set();
let lastPublished = '';
const session = { dir: null, startedAt: null };
const tails = { access: null, error: null, flows: null, mitm: null };

// ---- Runners (PLAN §4.1, §4.2): an executable path ending in .mjs is run through Node (the tests' fakes).
const NGINX_CONF = fwd(join(REPO_ROOT, 'nginx', 'conf', 'nginx.conf'));
function exeOf(path) {
  const p = String(path).trim();
  return /\.mjs$/i.test(p) ? { exe: process.execPath, argsPrefix: [p] } : { exe: p, argsPrefix: [] };
}
let nginx = null;
let mitm = null;
function runners() {
  const nx = exeOf(iniGet(lab, 'paths', 'nginx_exe', 'C:/esipa-lab/nginx/nginx.exe'));
  if (!nginx || nginx.exe !== nx.exe || nginx.prefix !== nginxPrefix()) {
    nginx = new NginxRunner({ ...nx, prefix: nginxPrefix(), conf: NGINX_CONF, log: bridgeLog, onChange: publish });
  }
  const md = exeOf(iniGet(lab, 'paths', 'mitmdump_exe', 'mitmdump'));
  const restart = iniGet(lab, 'mitm', 'restart', 'auto') !== 'off';
  if (!mitm || mitm.exe !== md.exe) mitm = new MitmRunner({ ...md, log: bridgeLog, onChange: publish, restart });
  mitm.restart = restart;
  return { nginx, mitm };
}
let hints = [];
let debugHandshake = false;

// ---- DNS responder (PLAN §4.6) and the bind_ip watch (every 5 s: is bind_ip still one of this PC's addresses?)
let dns = null;
let bindIpWatch = { ip: null, missing: false };

function dnsResponder() {
  const settings = safeSettings();
  const bindIp = settings?.bindIp ?? '127.0.0.1';
  const net = existsSync(NETWORK_INI) ? parseIni(readFileSync(NETWORK_INI, 'utf8')) : {};
  const answerIp = iniGet(net, 'bearer', 'proxy_ip', bindIp);
  const want = { bindIp, port: Number(iniGet(lab, 'dns', 'port', '53')) || 53, fqdn: iniGet(lab, 'eim', 'fqdn', 'eim.test.example'), answerIp, upstream: iniGet(lab, 'dns', 'upstream', 'auto'), shadow: iniGet(lab, 'dns', 'shadow', 'on') !== 'off', tcp: iniGet(lab, 'dns', 'tcp', 'off') === 'on' };
  if (iniGet(lab, 'dns', 'mode', 'bridge') === 'technitium') {
    // The Technitium fallback (§4.6): the server answers, this bridge keeps the zone right and polls its query log.
    if (!dns || !(dns instanceof TechnitiumPoller) || dns.state === 'off') {
      const pass = process.env.TECHNITIUM_PASS ?? iniGet(lab, 'dns', 'technitium_pass', '');
      dns = new TechnitiumPoller({ url: iniGet(lab, 'dns', 'technitium_url', 'http://localhost:5380'), user: iniGet(lab, 'dns', 'technitium_user', 'admin'), pass, zone: iniGet(lab, 'dns', 'technitium_zone', want.fqdn), fqdn: want.fqdn, answerIp, pollMs: Number(iniGet(lab, 'dns', 'technitium_poll_ms', '1000')) || 1000, onEvent: onDnsEvent, log: bridgeLog });
      if (!pass) bridgeLog('Technitium: [dns] technitium_pass is empty — set it in lab.ini or in TECHNITIUM_PASS before start-proxy-bridge.bat (the token is requested at start and never stored)');
    }
    return dns;
  }
  if (!dns || dns instanceof TechnitiumPoller || (dns.state !== 'running' && (dns.bindIp !== want.bindIp || dns.port !== want.port || dns.fqdn !== want.fqdn.toLowerCase() || dns.answerIp !== want.answerIp))) {
    dns = new DnsResponder({ ...want, log: bridgeLog, onEvent: onDnsEvent });
  }
  return dns;
}

function onDnsEvent(event) {
  if (session.dir) { try { appendFileSync(join(session.dir, 'dns.jsonl'), JSON.stringify(event) + '\n'); } catch { /* folder gone */ } }
  store.emit('dns', event);
  publish();
}

function dnsStatus() {
  const mode = iniGet(lab, 'dns', 'mode', 'bridge');
  const d = dns?.snapshot();
  return {
    mode,
    state: mode === 'off' ? 'off' : d?.state ?? 'off',
    bind: d?.bind ?? null,
    port: d?.port ?? (Number(iniGet(lab, 'dns', 'port', '53')) || 53),
    fqdn: d?.fqdn ?? iniGet(lab, 'eim', 'fqdn', ''),
    answers: d?.answers ?? null,
    upstream: d?.upstream ?? null,
    upstreamInfo: d?.upstreamInfo ?? '',
    shadow: iniGet(lab, 'dns', 'shadow', 'on') !== 'off',
    tcp: iniGet(lab, 'dns', 'tcp', 'off') === 'on',
    queries: d?.queries ?? 0,
    counts: d?.counts ?? { queries: 0, local: 0, forwarded: 0, shadow: 0, servfail: 0 },
    error: d?.error ?? '',
    hints: hints.filter((h) => h.proto === 'udp'),
    note: mode === 'technitium' ? `Technitium fallback: ${d?.state === 'running' ? 'zone kept, query log polled' : 'the console API at ' + iniGet(lab, 'dns', 'technitium_url', 'http://localhost:5380')}` : undefined,
  };
}

function watchBindIp() {
  const check = () => {
    const settings = safeSettings();
    if (!settings) return;
    const ip = settings.bindIp;
    const missing = !isLocalAddress(ip);
    if (missing !== bindIpWatch.missing || ip !== bindIpWatch.ip) { bindIpWatch = { ip, missing }; publish(); }
  };
  check();
  const t = setInterval(check, 5000);
  t.unref?.();
}

/** The §4.3 self-check: who holds the lab's ports (own processes left out). */
function refreshHints() {
  try {
    const found = listeners();
    const own = [process.pid, nginx?.pid, mitm?.pid].filter(Boolean);
    const settings = safeSettings();
    hints = portHints({ listenersFound: found, ranges: excludedRanges(), bindIp: settings?.bindIp, httpsPort: settings?.port ?? 443, mitmPort: Number((settings?.mitmListen ?? '127.0.0.1:8080').split(':').pop()), dnsPort: Number(iniGet(lab, 'dns', 'port', '53')), bridgePort: PORT, ownPids: own });
  } catch (e) {
    hints = [];
    bridgeLog(`port check skipped: ${e.message}`);
  }
  return hints;
}

function safeSettings() {
  try { return labSettings(labText, resolveBindIp(labText).ip); } catch { return null; }
}

// A page newer than this bridge ignores events it does not know; this bridge forwards every store event as it is.
store.onEvent((entry) => {
  const text = sseText(entry.event, entry.data, entry.seq);
  for (const res of clients) res.write(text);
  if (entry.event === 'flow') publish();
});

function nginxStatus() {
  const r = runners().nginx;
  if (r.state !== 'off') return { ...r.snapshot(), hints: hints.filter((h) => h.port === (safeSettings()?.port ?? 443)), debug: debugHandshake };
  // Nothing spawned by this bridge: the pid file still tells about an nginx started by start-proxy.bat.
  const pidFile = join(nginxPrefix(), 'logs', 'nginx.pid');
  let pid = null;
  let alive = false;
  try {
    pid = Number(readFileSync(pidFile, 'utf8').trim()) || null;
    if (pid) { process.kill(pid, 0); alive = true; }
  } catch { alive = false; }
  return { state: alive ? 'running' : 'off', source: 'pid-file', pid: alive ? pid : null, listen: [], test: r.lastTest, error: '', stderrTail: [], hints: hints.filter((h) => h.port === (safeSettings()?.port ?? 443)), debug: debugHandshake };
}

function mitmStatus() {
  const addon = store.addonStatus(ADDON_SILENT_MS);
  const r = runners().mitm;
  const own = r.state !== 'off';
  return {
    state: own ? r.state : addon.state === 'ok' ? 'running' : 'off',   // a mitmdump this bridge did not spawn is known only through its addon
    source: own ? 'runner' : 'addon',
    pid: r.pid,
    restarts: r.restarts,
    lastExit: r.lastExit,
    error: r.error,
    stderrTail: r.stderrTail,
    restart: iniGet(lab, 'mitm', 'restart', 'auto'),
    args: r.args,
    hints: hints.filter((h) => h.proto === 'tcp' && h.port === Number((safeSettings()?.mitmListen ?? '127.0.0.1:8080').split(':').pop())),
    listen: iniGet(lab, 'mitm', 'listen', '127.0.0.1:8080'),
    upstream: iniGet(lab, 'eim', 'upstream', ''),
    sni: iniGet(lab, 'eim', 'fqdn', ''),
    addonSeenAt: addon.addonSeenAt,
    addonSilentMs: addon.silentMs,
    addonState: addon.state,
  };
}

/** PLAN §4.3: lab.ini [front] bind_ip, network.ini [bearer] dns and proxy_ip must agree. */
function consistency() {
  const lines = [];
  let bindIp;
  try {
    bindIp = resolveBindIp(labText).ip;
  } catch (e) {
    lines.push({ text: e.message, tone: 'ko' });
    return lines;
  }
  if (existsSync(NETWORK_INI)) {
    const net = parseIni(readFileSync(NETWORK_INI, 'utf8'));
    const dns = iniGet(net, 'bearer', 'dns', '');
    const proxyIp = iniGet(net, 'bearer', 'proxy_ip', '');
    const dnsList = dns.split(/[\s,]+/).filter(Boolean);
    if (dnsList.length && !dnsList.includes(bindIp)) lines.push({ text: `The emulator hands out DNS ${dnsList.join(', ')} but the responder is bound to ${bindIp} — the eUICC's queries would leave the PC; fix \`network.ini [bearer] dns\`.`, tone: 'ko' });
    if (proxyIp && proxyIp !== bindIp) lines.push({ text: `The responder would answer ${proxyIp} for the eIM FQDN but nginx listens on ${bindIp} — the eUICC's TCP channel would miss the proxy; fix \`network.ini [bearer] proxy_ip\`.`, tone: 'ko' });
  }
  if (bindIpWatch.missing && bindIpWatch.ip === bindIp) {
    const running = (nginx && nginx.state === 'running') || (dns && dns.state === 'running');
    let other = '';
    for (const list of Object.values(os.networkInterfaces())) for (const a of list || []) if (a.family === 'IPv4' && !a.internal && !other) other = a.address;
    lines.push({ text: running
      ? `The Wi-Fi address changed from ${bindIp} to ${other || 'another address'} — the eUICC's DNS queries and TCP channels now leave the PC; stop the lab, start it again and reset the card so it asks for DNS again`
      : `${bindIp} is not an address of this PC${other ? ` (Wi-Fi now has ${other})` : ''} — set \`[front] bind_ip = auto\`, or fix lab.ini and network.ini`, tone: 'ko' });
  }
  if (existsSync(LAB_CONF) && !labConfIsCurrent(readFileSync(LAB_CONF, 'utf8'), labText)) {
    lines.push({ text: 'lab.conf was not rendered from the current lab.ini — render it again (start-proxy.bat does, or POST /config)', tone: 'warn' });
  }
  const mitmListen = iniGet(lab, 'mitm', 'listen', '127.0.0.1:8080');
  const expected = `http://127.0.0.1:${PORT}/ingest`;
  if (store.addonSeenAt === null && runners().mitm.state === 'running' && Date.now() - (runners().mitm.startedAt ?? 0) > 15000) lines.push({ text: `mitmdump is running but its addon has not reported — its esipa_bridge option must be ${expected}`, tone: 'ko' });
  void mitmListen;
  return lines;
}

function snapshot() {
  return {
    version: BRIDGE_VERSION,
    elevated,
    session: { dir: session.dir ? fwd(session.dir) : null, startedAt: session.startedAt },
    nginx: nginxStatus(),
    mitm: mitmStatus(),
    dns: dnsStatus(),
    consistency: consistency(),
    lab: labSummary(),
    hints,
    flows: store.summary(),
    logs: { count: store.logs.length },
    clients: clients.size,
    schema: ESIPA_SCHEMA,
    labIni: fwd(LAB_INI),
  };
}

function publish() {
  const payload = JSON.stringify(snapshot());
  if (payload === lastPublished) return;
  lastPublished = payload;
  for (const res of clients) res.write(`event: state\ndata: ${payload}\n\n`);
}

function bridgeLog(line) {
  console.log(`${TAG} ${line}`);
  store.log('bridge', line);
}

// ---- Tails

function startNginxTails() {
  tails.access?.stop();
  tails.error?.stop();
  tails.access = new LogTail(nginxLog('esipa.json.log'), (line) => store.log('nginx-access', line));
  tails.error = new LogTail(nginxLog('error.log'), (line) => store.log('nginx-error', line));
}

/** The session's flows.jsonl is the record of truth: every line is offered to the store, which drops what the POST already brought. */
function startSessionTails(fromStart) {
  tails.flows?.stop();
  tails.mitm?.stop();
  if (!session.dir) return;
  tails.flows = new LogTail(join(session.dir, 'flows.jsonl'), (line) => {
    let rec;
    try { rec = JSON.parse(line); } catch { return; }
    try {
      const r = store.ingest(rec, 'file');
      if (r.accepted) store.recoveredFromFile = (store.recoveredFromFile ?? 0) + 1;
    } catch (e) {
      if (e instanceof IngestError && e.status === 409) bridgeLog(`flows.jsonl: ${e.message}`);
    }
  }, { fromStart });
  tails.mitm = new LogTail(join(session.dir, 'mitmdump.log'), (line) => store.log('mitm', line), { fromStart });
}

function openSession(dir, { fromStart } = { fromStart: false }) {
  session.dir = dir;
  session.startedAt = (() => { try { return statSync(dir).birthtimeMs || statSync(dir).mtimeMs; } catch { return Date.now(); } })();
  startSessionTails(fromStart);
  publish();
}

function newSession() {
  if (session.dir) {
    const copied = archiveNginxLogs(nginxPrefix(), session.dir, session.startedAt);
    if (copied.length) bridgeLog(`session ${session.dir}: ${copied.join(', ')} copied in`);
  }
  const dir = newSessionDir(sessionsDir());
  store.clear();
  openSession(dir, { fromStart: true });
  bridgeLog(`new session folder ${fwd(dir)}`);
  return dir;
}

// ---- Bodies

/** Reads one message's bytes back from the session's flows.jsonl (the addon's record of truth). */
async function bodyOf(flowId, phase) {
  if (!session.dir) throw new BridgeError(404, 'NO_SESSION', 'no session folder');
  const path = join(session.dir, 'flows.jsonl');
  if (!existsSync(path)) throw new BridgeError(404, 'NOT_FOUND', 'flows.jsonl not found in the session folder');
  const rl = createInterface({ input: createReadStream(path), crlfDelay: Infinity });
  for await (const line of rl) {
    if (!line.includes(flowId)) continue;
    let rec;
    try { rec = JSON.parse(line); } catch { continue; }
    if (rec.flowId === flowId && rec.phase === phase) return Buffer.from(rec.bodyB64 || '', 'base64');
  }
  throw new BridgeError(404, 'NOT_FOUND', `no ${phase} record for flow ${flowId}`);
}

// ---- lab.ini editing

function applyConfig(values) {
  let text = labText;
  for (const { section, key, value } of values) {
    if (typeof section !== 'string' || typeof key !== 'string' || typeof value !== 'string') throw new BridgeError(400, 'BAD_REQUEST', 'each value needs section, key and value strings');
    if (/[\r\n]/.test(section + key + value)) throw new BridgeError(400, 'BAD_REQUEST', 'no line breaks in a value');
    text = setIniValue(text, section, key, value);
  }
  const bind = resolveBindIp(text);                 // validates, and renders below
  const conf = renderLabConf(text, bind.ip);
  writeFileSync(LAB_INI, text);
  writeFileSync(LAB_CONF, conf);
  if (bind.source === 'auto' && existsSync(NETWORK_INI)) {
    const net = readFileSync(NETWORK_INI, 'utf8');
    const synced = syncNetworkIni(net, bind.ip);
    if (synced !== net) writeFileSync(NETWORK_INI, synced);
  }
  readLab();
  bridgeLog(`lab.ini: ${values.map((v) => `[${v.section}] ${v.key} = ${v.value}`).join(', ')} — lab.conf rendered (bind_ip ${bind.ip})`);
  publish();
  return { text: labText, values: lab, bindIp: bind.ip };
}

// ---- Lab control (PLAN §4.3: POST /start = consistency check, lab.conf render, nginx -t, DNS bind, mitmdump, nginx)

/** Renders lab.conf from the current lab.ini (debug level forced while Debug handshake is on); returns the settings. */
function renderNow() {
  const bind = resolveBindIp(labText);
  const text = debugHandshake ? setIniValue(labText, 'front', 'error_level', 'debug') : labText;
  writeFileSync(LAB_CONF, renderLabConf(text, bind.ip));
  if (bind.source === 'auto' && existsSync(NETWORK_INI)) {
    const net = readFileSync(NETWORK_INI, 'utf8');
    const synced = syncNetworkIni(net, bind.ip);
    if (synced !== net) writeFileSync(NETWORK_INI, synced);
  }
  return labSettings(labText, bind.ip);
}

function listenOf(settings) {
  return settings.bindIp === '127.0.0.1' ? [`127.0.0.1:${settings.port}`] : [`${settings.bindIp}:${settings.port}`, `127.0.0.1:${settings.port}`];
}

async function startMitm() {
  const { mitm: m } = runners();
  if (!session.dir) newSession();
  const trusted = iniGet(lab, 'eim', 'trusted_ca', 'ci-root.pem');
  const pkiDir = fwd(iniGet(lab, 'paths', 'pki_dir', join(REPO_ROOT, 'pki')));
  const args = mitmArgs({
    upstream: iniGet(lab, 'eim', 'upstream', 'https://eim.test.example:443'),
    listen: iniGet(lab, 'mitm', 'listen', '127.0.0.1:8080'),
    sni: iniGet(lab, 'eim', 'fqdn', 'eim.test.example'),
    sessionDir: session.dir,
    bridgeUrl: `http://${HOST}:${PORT}/ingest`,
    trustedCa: /^[A-Za-z]:|^[\\/]/.test(trusted) ? fwd(trusted) : `${pkiDir}/${trusted}`,
    tcpTimeoutS: Number(iniGet(lab, 'mitm', 'tcp_timeout_s', '600')) || 600,
    addon: fwd(join(HERE, 'esipa_tap.py')),
    web: iniGet(lab, 'mitm', 'mitmweb', 'off') === 'on',
  });
  m.startedAt = Date.now();
  return m.start({ args, sessionDir: session.dir, keylog: iniGet(lab, 'mitm', 'keylog', 'on') !== 'off' });
}

async function startLab() {
  const ko = consistency().filter((c) => c.tone === 'ko' && !/addon has not reported/.test(c.text));
  if (ko.length) throw new BridgeError(409, 'CONSISTENCY', ko.map((c) => c.text).join('\n'));
  let settings;
  try { settings = renderNow(); } catch (e) { throw new BridgeError(409, 'LAB_INI', e.message); }
  const { nginx: n } = runners();
  const t = n.test();
  if (!t.ok) { refreshHints(); throw new BridgeError(409, 'NGINX_TEST', t.output); }
  if (!session.dir || store.summary().count > 0) newSession();
  let dnsResult = { ok: true, skipped: true };
  if (iniGet(lab, 'dns', 'mode', 'bridge') !== 'off') {
    dnsResult = await dnsResponder().start();
    if (!dnsResult.ok) refreshHints();   // the lab goes on: nginx and mitmdump still work, the card says why the eUICC's queries will not reach us
  } else bridgeLog(`DNS responder not started ([dns] mode = ${iniGet(lab, 'dns', 'mode', 'bridge')})`);
  const m = await startMitm();
  const ng = await n.start(listenOf(settings));
  if (!ng.ok) refreshHints();
  publish();
  return { ok: ng.ok && m.ok, session: fwd(session.dir), nginx: ng, mitm: m, dns: dnsResult, hints: nginxStatus().hints };
}

async function stopLab() {
  const { nginx: n, mitm: m } = runners();
  const ng = await n.stop();
  const md = await m.stop();
  const dn = dns ? dns.stop() : { ok: true };
  if (session.dir) { const copied = archiveNginxLogs(nginxPrefix(), session.dir, session.startedAt); if (copied.length) bridgeLog(`session ${fwd(session.dir)}: ${copied.join(', ')} copied in`); }
  publish();
  return { ok: true, nginx: ng, mitm: md, dns: dn };
}

// ---- HTTP

const guard = new OriginGuard({ tag: TAG, file: ALLOWED_FILE, envVar: 'PROXY_BRIDGE_ORIGINS', what: 'the proxy records and nginx logs of this computer', onShutdown: shutdown });
let sessionArg = null;
for (let i = 0; i < guard.rest.length; i++) {
  if (guard.rest[i] === '--session' && i + 1 < guard.rest.length) sessionArg = guard.rest[++i];
  else console.warn(`${TAG} unknown argument "${guard.rest[i]}" ignored (usage: node proxy-bridge.mjs [--allow <origin>]... [--session <dir>])`);
}

async function handleGet(req, res, url) {
  const path = url.pathname;
  if (path === '/events') {
    openSse(req, res);
    res.write(`event: state\ndata: ${JSON.stringify(snapshot())}\n\n`);
    const lastId = Number(req.headers['last-event-id'] ?? url.searchParams.get('lastEventId') ?? 0) || 0;
    for (const entry of store.since(lastId)) res.write(sseText(entry.event, entry.data, entry.seq));
    clients.add(res);
    publish();
    req.on('close', () => { clients.delete(res); publish(); });
    return true;
  }
  if (path === '/state') { sendJson(req, res, 200, snapshot()); return true; }
  if (path === '/flows') {
    const since = Number(url.searchParams.get('since') ?? 0) || 0;
    sendJson(req, res, 200, { lastSeq: store.seq, flows: store.exchanges().filter((x) => x.seq > since) });
    return true;
  }
  if (path === '/body') {
    const flowId = url.searchParams.get('flow') ?? '';
    const phase = url.searchParams.get('phase') ?? 'response';
    if (!flowId || !['request', 'response', 'error'].includes(phase)) throw new BridgeError(400, 'BAD_REQUEST', 'flow=<flowId>&phase=request|response');
    const bytes = await bodyOf(flowId, phase);
    res.writeHead(200, { ...corsHeaders(req), 'Content-Type': 'application/octet-stream', 'Content-Length': bytes.length });
    res.end(bytes);
    return true;
  }
  if (path === '/sessions') {
    const list = await Promise.all(listSessions(sessionsDir()).map(describeSession));
    sendJson(req, res, 200, list.map(({ files, ...rest }) => ({ ...rest, dir: fwd(rest.dir), current: rest.dir === session.dir })));
    return true;
  }
  const m = /^\/sessions\/([^/]+)\/([^/]+)$/.exec(path);
  if (m) {
    const file = sessionFilePath(sessionsDir(), decodeURIComponent(m[1]), decodeURIComponent(m[2]));
    if (!file) throw new BridgeError(400, 'BAD_REQUEST', 'a session file is <stamp>/<file>, without .. or separators');
    if (!existsSync(file)) throw new BridgeError(404, 'NOT_FOUND', `${m[1]}/${m[2]} not found`);
    const size = statSync(file).size;
    const type = /\.(jsonl|log|txt|conf|ini)$/i.test(file) ? 'text/plain; charset=utf-8' : 'application/octet-stream';
    res.writeHead(200, { ...corsHeaders(req), 'Content-Type': type, 'Content-Length': size });
    createReadStream(file).pipe(res);
    return true;
  }
  if (path === '/config') { sendJson(req, res, 200, { path: fwd(LAB_INI), text: labText, values: lab }); return true; }
  if (path === '/nginx/effective') { sendJson(req, res, 200, runners().nginx.effective()); return true; }
  return false;
}

async function handlePost(req, res, url) {
  const path = url.pathname;
  if (path === '/ingest') {
    const raw = await readRawBody(req, MAX_INGEST_BODY);
    let record;
    try { record = JSON.parse(raw.toString('utf8')); } catch { throw new BridgeError(400, 'BAD_REQUEST', 'the record is not JSON'); }
    try {
      const r = store.ingest(record, 'post');
      sendJson(req, res, 200, { accepted: r.accepted, seq: r.exchange?.seq ?? null });
    } catch (e) {
      if (e instanceof IngestError) {
        if (e.status === 409) bridgeLog(`ingest refused: ${e.message} — restart mitmdump (addon older or newer than this bridge)`);
        throw new BridgeError(e.status, e.error, e.message);
      }
      throw e;
    }
    publish();
    return true;
  }
  if (path === '/session/new') {
    const dir = newSession();
    if (/text\/plain/.test(req.headers.accept ?? '')) sendText(req, res, 200, dir);
    else sendJson(req, res, 200, { dir: fwd(dir), startedAt: session.startedAt });
    return true;
  }
  if (path === '/config') {
    const body = await readJsonBody(req, MAX_BODY);
    const values = Array.isArray(body.values) ? body.values : [body];
    if (!values.length) throw new BridgeError(400, 'BAD_REQUEST', 'nothing to set');
    sendJson(req, res, 200, applyConfig(values));
    return true;
  }
  if (path === '/start') { sendJson(req, res, 200, await startLab()); return true; }
  if (path === '/stop') { sendJson(req, res, 200, await stopLab()); return true; }
  if (path === '/nginx/test') { renderNow(); sendJson(req, res, 200, runners().nginx.test()); return true; }
  if (path === '/nginx/start') {
    let settings;
    try { settings = renderNow(); } catch (e) { throw new BridgeError(409, 'LAB_INI', e.message); }
    const r = await runners().nginx.start(listenOf(settings));
    if (!r.ok) refreshHints();
    sendJson(req, res, r.ok ? 200 : 409, { ...r, hints: nginxStatus().hints });
    return true;
  }
  if (path === '/nginx/stop') { sendJson(req, res, 200, await runners().nginx.stop()); return true; }
  if (path === '/nginx/reload') { renderNow(); sendJson(req, res, 200, runners().nginx.reload()); return true; }
  if (path === '/nginx/debug') {
    const body = await readJsonBody(req, MAX_BODY);
    debugHandshake = body.on !== false;
    renderNow();
    const r = runners().nginx.reload();
    bridgeLog(`Debug handshake ${debugHandshake ? 'on' : 'off'}: lab.conf rendered with error_log ${debugHandshake ? 'debug' : iniGet(lab, 'front', 'error_level', 'info')} and ${r.ok ? 'nginx reloaded' : 'nginx not reloaded (' + r.output + ')'}`);
    publish();
    sendJson(req, res, 200, { ok: true, debug: debugHandshake, reload: r });
    return true;
  }
  if (path === '/mitm/start') { const r = await startMitm(); sendJson(req, res, r.ok ? 200 : 409, r); return true; }
  if (path === '/mitm/stop') { sendJson(req, res, 200, await runners().mitm.stop()); return true; }
  if (path === '/dns/start') {
    const r = await dnsResponder().start();
    if (!r.ok) refreshHints();
    publish();
    sendJson(req, res, r.ok ? 200 : 409, { ...r, dns: dnsStatus() });
    return true;
  }
  if (path === '/dns/stop') { const r = dns ? dns.stop() : { ok: true }; publish(); sendJson(req, res, 200, { ...r, dns: dnsStatus() }); return true; }
  if (path === '/clear') {
    store.clear();
    publish();
    bridgeLog('backlog cleared');
    sendJson(req, res, 200, { cleared: true });
    return true;
  }
  return false;
}

const server = createServer(async (req, res) => {
  const refusal = guard.refusalOf(req);
  if (refusal === 'host') {
    res.writeHead(403, { 'Content-Type': 'text/plain' });
    res.end('Forbidden: the proxy bridge only answers requests addressed to 127.0.0.1 or localhost.\n');
    return;
  }
  if (refusal === 'origin') {
    const origin = String(req.headers.origin);
    const prompt = guard.noteRefused(origin);
    sendJson(req, res, 403, { error: 'ORIGIN_NOT_ALLOWED', origin, prompt, message: guard.refusalMessage(origin, prompt) });
    return;
  }
  if (req.method === 'OPTIONS') {
    res.writeHead(204, corsHeaders(req));
    res.end();
    return;
  }
  const url = new URL(req.url ?? '/', 'http://localhost');
  try {
    if (req.method === 'GET' && (await handleGet(req, res, url))) return;
    if (req.method === 'POST' && (await handlePost(req, res, url))) return;
  } catch (err) {
    if (!res.headersSent) sendError(req, res, err);
    else res.end();
    return;
  }
  res.writeHead(200, { ...corsHeaders(req), 'Content-Type': 'text/plain' });
  res.end(
    `esipaXplorer proxy bridge v${BRIDGE_VERSION} (${process.version})\nsession: ${session.dir ? fwd(session.dir) : '-'}\nnginx: ${nginxStatus().state}  addon: ${store.addonStatus().state}\n` +
      'endpoints: GET /state, GET /events (SSE), GET /flows?since=, GET /body?flow=&phase=, GET /sessions, GET /sessions/<stamp>/<file>, GET /config,\n' +
      '           POST /ingest, POST /session/new, POST /config, POST /clear\n'
  );
});

server.on('error', (err) => {
  console.error(`${TAG} cannot listen on ${HOST}:${PORT}: ${err.message}${err.code === 'EADDRINUSE' ? ' — another proxy bridge is running' : ''}`);
  process.exit(1);
});

function shutdown() {
  // The children the bridge spawned go with it (nginx started by hand is left alone: its pid is not ours).
  if (mitm?.child) { mitm.stopping = true; mitm.child.kill(); }
  if (nginx?.child && nginx.child.exitCode === null) nginx.child.kill();
  dns?.stop();
  for (const t of Object.values(tails)) t?.stop();
  for (const res of clients) res.end();
  server.close();
  process.exit(0);
}

export function start() {
  server.listen(PORT, HOST, () => {
    console.log(`${TAG} proxy bridge v${BRIDGE_VERSION} listening on http://${HOST}:${PORT} (Node ${process.version})`);
    console.log(`${TAG} lab.ini: ${fwd(LAB_INI)} · sessions: ${sessionsDir()} · nginx logs: ${nginxLog('')}`);
    guard.announce();
    checkElevation((value) => { elevated = value; publish(); });
    startNginxTails();
    runners();
    watchBindIp();
    for (const h of refreshHints()) console.log(`${TAG} ${h.tone}: ${h.text}`);
    const dir = sessionArg ? resolve(sessionArg) : newestSessionDir(sessionsDir());
    if (dir && existsSync(dir)) {
      openSession(dir, { fromStart: true });
      console.log(`${TAG} session folder: ${fwd(dir)} (${sessionArg ? '--session' : 'newest'}; POST /session/new opens another)`);
    } else {
      console.log(`${TAG} no session folder yet — POST /session/new (start-proxy.bat does it) opens one under ${sessionsDir()}`);
    }
    for (const line of consistency()) console.log(`${TAG} ${line.tone}: ${line.text}`);
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
  });
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) start();
