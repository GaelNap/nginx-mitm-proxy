#!/usr/bin/env node
/**
 * Renders nginx/conf/lab.conf — the variable part of the nginx front — from
 * local-bridge/lab.ini (PLAN.md §4.1, §4.3, Appendix A.1).
 *
 * nginx.conf is hand-maintained and pulls this file in with "include lab.conf;"
 * inside its server {}. Rendered here: the listen addresses, the certificate
 * and key paths (chain = leaf | leaf+subca, from [paths] pki_dir), the TLS
 * version set (the three TLS 1.3 lines only when [front] tls13 = on), the
 * curve, the keep-alive, the server-level error_log level and the mitmdump
 * address proxy_pass uses. Every path is written with forward slashes.
 *
 * [front] bind_ip = auto is resolved to the IPv4 of the adapter holding the
 * default route (Windows: Get-NetRoute 0.0.0.0/0, lowest RouteMetric +
 * InterfaceMetric; elsewhere: the first external IPv4 of os.networkInterfaces())
 * and written into network.ini [bearer] local_ip, dns and proxy_ip so the
 * three never drift; lab.ini itself keeps "auto".
 *
 * The first line of the rendered file names the renderer and the SHA-256 of
 * the lab.ini text it was made from, so the bridge can tell a hand-edited
 * lab.conf from a stale one.
 *
 * Usage (M0, from start-proxy.bat; later from the proxy bridge):
 *   node local-bridge/lab-conf.mjs [--lab local-bridge/lab.ini] [--network local-bridge/network.ini]
 *                                  [--out nginx/conf/lab.conf] [--bind-ip 192.168.1.10] [--print | --env]
 * --env prints KEY=VALUE lines (paths, upstream, SNI, session folder…) for start-proxy.bat instead of rendering.
 */
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { networkInterfaces } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { parseIni, iniGet, setIniValue } from './ini.mjs';

export const RENDERER = 'proxy-bridge v1';

const here = dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = resolve(here, '..');
export const DEFAULT_LAB_INI = join(here, 'lab.ini');
export const DEFAULT_NETWORK_INI = join(here, 'network.ini');
export const DEFAULT_LAB_CONF = join(REPO_ROOT, 'nginx', 'conf', 'lab.conf');

/** Windows paths with forward slashes, as nginx accepts them and the rendered include needs them. */
export const fwd = (p) => String(p).trim().replace(/\\/g, '/').replace(/\/+$/, '');

export const sha256 = (text) => createHash('sha256').update(text).digest('hex');

/** Everything lab.conf needs, read from the lab.ini text; bindIp must already be an address (see resolveBindIp). */
export function labSettings(labText, bindIp) {
  const ini = parseIni(labText);
  const pkiDir = fwd(iniGet(ini, 'paths', 'pki_dir', fwd(join(REPO_ROOT, 'pki'))));
  const chain = iniGet(ini, 'front', 'chain', 'leaf');
  if (!['leaf', 'leaf+subca'].includes(chain)) throw new Error(`lab.ini [front] chain = ${chain}: expected leaf or leaf+subca`);
  const tls13 = iniGet(ini, 'front', 'tls13', 'off').toLowerCase();
  if (!['on', 'off'].includes(tls13)) throw new Error(`lab.ini [front] tls13 = ${tls13}: expected on or off`);
  const curve = iniGet(ini, 'front', 'curve', 'prime256v1');
  if (!/^[A-Za-z0-9:]+$/.test(curve)) throw new Error(`lab.ini [front] curve = ${curve}: expected prime256v1, brainpoolP256r1 or prime256v1:brainpoolP256r1`);
  const keepalive = Number(iniGet(ini, 'front', 'keepalive_s', '600'));
  if (!Number.isInteger(keepalive) || keepalive < 0) throw new Error(`lab.ini [front] keepalive_s = ${iniGet(ini, 'front', 'keepalive_s')}: expected a number of seconds`);
  const errorLevel = iniGet(ini, 'front', 'error_level', 'info');
  if (!['debug', 'info', 'notice', 'warn', 'error', 'crit', 'alert', 'emerg'].includes(errorLevel)) throw new Error(`lab.ini [front] error_level = ${errorLevel}: not an nginx log level`);
  const port = Number(iniGet(ini, 'front', 'https_port', '443'));
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error(`lab.ini [front] https_port = ${iniGet(ini, 'front', 'https_port')}: not a port`);
  const mitmListen = iniGet(ini, 'mitm', 'listen', '127.0.0.1:8080');
  if (!/^[0-9.]+:\d+$/.test(mitmListen)) throw new Error(`lab.ini [mitm] listen = ${mitmListen}: expected ip:port`);
  if (!isIpv4(bindIp)) throw new Error(`bind_ip ${bindIp}: not an IPv4 address`);
  return {
    bindIp, port, pkiDir, chain, tls13: tls13 === 'on', curve, keepalive, errorLevel, mitmListen,
    certificate: `${pkiDir}/${chain === 'leaf' ? 'eim-tls.pem' : 'eim-mitm-chain.pem'}`,
    certificateKey: `${pkiDir}/eim-tls.key`,
  };
}

/** The text of lab.conf for one lab.ini text and one resolved bind address. */
export function renderLabConf(labText, bindIp) {
  const s = labSettings(labText, bindIp);
  const lines = [
    `# rendered by ${RENDERER} from lab.ini sha256:${sha256(labText)}`,
    `# bind_ip ${s.bindIp} · chain ${s.chain} · curve ${s.curve} · tls13 ${s.tls13 ? 'on' : 'off'} — do not edit, change lab.ini and render again`,
    `listen ${s.bindIp}:${s.port} ssl;`,
    ...(s.bindIp === '127.0.0.1' ? [] : [`listen 127.0.0.1:${s.port} ssl;`]),   // the loopback listener is for openssl s_client; once is enough
    `ssl_certificate ${s.certificate};`,
    `ssl_certificate_key ${s.certificateKey};`,
  ];
  if (s.tls13) {
    lines.push('ssl_protocols TLSv1.2 TLSv1.3;');
    lines.push('ssl_conf_command Ciphersuites TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384;');
    lines.push('ssl_conf_command NumTickets 0;');
  } else {
    lines.push('ssl_protocols TLSv1.2;');
  }
  lines.push(`ssl_ecdh_curve ${s.curve};`);
  lines.push(`keepalive_timeout ${s.keepalive}s;`);
  lines.push(`error_log logs/error.log ${s.errorLevel};`);
  lines.push(`set $esipa_upstream http://${s.mitmListen};`);
  return lines.join('\n') + '\n';
}

/** True when text is a lab.conf this renderer wrote from exactly this lab.ini text. */
export function labConfIsCurrent(labConfText, labText) {
  return String(labConfText).split(/\r?\n/)[0] === `# rendered by ${RENDERER} from lab.ini sha256:${sha256(labText)}`;
}

export const isIpv4 = (s) => /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.test(s) && s.split('.').every((n) => Number(n) <= 255);

/**
 * The address nginx and the DNS responder bind: lab.ini [front] bind_ip, or
 * the adapter holding the default route when it says auto.
 * Returns { ip, source } with source 'lab.ini' | 'auto' | 'override'.
 */
export function resolveBindIp(labText, { override, platform = process.platform, powershell = spawnSync } = {}) {
  if (override) return { ip: override, source: 'override' };
  const configured = iniGet(parseIni(labText), 'front', 'bind_ip', 'auto');
  if (configured.toLowerCase() !== 'auto') return { ip: configured, source: 'lab.ini' };
  if (platform === 'win32') {
    const cmd = "(Get-NetIPAddress -InterfaceIndex (Get-NetRoute -DestinationPrefix 0.0.0.0/0 -AddressFamily IPv4 | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1).InterfaceIndex -AddressFamily IPv4 | Select-Object -First 1).IPAddress";
    const r = powershell('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', cmd], { encoding: 'utf8', windowsHide: true, timeout: 15000 });
    const ip = String(r.stdout || '').trim();
    if (r.status === 0 && isIpv4(ip)) return { ip, source: 'auto' };
    throw new Error(`bind_ip = auto: no IPv4 default route found (${String(r.stderr || '').trim() || 'PowerShell gave no address'}); set lab.ini [front] bind_ip to the Wi-Fi address`);
  }
  for (const list of Object.values(networkInterfaces())) {
    for (const a of list || []) if (a.family === 'IPv4' && !a.internal) return { ip: a.address, source: 'auto' };
  }
  throw new Error('bind_ip = auto: this host has no external IPv4 address; set lab.ini [front] bind_ip');
}

/** Writes bind_ip into network.ini [bearer] local_ip, dns and proxy_ip (text in, text out; unchanged text when nothing moves). */
export function syncNetworkIni(networkText, ip) {
  let text = networkText;
  for (const key of ['local_ip', 'dns', 'proxy_ip']) text = setIniValue(text, 'bearer', key, ip);
  return text;
}

/** What start-proxy.bat needs from lab.ini, as KEY=VALUE lines (Windows paths for the launcher, forward slashes for nginx). */
export function envLines(labText, bindIp) {
  const ini = parseIni(labText);
  const s = labSettings(labText, bindIp);
  const win = (p) => String(p).trim().replace(/\//g, '\\').replace(/\\+$/, '');
  const pkiWin = win(iniGet(ini, 'paths', 'pki_dir', join(REPO_ROOT, 'pki')));
  const trusted = iniGet(ini, 'eim', 'trusted_ca', 'ci-root.pem');
  const upstream = iniGet(ini, 'eim', 'upstream', 'https://eim.test.example:443');
  if (!/^https:\/\/[^\s@/]+(:\d+)?$/.test(upstream)) throw new Error(`lab.ini [eim] upstream = ${upstream}: expected https://host-or-ip:port`);
  const nginxPrefix = fwd(iniGet(ini, 'paths', 'nginx_prefix', 'C:/esipa-lab/nginx'));
  return [
    `BIND_IP=${s.bindIp}`,
    `HTTPS_PORT=${s.port}`,
    `NGINX_EXE=${win(iniGet(ini, 'paths', 'nginx_exe', 'C:/esipa-lab/nginx/nginx.exe'))}`,
    `NGINX_PREFIX=${nginxPrefix}`,
    `NGINX_CONF=${fwd(join(REPO_ROOT, 'nginx', 'conf', 'nginx.conf'))}`,
    `MITMDUMP_EXE=${iniGet(ini, 'paths', 'mitmdump_exe', 'mitmdump')}`,
    `PKI_DIR=${pkiWin}`,
    `SESSIONS_DIR=${win(iniGet(ini, 'paths', 'sessions_dir', 'C:/esipa-lab/sessions'))}`,
    `EIM_FQDN=${iniGet(ini, 'eim', 'fqdn', 'eim.test.example')}`,
    `EIM_UPSTREAM=${upstream}`,
    `TRUSTED_CA=${/^[A-Za-z]:|^[\\/]/.test(trusted) ? win(trusted) : pkiWin + '\\' + trusted}`,
    `ADMIN_PROTOCOL=${iniGet(ini, 'eim', 'admin_protocol', 'gsma/rsp/v1.3.0')}`,
    `MITM_LISTEN=${s.mitmListen}`,
    `MITM_KEYLOG=${iniGet(ini, 'mitm', 'keylog', 'on').toLowerCase()}`,
    `MITM_WEB=${iniGet(ini, 'mitm', 'mitmweb', 'off').toLowerCase()}`,
    `MITM_TCP_TIMEOUT_S=${iniGet(ini, 'mitm', 'tcp_timeout_s', '600')}`,
    `ADDON=${win(join(REPO_ROOT, 'local-bridge', 'esipa_tap.py'))}`,
  ];
}

/** The CLI: render lab.conf from lab.ini, sync network.ini when bind_ip was auto, say what was done. */
export function main(argv = process.argv.slice(2)) {
  const opt = { lab: DEFAULT_LAB_INI, network: DEFAULT_NETWORK_INI, out: DEFAULT_LAB_CONF, bindIp: '', print: false, env: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--lab') opt.lab = argv[++i];
    else if (a === '--network') opt.network = argv[++i];
    else if (a === '--out') opt.out = argv[++i];
    else if (a === '--bind-ip') opt.bindIp = argv[++i];
    else if (a === '--print') opt.print = true;
    else if (a === '--env') opt.env = true;
    else throw new Error(`unknown argument ${a}`);
  }
  const labText = readFileSync(opt.lab, 'utf8');
  const bind = resolveBindIp(labText, { override: opt.bindIp });
  if (opt.env) { process.stdout.write(envLines(labText, bind.ip).join('\n') + '\n'); return 0; }
  const conf = renderLabConf(labText, bind.ip);
  if (opt.print) { process.stdout.write(conf); return 0; }
  const previous = existsSync(opt.out) ? readFileSync(opt.out, 'utf8') : null;
  if (previous !== null && !previous.startsWith(`# rendered by ${RENDERER} `)) console.log(`lab.conf was edited by hand — rendered again from lab.ini`);
  writeFileSync(opt.out, conf);
  console.log(`lab.conf rendered to ${fwd(opt.out)} (bind_ip ${bind.ip}, ${bind.source})`);
  if (bind.source === 'auto' && existsSync(opt.network)) {
    const netText = readFileSync(opt.network, 'utf8');
    const synced = syncNetworkIni(netText, bind.ip);
    if (synced !== netText) { writeFileSync(opt.network, synced); console.log(`network.ini [bearer] local_ip, dns, proxy_ip set to ${bind.ip}`); }
  }
  return 0;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { process.exitCode = main(); } catch (e) { console.error(`lab-conf: ${e.message}`); process.exitCode = 1; }
}
