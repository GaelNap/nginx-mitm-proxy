// node --test local-bridge/*.test.mjs — the lab.conf renderer and the INI writer (PLAN.md §4.3 acceptance).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseIni, setIniValue, iniGet } from './ini.mjs';
import { renderLabConf, labConfIsCurrent, resolveBindIp, syncNetworkIni, fwd, envLines } from './lab-conf.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const labIni = readFileSync(join(here, 'lab.ini'), 'utf8');
const networkIni = readFileSync(join(here, 'network.ini'), 'utf8');

const withKey = (text, section, key, value) => setIniValue(text, section, key, value);

test('the committed lab.ini renders the A.1 include with forward slashes and no TLS 1.3 line', () => {
  const conf = renderLabConf(labIni, '192.168.1.10');
  const lines = conf.trimEnd().split('\n');
  assert.match(lines[0], /^# rendered by proxy-bridge v1 from lab\.ini sha256:[0-9a-f]{64}$/);
  assert.ok(lines.includes('listen 192.168.1.10:443 ssl;'));
  assert.ok(lines.includes('listen 127.0.0.1:443 ssl;'));
  assert.ok(lines.includes('ssl_certificate C:/esipa-lab/nginx-mitm-proxy/pki/eim-mitm-chain.pem;'), 'chain = leaf+subca renders eim-mitm-chain.pem');
  assert.ok(lines.includes('ssl_certificate_key C:/esipa-lab/nginx-mitm-proxy/pki/eim-tls.key;'));
  assert.ok(lines.includes('ssl_protocols TLSv1.2;'));
  assert.ok(lines.includes('ssl_ecdh_curve prime256v1;'));
  assert.ok(lines.includes('keepalive_timeout 600s;'));
  assert.ok(lines.includes('error_log logs/error.log info;'));
  assert.ok(lines.includes('set $esipa_upstream http://127.0.0.1:8080;'));
  assert.ok(!conf.includes('\\'), 'every path uses forward slashes');
  assert.ok(!conf.includes('TLSv1.3') && !conf.includes('NumTickets') && !conf.includes('Ciphersuites'), 'tls13 = off renders no TLS 1.3 line');
  assert.ok(labConfIsCurrent(conf, labIni));
  assert.ok(!labConfIsCurrent(conf, labIni + '\n'), 'a changed lab.ini makes the rendered file stale');
});

test('tls13 = on renders exactly the three TLS 1.3 lines and nothing else changes', () => {
  const off = renderLabConf(labIni, '192.168.1.10').split('\n').slice(1);
  const on = renderLabConf(withKey(labIni, 'front', 'tls13', 'on'), '192.168.1.10').split('\n').slice(1);
  const added = on.filter((l) => !off.includes(l));
  const removed = off.filter((l) => !on.includes(l));
  assert.deepEqual(removed.filter((l) => !l.startsWith('#')), ['ssl_protocols TLSv1.2;']);  // the summary comment line changes too
  assert.deepEqual(added.filter((l) => !l.startsWith('#')), [
    'ssl_protocols TLSv1.2 TLSv1.3;',
    'ssl_conf_command Ciphersuites TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384;',
    'ssl_conf_command NumTickets 0;',
  ]);
});

test('chain = leaf renders the bare leaf; other values are refused', () => {
  const conf = renderLabConf(withKey(labIni, 'front', 'chain', 'leaf'), '10.0.0.1');
  assert.ok(conf.includes('ssl_certificate C:/esipa-lab/nginx-mitm-proxy/pki/eim-tls.pem;'));
  assert.throws(() => renderLabConf(withKey(labIni, 'front', 'chain', 'subca'), '10.0.0.1'), /chain = subca/);
  assert.throws(() => renderLabConf(withKey(labIni, 'front', 'keepalive_s', 'ten'), '10.0.0.1'), /keepalive_s/);
  assert.throws(() => renderLabConf(withKey(labIni, 'front', 'error_level', 'verbose'), '10.0.0.1'), /error_level/);
  assert.throws(() => renderLabConf(labIni, '192.168.1'), /not an IPv4/);
});

test('curve, keep-alive, error level, port and mitm listen come from lab.ini', () => {
  let text = withKey(labIni, 'front', 'curve', 'brainpoolP256r1');
  text = withKey(text, 'front', 'keepalive_s', '20');
  text = withKey(text, 'front', 'error_level', 'debug');
  text = withKey(text, 'front', 'https_port', '8443');
  text = withKey(text, 'mitm', 'listen', '127.0.0.1:9090');
  const conf = renderLabConf(text, '192.168.1.37');
  assert.ok(conf.includes('ssl_ecdh_curve brainpoolP256r1;'));
  assert.ok(conf.includes('keepalive_timeout 20s;'));
  assert.ok(conf.includes('error_log logs/error.log debug;'));
  assert.ok(conf.includes('listen 192.168.1.37:8443 ssl;') && conf.includes('listen 127.0.0.1:8443 ssl;'));
  assert.ok(conf.includes('set $esipa_upstream http://127.0.0.1:9090;'));
});

test('bind_ip: a fixed value is used as is, auto resolves (Windows through PowerShell), an override wins', () => {
  assert.deepEqual(resolveBindIp(withKey(labIni, 'front', 'bind_ip', '192.168.1.10')), { ip: '192.168.1.10', source: 'lab.ini' });
  assert.deepEqual(resolveBindIp(labIni, { override: '10.1.1.1' }), { ip: '10.1.1.1', source: 'override' });
  const calls = [];
  const fakePs = (exe, args) => { calls.push([exe, args]); return { status: 0, stdout: '192.168.1.23\r\n', stderr: '' }; };
  assert.deepEqual(resolveBindIp(labIni, { platform: 'win32', powershell: fakePs }), { ip: '192.168.1.23', source: 'auto' });
  assert.equal(calls[0][0], 'powershell.exe');
  assert.match(calls[0][1].join(' '), /Get-NetRoute -DestinationPrefix 0\.0\.0\.0\/0 .*RouteMetric \+ \$_\.InterfaceMetric/);
  const noRoute = () => ({ status: 1, stdout: '', stderr: 'Get-NetRoute : No matching MSFT_NetRoute objects' });
  assert.throws(() => resolveBindIp(labIni, { platform: 'win32', powershell: noRoute }), /no IPv4 default route/);
  const r = resolveBindIp(labIni, { platform: 'linux' });
  assert.equal(r.source, 'auto');
});

test('bind_ip = auto writes network.ini [bearer] local_ip, dns and proxy_ip back; the diff is three value fields', () => {
  const synced = syncNetworkIni(networkIni, '192.168.1.37');
  const ini = parseIni(synced);
  assert.equal(iniGet(ini, 'bearer', 'local_ip'), '192.168.1.37');
  assert.equal(iniGet(ini, 'bearer', 'dns'), '192.168.1.37');
  assert.equal(iniGet(ini, 'bearer', 'proxy_ip'), '192.168.1.37');
  const a = networkIni.split('\n'); const b = synced.split('\n');
  assert.equal(a.length, b.length, 'no line added or removed');
  const changed = a.map((l, i) => [l, b[i]]).filter(([x, y]) => x !== y);
  assert.equal(changed.length, 3);
  for (const [x, y] of changed) assert.equal(x.replace(/=\s*\S+/, '='), y.replace(/=\s*\S+/, '='), 'only the value changed, comment and key kept');
  assert.equal(syncNetworkIni(synced, '192.168.1.37'), synced, 'idempotent');
  assert.equal(syncNetworkIni(networkIni, '192.168.1.10'), networkIni, 'unchanged text when the value is already there');
});

test('setIniValue keeps comments, blank lines and key order, and appends what is missing', () => {
  const text = '; header\n[a]\nk1 = v1    ; c1\nk2 = v2\n\n[b]\nx = 1 # cx\n';
  const t1 = setIniValue(text, 'a', 'k2', 'changed');
  assert.equal(t1, '; header\n[a]\nk1 = v1    ; c1\nk2 = changed\n\n[b]\nx = 1 # cx\n');
  const t2 = setIniValue(text, 'a', 'k1', 'z');
  assert.equal(t2.split('\n')[2], 'k1 = z     ; c1', 'the comment column is kept when the value is shorter');
  const t3 = setIniValue(text, 'a', 'k3', 'new');
  assert.equal(t3, '; header\n[a]\nk1 = v1    ; c1\nk2 = v2\nk3 = new\n\n[b]\nx = 1 # cx\n');
  const t4 = setIniValue(text, 'c', 'y', '2');
  assert.ok(t4.endsWith('\n[c]\ny = 2'));
  const crlf = setIniValue('[a]\r\nk = 1\r\n', 'a', 'k', '2');
  assert.equal(crlf, '[a]\r\nk = 2\r\n', 'CRLF files stay CRLF');
  assert.deepEqual(parseIni('k0 = top\n[s]\n k = v ; c\n#c\nbad\n'), { '': { k0: 'top' }, s: { k: 'v' } });
});

test('fwd() turns Windows paths into nginx paths', () => {
  assert.equal(fwd('C:\\esipa-lab\\nginx\\'), 'C:/esipa-lab/nginx');
  assert.equal(fwd(' /opt/nginx '), '/opt/nginx');
});

test('--env lines give start-proxy.bat the paths and addresses of lab.ini', () => {
  const env = Object.fromEntries(envLines(labIni, '192.168.1.10').map((l) => l.split(/=(.*)/s).slice(0, 2)));
  assert.equal(env.BIND_IP, '192.168.1.10');
  assert.equal(env.NGINX_EXE, 'C:\\esipa-lab\\nginx\\nginx.exe');
  assert.equal(env.NGINX_PREFIX, 'C:/esipa-lab/nginx');
  assert.match(env.NGINX_CONF, /\/nginx\/conf\/nginx\.conf$/);
  assert.equal(env.TRUSTED_CA, 'C:\\esipa-lab\\nginx-mitm-proxy\\pki\\ci-root.pem');
  assert.equal(env.EIM_UPSTREAM, 'https://eim.test.example:443');
  assert.equal(env.MITM_LISTEN, '127.0.0.1:8080');
  assert.equal(env.MITM_KEYLOG, 'on');
  assert.match(env.ADDON, /esipa_tap\.py$/);
  assert.throws(() => envLines(withKey(labIni, 'eim', 'upstream', 'eim.test.example'), '10.0.0.1'), /upstream/);
});
