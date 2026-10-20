/**
 * The bridge's startup self-checks (PLAN.md §4.3): who holds the lab's ports
 * before anything binds, and the Windows excluded port ranges that make
 * bind() fail with 10013 / EACCES while nothing listens. Each finding becomes
 * a hint sentence for the snapshot and the error catalogue (A.9).
 *
 * Windows: Get-NetTCPConnection / Get-NetUDPEndpoint filtered on the local
 * port and the listening state, the holder named with tasklist /svc (or
 * Win32_Service), netsh interface ipv4 show excludedportrange. Linux (the
 * development container): ss -ltnp / ss -lunp. Everything is best effort: a
 * tool that is missing yields no hint, never an error.
 */
import { spawnSync } from 'node:child_process';

export const LAB_TCP_PORTS = [443, 8080, 8734, 8735];
export const LAB_UDP_PORTS = [53];

/** One listener: { proto, address, port, pid, name, service } */
export function listeners({ tcp = LAB_TCP_PORTS, udp = LAB_UDP_PORTS, platform = process.platform, run = spawnSync } = {}) {
  if (platform === 'win32') return windowsListeners(tcp, udp, run);
  return linuxListeners(tcp, udp, run);
}

function windowsListeners(tcp, udp, run) {
  const script = [
    `$t = Get-NetTCPConnection -State Listen -LocalPort ${tcp.join(',')} -ErrorAction SilentlyContinue | Select-Object @{n='proto';e={'tcp'}},LocalAddress,LocalPort,OwningProcess`,
    `$u = Get-NetUDPEndpoint -LocalPort ${udp.join(',')} -ErrorAction SilentlyContinue | Select-Object @{n='proto';e={'udp'}},LocalAddress,LocalPort,OwningProcess`,
    `$all = @($t) + @($u) | Where-Object { $_ -ne $null }`,
    `$out = foreach ($c in $all) { $p = Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue; $s = Get-CimInstance Win32_Service -Filter "ProcessId=$($c.OwningProcess)" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name; [pscustomobject]@{ proto=$c.proto; address=$c.LocalAddress; port=$c.LocalPort; pid=$c.OwningProcess; name=$(if ($p) { $p.ProcessName } else { '' }); service=$(if ($s) { ($s -join ',') } else { '' }) } }`,
    `ConvertTo-Json -InputObject @($out) -Compress`,
  ].join('; ');
  const r = run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], { encoding: 'utf8', windowsHide: true, timeout: 20000 });
  if (r.status !== 0 || !r.stdout) return [];
  try {
    const list = JSON.parse(r.stdout.trim() || '[]');
    return (Array.isArray(list) ? list : [list]).map((l) => ({ proto: l.proto, address: String(l.address), port: Number(l.port), pid: Number(l.pid) || null, name: l.name || '', service: l.service || '' }));
  } catch {
    return [];
  }
}

function linuxListeners(tcp, udp, run) {
  const out = [];
  for (const [proto, flag, ports] of [['tcp', '-ltnp', tcp], ['udp', '-lunp', udp]]) {
    const r = run('ss', [flag], { encoding: 'utf8', timeout: 5000 });
    if (r.status !== 0 || !r.stdout) continue;
    for (const line of r.stdout.split('\n').slice(1)) {
      const cols = line.trim().split(/\s+/);
      if (cols.length < 5) continue;
      const local = cols[proto === 'tcp' ? 3 : 3];
      const m = /^(.*):(\d+)$/.exec(local);
      if (!m) continue;
      const port = Number(m[2]);
      if (!ports.includes(port)) continue;
      const users = /users:\(\("([^"]+)",pid=(\d+)/.exec(line);
      out.push({ proto, address: m[1].replace(/^\[|\]$/g, '') || '0.0.0.0', port, pid: users ? Number(users[2]) : null, name: users ? users[1] : '', service: '' });
    }
  }
  return out;
}

/** Windows excluded port ranges: [{ proto, start, end, administered }]. Empty elsewhere. */
export function excludedRanges({ platform = process.platform, run = spawnSync } = {}) {
  if (platform !== 'win32') return [];
  const ranges = [];
  for (const proto of ['tcp', 'udp']) {
    const r = run('netsh', ['interface', 'ipv4', 'show', 'excludedportrange', `protocol=${proto}`], { encoding: 'utf8', windowsHide: true, timeout: 10000 });
    if (r.status !== 0 || !r.stdout) continue;
    for (const line of r.stdout.split('\n')) {
      const m = /^\s*(\d+)\s+(\d+)\s*(\*?)/.exec(line);
      if (m) ranges.push({ proto, start: Number(m[1]), end: Number(m[2]), administered: m[3] === '*' });
    }
  }
  return ranges;
}

/** The hint sentences of §4.3 / A.9 for the ports the lab needs, from the listeners and ranges found. */
export function portHints({ listenersFound, ranges, bindIp, httpsPort = 443, mitmPort = 8080, dnsPort = 53, bridgePort = 8734, catPort = 8735, ownPids = [] }) {
  const hints = [];
  const who = (l) => (l.pid === 4 ? 'PID 4 (HTTP.sys / IIS)' : `PID ${l.pid ?? '?'}${l.name ? ` (${l.name}${l.service ? `, ${l.service}` : ''})` : l.service ? ` (${l.service})` : ''}`);
  const covers = (l, port, ip) => l.port === port && (l.address === '0.0.0.0' || l.address === '::' || l.address === '*' || !ip || l.address === ip || l.address === '127.0.0.1');
  for (const l of listenersFound) {
    if (ownPids.includes(l.pid)) continue;
    if (l.proto === 'tcp' && covers(l, httpsPort, bindIp)) {
      hints.push({ port: httpsPort, proto: 'tcp', tone: 'ko', text: l.pid === 4 ? `nginx did not start — TCP ${httpsPort} is held by PID 4 (HTTP.sys / IIS): stop the World Wide Web Publishing Service or change \`https_port\`.` : `TCP ${l.address}:${httpsPort} is held by ${who(l)} — stop it or change \`lab.ini [front] https_port\`.` });
    } else if (l.proto === 'tcp' && covers(l, mitmPort, '127.0.0.1')) {
      hints.push({ port: mitmPort, proto: 'tcp', tone: 'ko', text: `TCP ${l.address}:${mitmPort} is held by ${who(l)}: another mitmdump or a dev server — stop it or change \`lab.ini [mitm] listen\`.` });
    } else if (l.proto === 'tcp' && (l.port === bridgePort || l.port === catPort)) {
      hints.push({ port: l.port, proto: 'tcp', tone: 'warn', text: `TCP ${l.address}:${l.port} is held by ${who(l)} — a bridge already runs there.` });
    } else if (l.proto === 'udp' && covers(l, dnsPort, bindIp)) {
      const shared = /SharedAccess/i.test(l.service) || /svchost/i.test(l.name);
      hints.push({ port: dnsPort, proto: 'udp', tone: 'ko', text: shared
        ? `UDP ${l.address}:${dnsPort} is held by svchost (SharedAccess / Internet Connection Sharing, started by Mobile hotspot, WSL 2 NAT or the Hyper-V Default Switch). Either stop it for the session (\`Stop-Service SharedAccess\` from an elevated prompt — this cuts WSL 2 / Hyper-V Default Switch / hotspot connectivity while stopped) or keep it and let the emulator redirect the eUICC's DNS channel to the responder on an alternate port (\`[policy] dns = redirect\`, responder on \`bind_ip:5300\` — \`[dns] port = 5300\`, read by both bridges —, rows flagged amber).`
        : `UDP ${l.address}:${dnsPort} is held by ${who(l)} — stop it, or set \`lab.ini [dns] port = 5300\` and \`network.ini [policy] dns = redirect\`.` });
    }
  }
  for (const r of ranges) {
    const ports = r.proto === 'tcp' ? [httpsPort, mitmPort, bridgePort, catPort] : [dnsPort];
    for (const p of ports) {
      if (p >= r.start && p <= r.end) {
        const key = r.proto === 'tcp' ? (p === mitmPort ? '`lab.ini [mitm] listen`' : p === httpsPort ? '`lab.ini [front] https_port`' : 'the bridge port') : '`lab.ini [dns] port`';
        hints.push({ port: p, proto: r.proto, tone: 'ko', text: `${r.proto.toUpperCase()} ${p} is inside a Windows excluded port range (${r.start}–${r.end}, Hyper-V/WinNAT); pick another port in ${key} or reserve it: \`net stop winnat\`, \`netsh int ipv4 add excludedportrange protocol=${r.proto} startport=${p} numberofports=1 store=persistent\`, \`net start winnat\` (elevated).` });
      }
    }
  }
  return hints;
}
