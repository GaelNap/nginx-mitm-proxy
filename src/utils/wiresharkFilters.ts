/**
 * The three Wireshark filters of PLAN.md §4.9 with the lab's own values, for
 * the Wireshark card of the Proxy tab and the Lab setup dialog.
 */
import type { LabInfo } from '../live/useProxyBridge';
import type { Exchange } from './flowModel';

export interface WiresharkLine { note: string; text: string }

/** The eIM's address as mitmproxy saw it (the last response's server peer), or the upstream host. */
export function eimAddress(lab: LabInfo, flows: Exchange[]): string {
  for (let i = flows.length - 1; i >= 0; i--) {
    const s = flows[i].response?.server ?? flows[i].error?.server;
    if (s?.peer?.length) return String(s.peer[0]);
  }
  try { return new URL(lab.upstream).hostname; } catch { return '<eIM>'; }
}

export function wiresharkFilters(lab: LabInfo, flows: Exchange[], sessionDir: string | null): WiresharkLine[] {
  const eim = eimAddress(lab, flows);
  const eimExpr = /^[\d.]+$/.test(eim) ? `ip.addr == ${eim}` : `tls.handshake.extensions_server_name == "${lab.fqdn}"`;
  return [
    { note: 'Adapter for loopback traffic capture — hop 2, plaintext HTTP to mitmdump (the SGP.32 tree)', text: `tcp.port == ${lab.mitmListen.split(':').pop()}` },
    { note: 'Adapter for loopback traffic capture — the eUICC\'s DNS to the lab responder (to verify on Npcap: if absent, the Wi-Fi adapter with the same filter)', text: `udp.port == ${lab.dnsPort} && ip.addr == ${lab.bindIp}` },
    { note: 'Wi-Fi adapter — leg B, mitmproxy ↔ the real eIM, decrypted with the session\'s key log', text: `tcp.port == 443 && ${eimExpr}` },
    { note: 'Edit → Preferences → Protocols → TLS → (Pre)-Master-Secret log filename (written by mitmdump for this session)', text: sessionDir ? `${sessionDir}/sslkeys.log` : `${lab.sessionsDir}/<stamp>/sslkeys.log` },
  ];
}
