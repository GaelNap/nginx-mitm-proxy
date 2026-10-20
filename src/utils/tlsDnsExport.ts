/**
 * _TLS_DNS.pcapng with the real endpoints (PLAN.md §4.6, §4.9): card-trace's
 * TLS/DNS export writes TCP frames per BIP session and UDP frames per DNS
 * packet from a synthetic client 192.168.0.1; here the client is the
 * emulator's local address, each TCP stream takes the local port of the
 * socket the emulator opened (from the `cat` channel events) and the server
 * is where the data really went — nginx 192.168.1.10:443, the lab responder
 * :53 — so the capture lines up with the loopback and Wi-Fi captures.
 */
import type { TraceItem } from '../types';
import { extractTlsSessions } from './tlsExtractor';
import { extractDnsPackets } from './dnsExtractor';
import { buildTcpControlPacket, buildTlsPacket, buildDnsPacket, hexStringToBytes, type TimestampedFrame } from './hexExporter';
import type { CatEvent } from '../live/useCatBridge';

const ipBytes = (ip: string): number[] | null => { const p = ip.split('.').map(Number); return p.length === 4 && p.every(n => Number.isInteger(n) && n >= 0 && n <= 255) ? p : null; };

/** The emulator's channel that carried a BIP session: same channel id, opened within 5 s. */
function channelFor(events: CatEvent[], channelId: number, at: number): { localPort: number | null; host: string; port: number } | null {
  let best: CatEvent | null = null;
  for (const e of events) {
    if (e.kind !== 'channel' || e.channel !== channelId || typeof e.localPort !== 'number' || !/established/.test(e.text)) continue;
    if (Math.abs(e.time - at) < 5000 && (!best || Math.abs(e.time - at) < Math.abs(best.time - at))) best = e;
  }
  return best ? { localPort: best.localPort as number, host: String(best.host ?? ''), port: Number(best.port ?? 0) } : null;
}

export function buildTlsDnsFrames(items: TraceItem[], { clientIp, dnsServerIp, events = [] }: { clientIp: string; dnsServerIp: string; events?: CatEvent[] }): { frames: TimestampedFrame[]; tls: number; dns: number } {
  const client = ipBytes(clientIp) ?? [192, 168, 0, 1];
  const dnsIp = ipBytes(dnsServerIp) ?? [192, 168, 1, 10];
  const sessions = extractTlsSessions(items);
  const frames: TimestampedFrame[] = [];
  let frameId = 1;
  let tls = 0;
  const sessionDns = new Map<number, number[]>();
  for (const s of sessions) {
    const link = channelFor(events, s.channelId, s.timestamp);
    const serverIp = (link?.host ? ipBytes(link.host) : null) ?? s.ipv4 ?? dnsIp;
    if (s.kind === 'dns' || s.port === 53) { sessionDns.set(s.id, serverIp); continue; }
    if (!s.records.length) continue;
    const serverPort = link?.port || s.port || 443;
    const clientPort = link?.localPort ?? 0xc000 + s.id;
    const first = s.records[0];
    frames.push({ bytes: buildTcpControlPacket(0, 0, 0x02, frameId++, client, serverIp, clientPort, serverPort), timestamp: first.timestamp, formattedTime: first.formattedTime });
    frames.push({ bytes: buildTcpControlPacket(0, 1, 0x12, frameId++, serverIp, client, serverPort, clientPort), timestamp: first.timestamp, formattedTime: first.formattedTime });
    frames.push({ bytes: buildTcpControlPacket(1, 1, 0x10, frameId++, client, serverIp, clientPort, serverPort), timestamp: first.timestamp, formattedTime: first.formattedTime });
    let out = 1, inn = 1;
    for (const r of s.records) {
      const bytes = hexStringToBytes(r.hex);
      const outgoing = r.direction === 'outgoing';
      frames.push({ bytes: buildTlsPacket(bytes, outgoing ? out : inn, frameId++, outgoing ? client : serverIp, outgoing ? serverIp : client, outgoing ? inn : out, outgoing ? clientPort : serverPort, outgoing ? serverPort : clientPort), timestamp: r.timestamp, formattedTime: r.formattedTime });
      if (outgoing) out += bytes.length; else inn += bytes.length;
      tls++;
    }
  }
  const dnsRecords = extractDnsPackets(items);
  for (const d of dnsRecords) {
    const serverIp = sessionDns.get(d.session) ?? dnsIp;
    frames.push({ bytes: buildDnsPacket(hexStringToBytes(d.hex), d.isResponse, frameId++, d.isResponse ? serverIp : client, d.isResponse ? client : serverIp), timestamp: d.timestamp, formattedTime: d.formattedTime });
  }
  frames.sort((a, b) => a.timestamp - b.timestamp);
  return { frames, tls, dns: dnsRecords.length };
}
