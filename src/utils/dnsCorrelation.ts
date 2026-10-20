/**
 * The DNS-ID correlation of PLAN.md §4.4 / §4.7 (M3b): joins, per card
 * session, the qualifier-09 terminal response (DNS handed out), every UDP
 * channel destination, the responder's answers (16-bit ID) and every TCP
 * channel destination — all read from the APDU plane with card-trace's
 * channelParser and dnsExtractor, so it works live and on a loaded session —
 * and raises the four amber banners, each naming the BIP channel and the DNS
 * row it refers to. Also the small links between planes: the emulator's
 * channel local port behind an ESipa exchange, and the rPLMN check.
 */
import type { TraceItem, BipSession } from '../types';
import { collectBipSessions } from './channelParser';
import { isDnsPacket } from './dnsExtractor';
import { decodePlmn } from './ctlv';
import type { DnsEvent } from '../live/useProxyBridge';
import type { CatEvent } from '../live/useCatBridge';
import type { Asn1Node } from './asn1Decoder';

export const ANSWER_WINDOW_MS = 60_000;

/** A DNS query the card sent on a BIP channel: where it came from in the APDU plane. */
export interface BipDnsQuery {
  id: number;
  qname: string;
  qtype: number;
  channelId: number;
  session: number;
  /** 1-based trace item number of the SEND DATA (card-trace's row number). */
  sendItem: number;
  timestamp: number;
  address: string;
  port: number;
}

export interface CorrelationBanner {
  /** 1 foreign resolver · 2 answer not used · 3 no DNS at all · 4 no connection after the answer */
  kind: 1 | 2 | 3 | 4;
  text: string;
  channelId: number;
  /** The DNS row (event seq) the banner refers to, when there is one. */
  dnsSeq?: number;
}

export interface DnsCorrelation {
  queries: BipDnsQuery[];
  /** DNS row seq → the BIP chip ("BIP channel 2 · SEND DATA #31"). */
  chips: Map<number, { text: string; channelId: number; sendItem: number }>;
  banners: CorrelationBanner[];
}

export interface CorrelationSettings {
  /** The addresses handed out in the qualifier-09 terminal response ([bearer] dns). */
  dnsHandedOut: string[];
  proxyIp: string;
  fqdn: string;
}

const hexToBytes = (hex: string) => (hex.match(/.{2}/g) ?? []).map(h => parseInt(h, 16));

/** The question of a DNS message: { id, qname, qtype }, null when not a query. */
export function parseDnsQuestion(bytes: number[]): { id: number; qname: string; qtype: number } | null {
  if (bytes.length < 17 || (bytes[2] & 0x80)) return null;
  const id = (bytes[0] << 8) | bytes[1];
  let pos = 12;
  const labels: string[] = [];
  while (pos < bytes.length && bytes[pos]) {
    const n = bytes[pos];
    if ((n & 0xc0) === 0xc0 || pos + 1 + n > bytes.length) return null;
    labels.push(String.fromCharCode(...bytes.slice(pos + 1, pos + 1 + n)));
    pos += 1 + n;
  }
  if (pos + 4 >= bytes.length) return null;
  return { id, qname: labels.join('.'), qtype: (bytes[pos + 1] << 8) | bytes[pos + 2] };
}

/** Every DNS query the card sent, from the UDP sessions' outgoing chunks. */
export function bipDnsQueries(sessions: BipSession[]): BipDnsQuery[] {
  const out: BipDnsQuery[] = [];
  for (const s of sessions) {
    if (s.channelType !== 'udp') continue;
    for (const c of s.chunks) {
      if (c.direction !== 'outgoing' || !isDnsPacket(c.hex)) continue;
      const q = parseDnsQuestion(hexToBytes(c.hex.replace(/\s+/g, '')));
      if (q) out.push({ ...q, channelId: s.channelId, session: s.id, sendItem: c.itemIndex + 1, timestamp: c.timestamp, address: s.address ?? '', port: s.port ?? 0 });
    }
  }
  return out;
}

const clock = (ms: number) => { const d = new Date(ms); const p = (n: number, w = 2) => String(n).padStart(w, '0'); return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${p(d.getMilliseconds(), 3)}`; };

export function correlateDns(items: TraceItem[], dns: DnsEvent[], settings: CorrelationSettings, now = Date.now()): DnsCorrelation {
  const sessions = collectBipSessions(items);
  const queries = bipDnsQueries(sessions);
  const chips = new Map<number, { text: string; channelId: number; sendItem: number }>();
  const banners: CorrelationBanner[] = [];
  const handed = new Set(settings.dnsHandedOut);
  const byId = new Map<number, BipDnsQuery[]>();
  for (const q of queries) byId.set(q.id, [...(byId.get(q.id) ?? []), q]);

  // the chip: the responder's row whose 16-bit ID the card sent on a channel (same ID, within 10 s)
  const answered = new Map<number, DnsEvent>();   // query key → the responder's row
  for (const e of dns) {
    if (e.dnsId === null || e.dnsId === undefined) continue;
    const q = (byId.get(e.dnsId) ?? []).find(x => Math.abs(x.timestamp - e.time) < 10_000 && x.qname.toLowerCase() === e.qname.toLowerCase());
    if (!q) continue;
    chips.set(e.seq, { text: `BIP channel ${q.channelId} · SEND DATA #${q.sendItem}`, channelId: q.channelId, sendItem: q.sendItem });
    answered.set(q.sendItem, e);
  }

  const tcp = sessions.filter(s => s.channelType === 'tcp');
  const udp53 = sessions.filter(s => s.channelType === 'udp' && s.port === 53);

  // 1. foreign resolver
  for (const s of udp53) {
    if (s.address && !handed.has(s.address)) banners.push({ kind: 1, channelId: s.channelId, text: `The eUICC queried ${s.address} — it kept its cached DNS address; check TERMINAL PROFILE byte 33 b1 and the 40 05 21 … TLV of the qualifier-09 terminal response, or turn on Redirect DNS ([policy] dns = redirect).` });
  }
  // 2. answer not used · 4. no connection after the answer
  for (const q of queries) {
    const e = answered.get(q.sendItem);
    if (!e || e.source !== 'local' || e.answer !== settings.proxyIp) continue;
    const next = tcp.find(s => s.timestamp >= e.time && s.timestamp - e.time < ANSWER_WINDOW_MS);
    if (next && next.address && next.address !== settings.proxyIp) {
      banners.push({ kind: 2, channelId: next.channelId, dnsSeq: e.seq, text: `The eUICC resolved ${e.qname} to ${settings.proxyIp} but opened TCP to ${next.address} — it used a cached eIM address; set [policy] destination = map:${next.address}=${settings.proxyIp} or force-nginx.` });
    } else if (!next) {
      const later = items.some(it => it.timestamp > e.time && it.timestamp - e.time < ANSWER_WINDOW_MS && /FETCH/i.test(it.instructionName));
      if (now - e.time >= ANSWER_WINDOW_MS && !later) banners.push({ kind: 4, channelId: q.channelId, dnsSeq: e.seq, text: `${e.qname} was resolved at ${clock(e.time)} but no TCP channel followed — the IPAe may be waiting for its timer or the next STATUS; see the Network tab timers.` });
    }
  }
  // 3. no DNS at all
  for (const s of tcp) {
    if (s.port !== 443 || !s.address) continue;
    const earlier = udp53.some(u => u.timestamp <= s.timestamp);
    if (!earlier) banners.push({ kind: 3, channelId: s.channelId, text: `The eUICC opened TCP to ${s.address} without resolving anything — cached or hard-coded eIM address; [policy] destination = map:${s.address}=${settings.proxyIp} or force-nginx are the only paths.` });
  }
  // one banner per case and address
  const seen = new Set<string>();
  return { queries, chips, banners: banners.filter(b => { const k = `${b.kind}:${b.text}`; if (seen.has(k)) return false; seen.add(k); return true; }) };
}

// ---- the links between the ESipa plane and the APDU plane -----------------------------------------------------------

export interface ChannelLink {
  channelId: number;
  rewritten: boolean;
  host: string;
  port: number;
}

/** The emulator's channels by local port (from the `cat` channel events): an ESipa exchange's X-Client-Port finds its BIP channel. */
export function channelLinks(events: CatEvent[]): Map<number, ChannelLink> {
  const out = new Map<number, ChannelLink>();
  for (const e of events) {
    if (e.kind !== 'channel' || typeof e.localPort !== 'number' || typeof e.channel !== 'number') continue;
    out.set(e.localPort, { channelId: e.channel, rewritten: !!e.rewritten, host: String(e.host ?? ''), port: Number(e.port ?? 0) });
  }
  return out;
}

/** The first node of the tree named `name`. */
export function findNode(nodes: Asn1Node[] | undefined, name: string): Asn1Node | undefined {
  for (const n of nodes ?? []) {
    if (n.name === name) return n;
    const hit = findNode(n.children, name);
    if (hit) return hit;
  }
  return undefined;
}

/** rPLMN of a GetEimPackageRequest as "001-01", or '' when absent. */
export function rplmnOf(nodes: Asn1Node[] | undefined): string {
  const n = findNode(nodes, 'rPLMN');
  const hex = n?.asn1?.kind === 'octetstring' ? n.asn1.hex : (n?.fullValue ?? n?.value ?? '').replace(/[^0-9A-Fa-f]/g, '');
  if (!hex || hex.length < 6) return '';
  const b = hexToBytes(hex.slice(0, 6));
  const { mcc, mnc } = decodePlmn(b[0], b[1], b[2]);
  return `${mcc}-${mnc}`;
}
