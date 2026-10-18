/**
 * ESipa decoding for the exchanges tab (PLAN.md §4.5): the helpers of
 * card-trace's ipadAnalyzer.ts that name a decoded payload — decodeEsipaPayload,
 * pduIdentity, chosenAlternative, rootMismatch, the flag heuristics — and the
 * expected workflow with its alignment (expectedWorkflow, alignWorkflow),
 * exported here, plus decodeHttpBody, which turns one HTTP message of the
 * proxy into a decoded payload by its Content-Type and first byte.
 */
import type { Asn1Node, DecodeResult } from './asn1Decoder';
import { esipaDecoder, esipaRootType, type EsipaServer } from './esipaRegistry';
import type { FlowRecord, Exchange, Result, ResultTone } from './flowModel';
import { parseServerNames, lookupServerName, type ServerNameBook } from './serverNames';

export type { EsipaServer };

export const SERVER_LABELS: Record<EsipaServer, string> = { eim: 'eIM', smdp: 'SM-DP+' };

/** A BER payload decoded against the schema, named after its ESipa message type. */
export interface DecodedPdu {
  /** The message type: GetEimPackageRequest, InitiateAuthenticationResponseEsipa… */
  name: string;
  /** The alternative a CHOICE message carries, with its value when it is a plain one. */
  detail: string;
  /** The schema type the payload was decoded as ("auto" when the expected root did not fit). */
  rootType: string;
  hex: string;
  bytes: number;
  result: DecodeResult;
}

export interface Flag extends Result {
  title: string;
}

const hexToBytes = (hex: string): number[] => {
  const bytes: number[] = [];
  for (let i = 0; i + 1 < hex.length; i += 2) bytes.push(parseInt(hex.substring(i, i + 2), 16));
  return bytes;
};

/** The last "→"-separated part of a node name. */
const shortName = (name: string) => name.split('→').map(p => p.trim()).pop() ?? name;

/** The message type and the alternative of a decoded ESipa payload. */
export function pduIdentity(root: Asn1Node | undefined): { name: string; detail: string } {
  if (!root) return { name: 'empty', detail: '' };
  let node = root;
  // The ES9+ wrapper (tag A2) is a tagged CHOICE: the message is its single child.
  if (/^RemoteProfileProvisioning/.test(`${node.name} ${node.typeName}`) && node.children && node.children.length > 0) node = node.children[0];
  const name = node.typeName.replace(/ \(decoded generically\)$/, '');
  return { name, detail: chosenAlternative(node) };
}

/** "ipaEuiccDataRequest", "eimPackageError: noEimPackageAvailable (1)" — the alternative a decoded CHOICE carries. */
export function chosenAlternative(node: Asn1Node | undefined): string {
  if (!node || node.asn1?.kind !== 'choice' || !node.children || node.children.length === 0) return '';
  const alt = node.children[0];
  const altName = alt.choiceAlternatives?.[0] ?? shortName(alt.name);
  const plain = !alt.children || alt.children.length === 0;
  return plain && alt.value ? `${altName}: ${alt.value}` : altName;
}

/** True when the payload's outer tag, or the alternative inside its wrapper, is not one the root type lists. */
export function rootMismatch(result: DecodeResult): boolean {
  const root = result.nodes[0];
  if (!root) return true;
  if (root.error) return true;
  const inner = root.asn1?.kind === 'choice' || root.asn1?.kind === 'open' ? root.children?.[0] : undefined;
  return !!inner?.error && /matches no alternative|does not match/.test(inner.error);
}

/** Decodes hex against the root the server and direction expect; `auto` only when that root does not fit. */
export function decodeEsipaPayload(hex: string, server: EsipaServer, direction: 'sent' | 'received'): DecodedPdu {
  const bytes = hexToBytes(hex);
  const expected = esipaRootType(server, direction);
  let rootType = expected;
  let result = esipaDecoder.decode(bytes, expected);
  if (result.parseError || rootMismatch(result)) {
    // The expected root does not fit (another wrapper, another version): let the schema say.
    const auto = esipaDecoder.decode(bytes, 'auto');
    const autoErrors = auto.errorCount + (auto.parseError ? 1 : 0);
    const errors = result.errorCount + (result.parseError ? 1 : 0);
    if (autoErrors < errors) {
      result = auto;
      rootType = 'auto';
    }
  }
  const { name, detail } = pduIdentity(result.nodes[0]);
  return { name, detail, rootType, hex, bytes: bytes.length, result };
}

/** "noEimPackageAvailable" ends every polling normally; any other error alternative is a refusal. */
export const isBenignError = (detail: string) => /^eimPackageError: noEimPackageAvailable/.test(detail);
export const isErrorAlternative = (detail: string) => /error/i.test(detail.split(':')[0]);

/** The payload flags of PLAN §4.4 / §4.5: no package, ESipa error, ASN.1, not ASN.1, JSON binding, 204 no body. */
export function payloadFlags(sent: DecodedBody | null, received: DecodedBody | null): Flag[] {
  const flags: Flag[] = [];
  const rx = received?.kind === 'asn1' ? received.pdu : null;
  if (rx && isErrorAlternative(rx.detail)) {
    flags.push(
      isBenignError(rx.detail)
        ? { text: 'no package', tone: 'neutral', title: `The eIM has nothing for the eUICC: ${rx.detail}` }
        : { text: 'ESipa error', tone: 'ko', title: `The server refused: ${rx.detail}` }
    );
  }
  const errors = [sent, received].reduce((n, b) => n + (b?.kind === 'asn1' ? b.pdu.result.errorCount + (b.pdu.result.parseError ? 1 : 0) : 0), 0);
  if (errors > 0) flags.push({ text: 'ASN.1', tone: 'warn', title: `${errors} element(s) did not match the SGP.32 schema` });
  for (const b of [sent, received]) {
    if (b?.kind === 'asn1' && b.pdu.rootType === 'auto') flags.push({ text: 'unknown root', tone: 'warn', title: `Decoded as ${b.pdu.name} — the expected root did not fit; other types with the same tag: ${b.candidates.join(', ') || 'none'}` });
    if (b?.kind === 'json') flags.push({ text: 'JSON binding', tone: 'neutral', title: 'application/json body: the JSON binding of ESipa, shown as text' });
    if (b?.kind === 'text') flags.push({ text: 'not ASN.1', tone: 'warn', title: `${b.contentType || 'no Content-Type'}: the body is not an ASN.1 message` });
  }
  return flags;
}

/** A decoded HTTP body: an ASN.1 payload, a JSON text, another text, or nothing (204, no body). */
export type DecodedBody =
  | { kind: 'asn1'; pdu: DecodedPdu; hex: string; candidates: string[] }
  | { kind: 'json'; text: string; contentType: string | null }
  | { kind: 'text'; text: string; contentType: string | null }
  | { kind: 'truncated'; size: number };

const base64ToHex = (b64: string): string => {
  const bin = atob(b64);
  let hex = '';
  for (let i = 0; i < bin.length; i++) hex += bin.charCodeAt(i).toString(16).padStart(2, '0').toUpperCase();
  return hex;
};

const base64ToText = (b64: string): string => {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
};

/**
 * One HTTP message of the proxy → a decoded body. No body or HTTP 204 → null;
 * application/x-gsma-rsp-asn1, application/octet-stream or a first byte BF, A2
 * or 30 → ASN.1 against the expected root (request = sent, response =
 * received); application/json → text pane; anything else → raw text.
 */
export function decodeHttpBody(record: FlowRecord | null, server: EsipaServer, direction: 'sent' | 'received'): DecodedBody | null {
  if (!record) return null;
  if (record.bodyTruncated) return { kind: 'truncated', size: record.size };
  if (!record.bodyB64 || record.status === 204) return null;
  const ct = (record.contentType ?? '').toLowerCase();
  let hex = '';
  try { hex = base64ToHex(record.bodyB64); } catch { return { kind: 'text', text: record.bodyB64, contentType: record.contentType }; }
  const first = hex.substring(0, 2);
  if (ct.startsWith('application/x-gsma-rsp-asn1') || ct.startsWith('application/octet-stream') || (!ct.startsWith('application/json') && ['BF', 'A2', '30'].includes(first))) {
    const pdu = decodeEsipaPayload(hex, server, direction);
    const candidates = pdu.rootType === 'auto' ? esipaDecoder.candidateNames(hexToBytes(hex)) : [];
    return { kind: 'asn1', pdu, hex, candidates };
  }
  const text = base64ToText(record.bodyB64);
  return { kind: ct.startsWith('application/json') ? 'json' : 'text', text, contentType: record.contentType };
}

/** The server behind a Host header: an SM-DP+ when servers.ini names it with "DP+", the eIM otherwise. */
export function serverOf(host: string | null | undefined, book: ServerNameBook): EsipaServer {
  if (!host) return 'eim';
  const [address] = host.split(':');
  const name = lookupServerName(book, address.toLowerCase(), 443) ?? lookupServerName(book, address.toLowerCase(), undefined);
  return name && /DP\+/i.test(name) ? 'smdp' : 'eim';
}

export const serverBookOf = (text: string): ServerNameBook => parseServerNames(text);

// ---------------------------------------------------------------------------
// Expected workflow (ipadAnalyzer's, exported)

export interface WorkflowStep {
  label: string;
  token: string;
  matched?: {
    time: string;
    eventKey: string;
    lineIndex: number;
    /** What was seen for the step, e.g. the alternative of the message. */
    observed: string;
  };
}

export interface WorkflowCheck {
  mode: 'direct' | 'indirect';
  steps: WorkflowStep[];
  seen: number;
  /** Observed items the expected workflow does not list, in order. */
  unexpected: { label: string; time: string; eventKey: string }[];
}

export interface Observed {
  token: string;
  label: string;
  /** The alternative the message carried, for the panel. */
  detail: string;
  time: string;
  lineIndex: number;
  eventKey: string;
}

const step = (label: string, token: string): WorkflowStep => ({ label, token });
const sent = (server: EsipaServer, name: string) => step(name, `sent:${server}:${name}`);
const received = (server: EsipaServer, name: string) => step(name, `received:${server}:${name}`);
const noContent = (server: EsipaServer) => step(`HTTP/1.1 204 No Content from ${SERVER_LABELS[server]}`, `204:${server}`);
const tls = (server: EsipaServer) => step(`TLS handshake with SNI ${SERVER_LABELS[server]}`, `tls:${server}`);

export function expectedWorkflow(mode: 'direct' | 'indirect'): WorkflowStep[] {
  const eimPackage = (server: EsipaServer) => [sent(server, 'GetEimPackageRequest'), received(server, 'GetEimPackageResponse')];
  const packageResult = (server: EsipaServer) => [sent(server, 'ProvideEimPackageResult'), received(server, 'ProvideEimPackageResultResponse')];
  const download = (server: EsipaServer) => [
    sent(server, 'InitiateAuthenticationRequestEsipa'),
    received(server, 'InitiateAuthenticationResponseEsipa'),
    sent(server, 'AuthenticateClientRequestEsipa'),
    received(server, 'AuthenticateClientResponseEsipa'),
    sent(server, 'GetBoundProfilePackageRequestEsipa'),
    received(server, 'GetBoundProfilePackageResponseEsipa'),
  ];
  if (mode === 'indirect') {
    return [
      tls('eim'),
      ...eimPackage('eim'),
      ...packageResult('eim'),
      ...eimPackage('eim'),
      ...download('eim'),
      sent('eim', 'HandleNotificationEsipa'),
      noContent('eim'),
      ...eimPackage('eim'),
      ...packageResult('eim'),
      ...eimPackage('eim'),
    ];
  }
  return [
    tls('eim'),
    ...eimPackage('eim'),
    tls('smdp'),
    ...download('smdp'),
    sent('eim', 'HandleNotificationEsipa'),
    noContent('eim'),
    { ...sent('smdp', 'HandleNotificationEsipa'), label: 'Notification to SM-DP+ (HandleNotificationEsipa)' },
    noContent('smdp'),
    ...eimPackage('eim'),
    ...packageResult('eim'),
    ...eimPackage('eim'),
  ];
}

/** Aligns the expected steps with the observed items (longest common subsequence, in order). */
export function alignWorkflow(mode: 'direct' | 'indirect', observed: Observed[]): WorkflowCheck {
  const steps = expectedWorkflow(mode);
  const n = steps.length;
  const m = observed.length;
  const table: number[][] = Array.from({ length: n + 1 }, () => new Array<number>(m + 1).fill(0));
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      table[i][j] = steps[i].token === observed[j].token ? table[i + 1][j + 1] + 1 : Math.max(table[i + 1][j], table[i][j + 1]);
    }
  }
  const consumed = new Set<number>();
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (steps[i].token === observed[j].token) {
      steps[i].matched = { time: observed[j].time, eventKey: observed[j].eventKey, lineIndex: observed[j].lineIndex, observed: observed[j].detail };
      consumed.add(j);
      i++;
      j++;
    } else if (table[i + 1][j] >= table[i][j + 1]) {
      i++;
    } else {
      j++;
    }
  }
  const unexpected = observed.filter((_, k) => !consumed.has(k)).map(o => ({ label: o.detail ? `${o.label} (${o.detail})` : o.label, time: o.time, eventKey: o.eventKey }));
  return { mode, steps, seen: steps.filter(s => s.matched).length, unexpected };
}

/** The observed sequence of the proxy's exchanges: one TLS item per new eUICC-side connection, then the messages. */
export function observedFromExchanges(items: { x: Exchange; server: EsipaServer; sent: DecodedBody | null; received: DecodedBody | null; time: string; endTime: string }[]): Observed[] {
  const out: Observed[] = [];
  const connections = new Set<string>();
  items.forEach((it, i) => {
    const conn = it.x.request?.front?.['x-client-port'];
    if (conn && !connections.has(conn)) {
      connections.add(conn);
      const sni = it.x.request?.front?.['x-tls-sni'] || SERVER_LABELS[it.server];
      out.push({ token: `tls:${it.server}`, label: `TLS handshake with SNI ${sni}`, detail: it.x.request?.front?.['x-tls-cipher'] ?? '', time: it.time, lineIndex: i, eventKey: it.x.flowId });
    }
    const server = SERVER_LABELS[it.server];
    if (it.sent?.kind === 'asn1') out.push({ token: `sent:${it.server}:${it.sent.pdu.name}`, label: `${it.sent.pdu.name} to ${server}`, detail: it.sent.pdu.detail, time: it.time, lineIndex: i + 0.25, eventKey: it.x.flowId });
    if (it.received?.kind === 'asn1') out.push({ token: `received:${it.server}:${it.received.pdu.name}`, label: `${it.received.pdu.name} from ${server}`, detail: it.received.pdu.detail, time: it.endTime, lineIndex: i + 0.5, eventKey: it.x.flowId });
    else if (it.x.response?.status === 204) out.push({ token: `204:${it.server}`, label: `HTTP/1.1 204 No Content from ${server}`, detail: '', time: it.endTime, lineIndex: i + 0.5, eventKey: it.x.flowId });
  });
  return out;
}

export const toneOf = (t: ResultTone) => t;
