/**
 * React hook driving the proxy side: talks to the proxy local bridge
 * (local-bridge/proxy-bridge.mjs) and follows its records live over SSE.
 *
 * The connection half is usePcscReader's: bridgeStatus off / connecting /
 * online / unreachable / refused, the refusal the bridge explains, its
 * snapshot, the version check, a manual EventSource retry every 2 s (a
 * browser stops retrying for good after a 403) and the probe with the
 * no-cors fallback. The stream half is useSimtraceLive's: flow records
 * merged by flowId and flushed every 200 ms, log lines in a ring, at most
 * MAX_FLOWS exchanges kept.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { fromBridgeExchange, mergeRecord, type Exchange, type FlowRecord } from '../utils/flowModel';

const BRIDGE_URL: string = (import.meta.env.VITE_PROXY_BRIDGE_URL as string | undefined) ?? 'http://127.0.0.1:8734';

export const PROXY_BRIDGE_RETRY_MS = 2000;
export const PROXY_BRIDGE_COMMAND = 'node local-bridge/proxy-bridge.mjs';
const FLUSH_DELAY_MS = 200;
export const MAX_FLOWS = 2000;
const MAX_LOGS = 2000;

/** The origin of this page, as the bridge sees it in requests ("null" for a file opened from disk). */
export const PAGE_ORIGIN = window.location.origin;

function isLoopbackHost(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return h === 'localhost' || h.endsWith('.localhost') || h === '[::1]' || /^127(?:\.\d{1,3}){3}$/.test(h);
}

export const PAGE_IS_LOCAL = /^https?:$/.test(window.location.protocol) && isLoopbackHost(window.location.hostname);
export const PAGE_HAS_ORIGIN = PAGE_ORIGIN !== 'null' && /^https?:$/.test(window.location.protocol);

/** The command that starts the bridge so that it lets this page in. */
export function proxyBridgeCommand(origin: string = PAGE_ORIGIN): string {
  return PAGE_IS_LOCAL || !PAGE_HAS_ORIGIN ? PROXY_BRIDGE_COMMAND : `${PROXY_BRIDGE_COMMAND} --allow ${origin}`;
}

/**
 * The bridge version this page needs (its snapshot's `version`): a bridge
 * started before an update keeps running its old code while Vite reloads the
 * page, so the page asks for a restart instead of misreading it.
 */
export const PROXY_BRIDGE_VERSION = 1;

export type ProxyBridgeStatus = 'off' | 'connecting' | 'online' | 'unreachable' | 'refused';

export interface ProxyBridgeRefusal {
  origin: string;
  prompt: 'asking' | 'declined' | 'unavailable' | 'no-origin';
  /** False when the bridge did not say why (older bridge or opaque answer). */
  detailed: boolean;
}

export interface ProxySnapshot {
  version: number;
  elevated: boolean | null;
  session: { dir: string | null; startedAt: number | null };
  nginx: { state: 'off' | 'starting' | 'running' | 'failed' | 'unknown'; source?: string; pid: number | null; listen: string[]; test: { ok: boolean; output: string; at?: number } | null; error?: string; stderrTail?: string[]; hints?: Hint[]; debug?: boolean };
  mitm: { state: 'off' | 'starting' | 'running' | 'failed' | 'unknown'; source?: string; pid: number | null; listen: string; upstream: string; sni: string; addonSeenAt: number | null; addonSilentMs: number | null; addonState: 'never' | 'ok' | 'silent'; restarts?: number; lastExit?: { code: number | null; signal: string | null; at: number } | null; error?: string; stderrTail?: string[]; restart?: string; args?: string[]; hints?: Hint[] };
  dns: { mode?: string; state: 'off' | 'running' | 'failed'; bind: string | null; port?: number; fqdn?: string; answers: string | null; upstream: string | null; upstreamInfo?: string; shadow: boolean; tcp: boolean; queries: number; counts?: { queries: number; local: number; forwarded: number; shadow: number; servfail: number }; error?: string; hints?: Hint[]; note?: string };
  consistency: { text: string; tone: 'ok' | 'ko' | 'warn' }[];
  /** The lab as lab.ini describes it, with the file nginx serves (PLAN §4.4: Lab setup, Wireshark card, TLS & HTTP). */
  lab?: LabInfo;
  /** The port self-check of §4.3: who holds 443 / 8080 / 53 / the bridge ports, the excluded ranges. */
  hints?: Hint[];
  flows: { count: number; lastSeq: number; gaps: number; dropped: number };
  logs: { count: number };
  clients: number;
  schema?: number;
  labIni?: string;
}

/** GET /state `lab`: addresses, names and paths of lab.ini; the served chain and the CI root as base64 DER. */
export interface LabInfo {
  bindIp: string;
  httpsPort: number;
  fqdn: string;
  eimId: string;
  upstream: string;
  adminProtocol: string;
  pkiDir: string;
  chain: string;
  curve: string;
  tls13: boolean;
  keepaliveS: number;
  mitmListen: string;
  dnsPort: number;
  nginxPrefix: string;
  nginxConf: string;
  repoRoot: string;
  sessionsDir: string;
  servedChainFile: string | null;
  servedChainB64: string[];
  ciRootFile: string;
  ciRootB64: string[];
  trustedCa: string;
}

export interface Hint {
  port: number;
  proto: 'tcp' | 'udp';
  tone: 'ko' | 'warn';
  text: string;
}

/** One query answered by the lab responder (SSE `dns` event, dns.jsonl), PLAN §4.6. */
export interface DnsEvent {
  seq: number;
  id: number;
  time: number;
  from: string;
  dnsId: number | null;
  qname: string;
  qtype: string;
  answer: string;
  source: 'local' | 'forwarded' | 'shadow';
  upstream?: string;
  rcode: string;
  ttl?: number | null;
  flags?: string;
  ms: number;
  queryHex: string;
  answerHex: string;
  shadow?: { rcode: string; addresses: string[]; ttl: number | null; upstream: string; answerHex: string };
}

export type LogSource = 'nginx-access' | 'nginx-error' | 'mitm' | 'dns' | 'bridge' | string;

export interface LogLine {
  seq: number;
  source: LogSource;
  line: string;
  time: number;
}

export interface ProxyStatusLine {
  text: string;
  tone: 'ok' | 'wait' | 'ko';
}

export interface ProxyBridge {
  bridgeUrl: string;
  bridgeStatus: ProxyBridgeStatus;
  refusal: ProxyBridgeRefusal | null;
  snapshot: ProxySnapshot | null;
  /** The running bridge is older than this page: it must be restarted. */
  bridgeOutdated: boolean;
  /** Exchanges in order of first appearance. */
  flows: Exchange[];
  logs: LogLine[];
  dns: DnsEvent[];
  /** Events of a kind this page does not know, counted so that the page can say "update the page". */
  unknownEvents: number;
  lastSeq: number;
  /** Empties the page's own lists (the bridge keeps its backlog unless `remote` is true). */
  clear: (remote?: boolean) => Promise<void>;
  /** POST to the bridge; resolves to the JSON answer or throws a BridgeCallError. */
  post: <T>(path: string, body?: object) => Promise<T>;
  /** The exact bytes of one message (GET /body). */
  fetchBody: (flowId: string, phase: 'request' | 'response') => Promise<Uint8Array>;
  /** The listing of GET /sessions. */
  listSessions: () => Promise<SessionEntry[]>;
  /** One file of a past session as text (GET /sessions/<stamp>/<file>). */
  fetchSessionFile: (stamp: string, file: string) => Promise<string>;
}

export interface SessionEntry {
  dir: string;
  stamp: string;
  startedAt: number;
  flows: number;
  dns: number;
  apdus: number;
  bytes: number;
  current: boolean;
}

export class BridgeCallError extends Error {
  code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}

function unreachableMessage(): string {
  return `Cannot reach the proxy bridge at ${BRIDGE_URL}. Start it on this machine with: ${proxyBridgeCommand()} (see local-bridge/README.md).`;
}

type BridgeProbe = { status: 'online' } | { status: 'unreachable' } | { status: 'refused'; refusal: ProxyBridgeRefusal };

const PROMPTS: ProxyBridgeRefusal['prompt'][] = ['asking', 'declined', 'unavailable', 'no-origin'];

/**
 * Finds out why the event stream fails — an EventSource only says that it
 * did: the bridge is not running, or it does not let this page in.
 */
async function probeBridge(): Promise<BridgeProbe> {
  try {
    const res = await fetch(`${BRIDGE_URL}/`, { cache: 'no-store' });
    if (res.ok) return { status: 'online' };
    const data = (await res.json().catch(() => ({}))) as { error?: string; origin?: string; prompt?: string };
    if (res.status === 403 && data.error === 'ORIGIN_NOT_ALLOWED') {
      const prompt = PROMPTS.find(p => p === data.prompt) ?? 'unavailable';
      return { status: 'refused', refusal: { origin: data.origin ?? PAGE_ORIGIN, prompt, detailed: true } };
    }
  } catch {
    // Nothing readable came back: either nothing answers, or something refuses this page without letting it read why.
    try {
      await fetch(`${BRIDGE_URL}/`, { mode: 'no-cors', cache: 'no-store' });
    } catch {
      return { status: 'unreachable' };
    }
  }
  return { status: 'refused', refusal: { origin: PAGE_ORIGIN, prompt: PAGE_HAS_ORIGIN ? 'unavailable' : 'no-origin', detailed: false } };
}

async function postJson<T>(path: string, body: object): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${BRIDGE_URL}${path}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  } catch {
    throw new BridgeCallError('BRIDGE_UNREACHABLE', unreachableMessage());
  }
  const data = (await res.json().catch(() => ({}))) as { error?: string; message?: string };
  if (!res.ok) throw new BridgeCallError(data.error ?? `HTTP ${res.status}`, data.message ?? `the bridge answered HTTP ${res.status}`);
  return data as T;
}

/** The proxy status box of the ActionPanel, in the pcsc vocabulary. */
export function describeProxyState(b: Pick<ProxyBridge, 'bridgeStatus' | 'snapshot' | 'bridgeOutdated' | 'flows'>): ProxyStatusLine {
  if (b.bridgeStatus === 'unreachable') return { text: 'Proxy bridge not reachable', tone: 'ko' };
  if (b.bridgeStatus === 'refused') return { text: 'The proxy bridge refuses this page', tone: 'ko' };
  if (b.bridgeStatus !== 'online' || !b.snapshot) return { text: 'Contacting the proxy bridge…', tone: 'wait' };
  if (b.bridgeOutdated) return { text: 'Restart the proxy bridge (older than this page)', tone: 'ko' };
  const s = b.snapshot;
  const ko = s.consistency.find(c => c.tone === 'ko');
  const nginx = s.nginx.state === 'running' ? `nginx :${s.nginx.listen[0]?.split(':').pop() ?? '443'} up` : s.nginx.state === 'failed' ? 'nginx failed' : 'nginx off';
  const mitm = s.mitm.state === 'running' ? `mitmdump :${s.mitm.listen.split(':').pop()} up` : s.mitm.state === 'failed' ? 'mitmdump failed' : s.mitm.state === 'starting' ? 'mitmdump starting' : s.mitm.state === 'unknown' ? (s.mitm.addonState === 'silent' ? 'mitmdump addon silent' : 'mitmdump not reported') : 'mitmdump off';
  const dns = s.dns.state === 'running' && s.dns.bind ? ` · DNS ${s.dns.bind}` : s.dns.state === 'failed' ? ' · DNS failed' : '';
  const text = `${nginx} · ${mitm}${dns} · ${b.flows.length} exchange(s)`;
  if (ko || s.dns.state === 'failed') return { text, tone: 'ko' };
  if (s.nginx.state === 'running' && s.mitm.state === 'running') return { text, tone: 'ok' };
  // M1: mitmdump's liveness is only known through its addon; a quiet addon is not a failure.
  if (s.nginx.state === 'running' && s.mitm.state === 'unknown' && s.mitm.addonState !== 'never') return { text, tone: 'ok' };
  if (s.nginx.state === 'starting' || s.mitm.state === 'starting') return { text, tone: 'wait' };
  return { text, tone: s.nginx.state === 'failed' || s.mitm.state === 'failed' ? 'ko' : 'wait' };
}

export function useProxyBridge(active = true): ProxyBridge {
  const [bridgeStatus, setBridgeStatus] = useState<ProxyBridgeStatus>('off');
  const [refusal, setRefusal] = useState<ProxyBridgeRefusal | null>(null);
  const [snapshot, setSnapshot] = useState<ProxySnapshot | null>(null);
  const [flowMap, setFlowMap] = useState<Map<string, Exchange>>(new Map());
  const [logs, setLogs] = useState<LogLine[]>([]);
  const [dns, setDns] = useState<DnsEvent[]>([]);
  const [unknownEvents, setUnknownEvents] = useState(0);
  const lastSeqRef = useRef(0);
  const pendingFlows = useRef<{ record: FlowRecord; seq: number }[]>([]);
  const pendingLogs = useRef<LogLine[]>([]);
  const pendingDns = useRef<DnsEvent[]>([]);
  const flushTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const flush = useCallback(() => {
    flushTimer.current = null;
    const flows = pendingFlows.current;
    const lines = pendingLogs.current;
    const queries = pendingDns.current;
    pendingFlows.current = [];
    pendingLogs.current = [];
    pendingDns.current = [];
    if (queries.length) {
      setDns(prev => {
        const next = [...prev, ...queries];
        return next.length > MAX_LOGS ? next.slice(next.length - MAX_LOGS) : next;
      });
    }
    if (flows.length) {
      setFlowMap(prev => {
        let next = prev;
        for (const { record, seq } of flows) next = mergeRecord(next, record, seq);
        if (next.size > MAX_FLOWS) {
          const keep = [...next.values()].sort((a, b) => a.seq - b.seq).slice(next.size - MAX_FLOWS);
          next = new Map(keep.map(x => [x.flowId, x]));
        }
        return next;
      });
    }
    if (lines.length) {
      setLogs(prev => {
        const next = [...prev, ...lines];
        return next.length > MAX_LOGS ? next.slice(next.length - MAX_LOGS) : next;
      });
    }
  }, []);

  const scheduleFlush = useCallback(() => {
    if (flushTimer.current === null) flushTimer.current = setTimeout(flush, FLUSH_DELAY_MS);
  }, [flush]);

  useEffect(() => {
    if (!active) {
      setBridgeStatus('off');
      setRefusal(null);
      return;
    }
    let stopped = false;
    let source: EventSource | null = null;
    let retryTimer: ReturnType<typeof setTimeout> | undefined;
    let probing = false;

    const diagnose = async () => {
      if (probing) return;
      probing = true;
      const probe = await probeBridge();
      probing = false;
      if (stopped || source?.readyState === EventSource.OPEN) return;
      if (probe.status === 'refused') {
        const next = probe.refusal;
        setRefusal(prev => (prev && prev.origin === next.origin && prev.prompt === next.prompt && prev.detailed === next.detailed ? prev : next));
        setBridgeStatus('refused');
      } else if (probe.status === 'unreachable') {
        setRefusal(null);
        setBridgeStatus('unreachable');
      }
    };

    const connect = () => {
      retryTimer = undefined;
      // A manual reconnection carries the last seq by hand: the browser only sends Last-Event-ID on its own retries.
      const es = new EventSource(`${BRIDGE_URL}/events${lastSeqRef.current ? `?lastEventId=${lastSeqRef.current}` : ''}`);
      source = es;
      es.addEventListener('state', event => {
        setSnapshot(JSON.parse((event as MessageEvent).data) as ProxySnapshot);
        setRefusal(null);
        setBridgeStatus('online');
      });
      es.addEventListener('flow', event => {
        const e = event as MessageEvent;
        const seq = Number(e.lastEventId) || lastSeqRef.current + 1;
        lastSeqRef.current = Math.max(lastSeqRef.current, seq);
        pendingFlows.current.push({ record: JSON.parse(e.data) as FlowRecord, seq });
        scheduleFlush();
      });
      es.addEventListener('log', event => {
        const e = event as MessageEvent;
        const seq = Number(e.lastEventId) || lastSeqRef.current + 1;
        lastSeqRef.current = Math.max(lastSeqRef.current, seq);
        const data = JSON.parse(e.data) as { source: string; line: string; time: number };
        pendingLogs.current.push({ seq, ...data });
        scheduleFlush();
      });
      es.addEventListener('dns', event => {
        const e = event as MessageEvent;
        const seq = Number(e.lastEventId) || lastSeqRef.current + 1;
        lastSeqRef.current = Math.max(lastSeqRef.current, seq);
        pendingDns.current.push({ seq, ...(JSON.parse(e.data) as Omit<DnsEvent, 'seq'>) });
        scheduleFlush();
      });
      // Kinds this page does not know (a newer bridge): counted, not misread.
      for (const kind of ['apdu', 'cat']) {
        es.addEventListener(kind, event => {
          lastSeqRef.current = Math.max(lastSeqRef.current, Number((event as MessageEvent).lastEventId) || 0);
          setUnknownEvents(n => n + 1);
        });
      }
      es.onerror = () => {
        es.close();
        if (stopped || source !== es) return;
        source = null;
        retryTimer = setTimeout(connect, PROXY_BRIDGE_RETRY_MS);
        void diagnose();
      };
    };

    setBridgeStatus('connecting');
    connect();
    return () => {
      stopped = true;
      if (retryTimer !== undefined) clearTimeout(retryTimer);
      source?.close();
    };
  }, [active, scheduleFlush]);

  const flows = useMemo(() => [...flowMap.values()].sort((a, b) => a.seq - b.seq), [flowMap]);

  const clear = useCallback(async (remote = false) => {
    pendingFlows.current = [];
    pendingLogs.current = [];
    pendingDns.current = [];
    setFlowMap(new Map());
    setLogs([]);
    setDns([]);
    setUnknownEvents(0);
    if (remote) await postJson('/clear', {}).catch(() => undefined);
  }, []);

  const post = useCallback(<T,>(path: string, body: object = {}) => postJson<T>(path, body), []);

  const fetchBody = useCallback(async (flowId: string, phase: 'request' | 'response') => {
    const res = await fetch(`${BRIDGE_URL}/body?flow=${encodeURIComponent(flowId)}&phase=${phase}`, { cache: 'no-store' });
    if (!res.ok) throw new BridgeCallError(`HTTP ${res.status}`, `the bridge has no ${phase} body for ${flowId}`);
    return new Uint8Array(await res.arrayBuffer());
  }, []);

  const listSessions = useCallback(async () => {
    const res = await fetch(`${BRIDGE_URL}/sessions`, { cache: 'no-store' });
    if (!res.ok) throw new BridgeCallError(`HTTP ${res.status}`, 'the bridge could not list the sessions');
    return (await res.json()) as SessionEntry[];
  }, []);

  const fetchSessionFile = useCallback(async (stamp: string, file: string) => {
    const res = await fetch(`${BRIDGE_URL}/sessions/${encodeURIComponent(stamp)}/${encodeURIComponent(file)}`, { cache: 'no-store' });
    if (!res.ok) throw new BridgeCallError(`HTTP ${res.status}`, `${stamp}/${file}: ${res.status === 404 ? 'not found' : `HTTP ${res.status}`}`);
    return res.text();
  }, []);

  // When the page is newer than the bridge, say so once (the bridge's version comes with its snapshot).
  const bridgeOutdated = snapshot !== null && (snapshot.version ?? 0) < PROXY_BRIDGE_VERSION;

  // The first snapshot of a session: the exchanges already in the bridge's memory (GET /flows) come in one go.
  const loadedSession = useRef<string | null>(null);
  useEffect(() => {
    if (bridgeStatus !== 'online' || !snapshot) return;
    const key = snapshot.session.dir ?? '';
    if (loadedSession.current === key) return;
    loadedSession.current = key;
    void (async () => {
      try {
        const res = await fetch(`${BRIDGE_URL}/flows?since=0`, { cache: 'no-store' });
        if (!res.ok) return;
        const data = (await res.json()) as { lastSeq: number; flows: Parameters<typeof fromBridgeExchange>[0][] };
        setFlowMap(prev => {
          const next = new Map(prev);
          for (const x of data.flows) if (!next.has(x.flowId)) next.set(x.flowId, fromBridgeExchange(x));
          return next;
        });
      } catch {
        // the SSE replay covers it
      }
    })();
  }, [bridgeStatus, snapshot]);

  return { bridgeUrl: BRIDGE_URL, bridgeStatus, refusal, snapshot, bridgeOutdated, flows, logs, dns, unknownEvents, lastSeq: lastSeqRef.current, clear, post, fetchBody, listSessions, fetchSessionFile };
}
