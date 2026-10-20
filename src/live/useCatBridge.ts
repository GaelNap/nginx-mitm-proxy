/**
 * React hook driving the eUICC side: talks to the CAT local bridge
 * (local-bridge/cat-bridge.mjs, port 8735) and follows its `apdu` and `cat`
 * events live over SSE. It mirrors useProxyBridge for the connection half and
 * usePcscReader for the reader half (the picker, the selected reader, the
 * exchanges as PcscExchange-shaped items from which `items: TraceItem[]` is
 * derived for the copied analyzers and the exports), PLAN.md §4.3, §4.4, §4.7.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { TraceItem } from '../types';
import type { PcscReader, PcscReaderInfo, PcscSession, PcscBridgeRefusal, PcscExchange } from '../pcsc/usePcscReader';
import { PAGE_ORIGIN, PAGE_IS_LOCAL, PAGE_HAS_ORIGIN, BridgeCallError } from './useProxyBridge';

const BRIDGE_URL: string = (import.meta.env.VITE_CAT_BRIDGE_URL as string | undefined) ?? 'http://127.0.0.1:8735';
export const CAT_BRIDGE_RETRY_MS = 2000;
export const CAT_BRIDGE_COMMAND = 'node local-bridge/cat-bridge.mjs';
const FLUSH_DELAY_MS = 200;
const MAX_APDUS = 5000;
const MAX_EVENTS = 2000;

export function catBridgeCommand(origin: string = PAGE_ORIGIN): string {
  return PAGE_IS_LOCAL || !PAGE_HAS_ORIGIN ? CAT_BRIDGE_COMMAND : `${CAT_BRIDGE_COMMAND} --allow ${origin}`;
}

/**
 * The bridge version this page needs. It starts at 3, not 1, so that the single
 * `version` field of /state also satisfies comXplorer's PCSC_BRIDGE_VERSION = 3.
 */
export const CAT_BRIDGE_VERSION = 3;

export type CatBridgeStatus = 'off' | 'connecting' | 'online' | 'unreachable' | 'refused';
export type EmulatorState = 'idle' | 'profile-sent' | 'cat-ready' | 'registered' | 'failed' | 'lost' | 'stopped';

export interface CatChannel {
  id: number;
  protocol: 'bearer' | 'udp' | 'tcp';
  host: string;
  port: number;
  cardHost?: string;
  cardPort?: number;
  localPort: number | null;
  established: boolean;
  dropped: boolean;
  bytesIn: number;
  bytesOut: number;
  waiting: number;
  rewritten: boolean;
  openedAt: number;
  dnsIds: number[];
}

export interface EmulatorSnapshot {
  state: EmulatorState;
  profile: { active: 'authored' | 'reference'; hex: string; bytes: number; sw: string };
  pollIntervalS: number;
  pollingOff: boolean;
  statusTicks: number;
  statusSinceProactive: number;
  proactiveCount: number;
  lastProactiveAt: number | null;
  registered: boolean;
  plmn: string;
  eventList: string[];
  channels: CatChannel[];
  timers: { id: number; seconds: number; startedAt: number; remainingS: number }[];
  envelopesQueued: number;
  counters: { apdus: number; fetches: number; envelopes: number; dataAvailable: number; retries93: number };
  notFaithful: boolean;
  policies: { destination: string; dns: string; forcePolling: boolean };
  lastError: string;
  idleOffered: boolean;
}

export interface CatSettings {
  profileActive: 'authored' | 'reference';
  pollIntervalS: number;
  channels: number;
  bufferSize: number;
  dns: string[];
  localIp: string;
  proxyIp: string;
  plmn: { mcc: string; mnc: string; tac: string; cellId: string; accessTechnology: number };
  locationStatus: number;
  policies: { destination: string; dns: string; forcePolling: boolean };
  imei: string;
}

export interface CatSnapshot {
  version: number;
  elevated: boolean | null;
  helper: 'stopped' | 'starting' | 'ready' | 'failed';
  helperError: string;
  platform: string;
  service: boolean;
  serviceError: string;
  readers: PcscReaderInfo[];
  session: PcscSession | null;
  capture: { state: string; error: string; interfaces: string[] };
  selectedReader: string;
  /** The catalogue sentence after the card was pulled or the reader unplugged. */
  cardError?: string;
  emulator: EmulatorSnapshot | null;
  settings: CatSettings;
  lab: { bindIp: string; dnsPort: number; httpsPort: number; fqdn: string };
  sessionDir: string | null;
  apdus: { count: number; lastSeq: number };
  events: { count: number };
  networkIni: string;
  helperSource: string;
  clients: number;
}

/** One APDU of the emulator (card-trace's PcscExchange shape; `manual` for POST /transmit). */
export interface ApduItem extends PcscExchange {
  manual?: boolean;
}

/** One emulator event (`cat` SSE event, cat.jsonl). */
export interface CatEvent {
  seq: number;
  kind: string;
  text: string;
  time: number;
  state: string;
  channel?: number;
  rewritten?: boolean;
  [key: string]: unknown;
}

export interface CatStatusLine {
  text: string;
  tone: 'ok' | 'wait' | 'ko';
}

export interface CatBridge {
  bridgeUrl: string;
  bridgeStatus: CatBridgeStatus;
  refusal: PcscBridgeRefusal | null;
  snapshot: CatSnapshot | null;
  bridgeOutdated: boolean;
  apdus: ApduItem[];
  /** Successful exchanges as trace items, for the analyzers and the exports. */
  items: TraceItem[];
  events: CatEvent[];
  unknownEvents: number;
  /** True once the user asked for the eUICC (the status box shows from then on). */
  engaged: boolean;
  pickerOpen: boolean;
  openPicker: () => void;
  closePicker: () => void;
  selectedReader: string;
  /** Connects the reader in exclusive mode and starts the emulator. */
  select: (reader: string) => Promise<void>;
  connectError: string;
  busy: boolean;
  /** Stops the loop and releases the reader (*Release the eUICC*). */
  release: () => Promise<void>;
  /** *Reset the card*: SCardReconnect then TERMINAL PROFILE again. */
  reset: (cold: boolean) => Promise<void>;
  /** POST /action { name }. */
  action: (name: string) => Promise<unknown>;
  /** POST /network { section, key, value }. */
  setNetwork: (edits: { section: string; key: string; value: string }[]) => Promise<void>;
  post: <T>(path: string, body?: object) => Promise<T>;
  clear: (remote?: boolean) => Promise<void>;
  /** The PcscReader-shaped view the copied PcscReaderPicker reads. */
  pcscView: PcscReader;
}

type Probe = { status: 'online' } | { status: 'unreachable' } | { status: 'refused'; refusal: PcscBridgeRefusal };
const PROMPTS: PcscBridgeRefusal['prompt'][] = ['asking', 'declined', 'unavailable', 'no-origin'];

async function probeBridge(): Promise<Probe> {
  try {
    const res = await fetch(`${BRIDGE_URL}/`, { cache: 'no-store' });
    if (res.ok) return { status: 'online' };
    const data = (await res.json().catch(() => ({}))) as { error?: string; origin?: string; prompt?: string };
    if (res.status === 403 && data.error === 'ORIGIN_NOT_ALLOWED') return { status: 'refused', refusal: { origin: data.origin ?? PAGE_ORIGIN, prompt: PROMPTS.find(p => p === data.prompt) ?? 'unavailable', detailed: true } };
  } catch {
    try { await fetch(`${BRIDGE_URL}/`, { mode: 'no-cors', cache: 'no-store' }); } catch { return { status: 'unreachable' }; }
  }
  return { status: 'refused', refusal: { origin: PAGE_ORIGIN, prompt: PAGE_HAS_ORIGIN ? 'unavailable' : 'no-origin', detailed: false } };
}

async function postJson<T>(path: string, body: object = {}): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${BRIDGE_URL}${path}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  } catch {
    throw new BridgeCallError('BRIDGE_UNREACHABLE', `Cannot reach the CAT bridge at ${BRIDGE_URL}. Start it on this machine with: ${catBridgeCommand()} (see local-bridge/README.md).`);
  }
  const data = (await res.json().catch(() => ({}))) as { error?: string; message?: string };
  if (!res.ok) throw new BridgeCallError(data.error ?? `HTTP ${res.status}`, data.message ?? `the bridge answered HTTP ${res.status}`);
  return data as T;
}

export const EMULATOR_STATE_TEXT: Record<EmulatorState, string> = {
  idle: 'idle', 'profile-sent': 'TERMINAL PROFILE sent', 'cat-ready': 'CAT ready', registered: 'Registered', failed: 'failed', lost: 'session lost', stopped: 'stopped',
};

/** The eUICC status box of the ActionPanel, in the pcsc vocabulary. */
export function describeCatState(c: Pick<CatBridge, 'bridgeStatus' | 'snapshot' | 'bridgeOutdated' | 'apdus' | 'connectError' | 'selectedReader'>): CatStatusLine {
  if (c.bridgeStatus === 'unreachable') return { text: 'CAT bridge not reachable', tone: 'ko' };
  if (c.bridgeStatus === 'refused') return { text: 'The CAT bridge refuses this page', tone: 'ko' };
  if (c.bridgeStatus !== 'online' || !c.snapshot) return { text: 'Contacting the CAT bridge…', tone: 'wait' };
  if (c.bridgeOutdated) return { text: 'Restart the CAT bridge (older than this page)', tone: 'ko' };
  const s = c.snapshot;
  if (s.helper === 'failed') return { text: 'The PC/SC helper failed', tone: 'ko' };
  if (s.helper !== 'ready') return { text: 'Starting the PC/SC helper…', tone: 'wait' };
  if (c.connectError) return { text: c.connectError, tone: 'ko' };
  if (!s.session && s.cardError) return { text: s.cardError, tone: 'ko' };
  if (!s.session) return { text: c.selectedReader ? `Connecting to ${c.selectedReader}…` : 'No eUICC connected', tone: c.selectedReader ? 'wait' : 'ko' };
  const e = s.emulator;
  const reader = s.session.reader.replace(/\s+\d+$/, '');
  if (!e || e.state === 'idle' || e.state === 'stopped') return { text: `${reader} · connected, emulator stopped`, tone: 'wait' };
  const channels = e.channels.length ? ` · ${e.channels.map(ch => `channel ${ch.id} ${ch.protocol.toUpperCase()}${ch.host ? ` ${ch.host}:${ch.port}` : ''}`).join(' · ')}` : '';
  const text = `${reader} · ${e.registered ? `Registered on ${e.plmn}` : EMULATOR_STATE_TEXT[e.state]}${channels} · ${c.apdus.length} APDU(s)`;
  if (e.state === 'failed' || e.state === 'lost') return { text: `${reader} · ${e.lastError || EMULATOR_STATE_TEXT[e.state]}`, tone: 'ko' };
  if (e.state === 'profile-sent') return { text, tone: 'wait' };
  if (e.statusSinceProactive >= 3) return { text: `${text} · no proactive command for ${e.statusSinceProactive} STATUS`, tone: 'wait' };
  return { text, tone: 'ok' };
}

export function useCatBridge(): CatBridge {
  const [bridgeStatus, setBridgeStatus] = useState<CatBridgeStatus>('off');
  const [refusal, setRefusal] = useState<PcscBridgeRefusal | null>(null);
  const [snapshot, setSnapshot] = useState<CatSnapshot | null>(null);
  const [apdus, setApdus] = useState<ApduItem[]>([]);
  const [events, setEvents] = useState<CatEvent[]>([]);
  const [unknownEvents, setUnknownEvents] = useState(0);
  const [engaged, setEngaged] = useState(false);
  const [pickerOpen, setPickerOpen] = useState(false);
  const [selectedReader, setSelectedReader] = useState('');
  const [connectError, setConnectError] = useState('');
  const [busy, setBusy] = useState(false);
  const lastSeqRef = useRef(0);
  const pendingApdus = useRef<ApduItem[]>([]);
  const pendingEvents = useRef<CatEvent[]>([]);
  const flushTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const loadedRef = useRef(false);

  const flush = useCallback(() => {
    flushTimer.current = null;
    const a = pendingApdus.current; const e = pendingEvents.current;
    pendingApdus.current = []; pendingEvents.current = [];
    if (a.length) setApdus(prev => { const seen = new Set(prev.map(x => x.id)); const next = [...prev, ...a.filter(x => !seen.has(x.id))]; return next.length > MAX_APDUS ? next.slice(next.length - MAX_APDUS) : next; });
    if (e.length) setEvents(prev => { const next = [...prev, ...e]; return next.length > MAX_EVENTS ? next.slice(next.length - MAX_EVENTS) : next; });
  }, []);
  const scheduleFlush = useCallback(() => { if (flushTimer.current === null) flushTimer.current = setTimeout(flush, FLUSH_DELAY_MS); }, [flush]);

  useEffect(() => {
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
      if (probe.status === 'refused') { const next = probe.refusal; setRefusal(prev => (prev && prev.origin === next.origin && prev.prompt === next.prompt && prev.detailed === next.detailed ? prev : next)); setBridgeStatus('refused'); }
      else if (probe.status === 'unreachable') { setRefusal(null); setBridgeStatus('unreachable'); }
    };
    const connect = () => {
      retryTimer = undefined;
      const es = new EventSource(`${BRIDGE_URL}/events${lastSeqRef.current ? `?lastEventId=${lastSeqRef.current}` : ''}`);
      source = es;
      es.addEventListener('state', event => {
        const s = JSON.parse((event as MessageEvent).data) as CatSnapshot;
        setSnapshot(s);
        setRefusal(null);
        setBridgeStatus('online');
        if (s.session) setSelectedReader(prev => prev || s.session!.reader);
        // A page opened late reads the backlog once.
        if (!loadedRef.current) {
          loadedRef.current = true;
          void fetch(`${BRIDGE_URL}/apdus`, { cache: 'no-store' }).then(r => r.json()).then((d: { apdus: ApduItem[]; events: CatEvent[] }) => {
            if (d.apdus?.length) { pendingApdus.current.push(...d.apdus); scheduleFlush(); }
            if (d.events?.length) { setEvents(prev => (prev.length ? prev : d.events.map((e, i) => ({ ...e, seq: i + 1 })))); }
          }).catch(() => undefined);
        }
      });
      es.addEventListener('apdu', event => {
        const e = event as MessageEvent;
        lastSeqRef.current = Math.max(lastSeqRef.current, Number(e.lastEventId) || 0);
        pendingApdus.current.push(JSON.parse(e.data) as ApduItem);
        scheduleFlush();
      });
      es.addEventListener('cat', event => {
        const e = event as MessageEvent;
        const seq = Number(e.lastEventId) || lastSeqRef.current + 1;
        lastSeqRef.current = Math.max(lastSeqRef.current, seq);
        pendingEvents.current.push({ ...(JSON.parse(e.data) as CatEvent), seq });
        scheduleFlush();
      });
      for (const kind of ['flow', 'log', 'dns']) {
        es.addEventListener(kind, event => { lastSeqRef.current = Math.max(lastSeqRef.current, Number((event as MessageEvent).lastEventId) || 0); setUnknownEvents(n => n + 1); });
      }
      es.onerror = () => {
        es.close();
        if (stopped || source !== es) return;
        source = null;
        retryTimer = setTimeout(connect, CAT_BRIDGE_RETRY_MS);
        void diagnose();
      };
    };
    setBridgeStatus('connecting');
    connect();
    return () => { stopped = true; if (retryTimer !== undefined) clearTimeout(retryTimer); source?.close(); };
  }, [scheduleFlush]);

  const items = useMemo<TraceItem[]>(() => apdus.filter(a => !a.error && a.responseHex).map(a => ({ id: a.id, instructionName: a.instructionName, commandHex: a.commandHex, responseHex: a.responseHex, timestamp: a.timestamp, formattedTime: a.formattedTime })), [apdus]);
  const bridgeOutdated = snapshot !== null && (snapshot.version ?? 0) < CAT_BRIDGE_VERSION;
  const post = useCallback(<T,>(path: string, body: object = {}) => postJson<T>(path, body), []);

  const select = useCallback(async (reader: string) => {
    setPickerOpen(false);
    setEngaged(true);
    setSelectedReader(reader);
    setConnectError('');
    setBusy(true);
    try {
      await postJson('/connect', { reader, protocol: 'any', share: 'exclusive' });
      const r = await postJson<{ ok: boolean; error?: string }>('/start');
      if (!r.ok) setConnectError(r.error ?? 'the emulator did not start');
    } catch (err) {
      setConnectError(err instanceof Error ? err.message : String(err));
    } finally { setBusy(false); }
  }, []);

  const release = useCallback(async () => {
    setBusy(true);
    try { await postJson('/disconnect', { disposition: 'leave' }); } catch (err) { setConnectError(err instanceof Error ? err.message : String(err)); } finally { setBusy(false); setSelectedReader(''); setEngaged(false); }
  }, []);

  const reset = useCallback(async (cold: boolean) => {
    setBusy(true);
    setConnectError('');
    try { const r = await postJson<{ ok: boolean; error?: string }>('/reset', { cold }); if (!r.ok) setConnectError(r.error ?? 'the emulator did not start'); } catch (err) { setConnectError(err instanceof Error ? err.message : String(err)); } finally { setBusy(false); }
  }, []);

  const action = useCallback((name: string) => postJson('/action', { name }), []);
  const setNetwork = useCallback(async (edits: { section: string; key: string; value: string }[]) => { await postJson('/network', { values: edits }); }, []);

  const clear = useCallback(async (remote = false) => {
    pendingApdus.current = []; pendingEvents.current = [];
    setApdus([]); setEvents([]); setUnknownEvents(0);
    if (remote) await postJson('/clear', {}).catch(() => undefined);
  }, []);

  const openPicker = useCallback(() => { setEngaged(true); setPickerOpen(true); }, []);
  const closePicker = useCallback(() => setPickerOpen(false), []);

  // The copied PcscReaderPicker reads a PcscReader: the fields it uses are real, the rest are inert.
  const pcscView = useMemo<PcscReader>(() => ({
    bridgeUrl: BRIDGE_URL,
    bridgeStatus,
    refusal,
    bridge: snapshot ? { version: snapshot.version, helper: snapshot.helper, helperError: snapshot.helperError, platform: snapshot.platform, service: snapshot.service, serviceError: snapshot.serviceError, readers: snapshot.readers, session: snapshot.session, capture: { state: 'off', error: '', interfaces: [] }, elevated: snapshot.elevated } : null,
    readers: snapshot?.readers ?? [],
    pickerOpen,
    openPicker,
    closePicker,
    selectedReader,
    select: (reader: string) => { void select(reader); },
    session: snapshot?.session ?? null,
    cardState: snapshot?.session ? 'connected' : 'unknown',
    connectError,
    retryConnect: () => { if (selectedReader) void select(selectedReader); },
    capture: { state: 'off', error: '', interfaces: [] },
    captureMode: false,
    captureError: '',
    bridgeOutdated,
    startCapture: async () => 'the CAT bridge has no USB capture',
    stopCapture: async () => undefined,
    exchanges: apdus,
    items,
    busy,
    send: async () => 'use the APDU tab',
    reset: async (cold: boolean) => { await reset(cold); },
    clear: () => { void clear(false); },
    close: () => { void release(); },
    visible: engaged,
  }), [bridgeStatus, refusal, snapshot, pickerOpen, openPicker, closePicker, selectedReader, select, connectError, bridgeOutdated, apdus, items, busy, reset, clear, release, engaged]);

  return { bridgeUrl: BRIDGE_URL, bridgeStatus, refusal, snapshot, bridgeOutdated, apdus, items, events, unknownEvents, engaged, pickerOpen, openPicker, closePicker, selectedReader, select, connectError, busy, release, reset, action, setNetwork, post, clear, pcscView };
}
