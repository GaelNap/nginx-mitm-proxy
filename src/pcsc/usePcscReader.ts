/**
 * React hook driving the PCSC reader feature: talks to the local PC/SC
 * bridge (local-bridge/pcsc-bridge.mjs) and follows its readers live over SSE.
 *
 * Selecting a reader starts the capture: the bridge decodes the USB traffic
 * of the readers (USBPcap), so what any program exchanges with the card
 * shows up, like a SYSMOCOM live trace. comXplorer then leaves the card to
 * that program unless asked to connect. With the capture stopped, it
 * connects to the card as soon as it is in the reader and sends the APDUs
 * typed by the user. Every exchange becomes a trace item, so the Session
 * overview, the TLS parser and the exports work on them like on a loaded
 * trace.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { TraceItem } from '../types';
import { getEtsiInstructionName } from '../utils/etsiInstructions';
import { formatLiveTime } from '../live/simtraceParser';
import { followUpCommand, parseApduScript } from './pcscApdu';

const BRIDGE_URL: string =
  (import.meta.env.VITE_PCSC_BRIDGE_URL as string | undefined) ?? 'http://127.0.0.1:8733';

/** A card answering 61xx / 6Cxx endlessly must not keep the view busy forever. */
const MAX_FOLLOW_UPS = 32;

/** Delay between two attempts to reach the bridge. */
export const PCSC_BRIDGE_RETRY_MS = 2000;

export const PCSC_BRIDGE_COMMAND = 'node local-bridge/pcsc-bridge.mjs';

/** The origin of this page, as the bridge sees it in requests ("null" for a file opened from disk). */
export const PAGE_ORIGIN = window.location.origin;

function isLoopbackHost(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return h === 'localhost' || h.endsWith('.localhost') || h === '[::1]' || /^127(?:\.\d{1,3}){3}$/.test(h);
}

/**
 * Served from this computer: the bridge lets such a page in. A page served
 * from anywhere else (a deployed comXplorer, a Bolt preview…) must be allowed
 * in the bridge first.
 */
export const PAGE_IS_LOCAL = /^https?:$/.test(window.location.protocol) && isLoopbackHost(window.location.hostname);

/** Has an origin the bridge can allow (a file opened from disk has none). */
export const PAGE_HAS_ORIGIN = PAGE_ORIGIN !== 'null' && /^https?:$/.test(window.location.protocol);

/** The command that starts the bridge so that it lets this page in. */
export function pcscBridgeCommand(origin: string = PAGE_ORIGIN): string {
  return PAGE_IS_LOCAL || !PAGE_HAS_ORIGIN ? PCSC_BRIDGE_COMMAND : `${PCSC_BRIDGE_COMMAND} --allow ${origin}`;
}

export type PcscCardPresence = 'present' | 'empty' | 'mute' | 'unavailable' | 'unknown';

export interface PcscReaderInfo {
  name: string;
  card: PcscCardPresence;
  /** Another application (or this one) is connected to the card. */
  inUse: boolean;
  /** Another application holds the card exclusively. */
  exclusive: boolean;
  atr: string;
}

export interface PcscSession {
  reader: string;
  protocol: string;
  atr: string;
}

/**
 * The bridge version this page needs (its snapshot's `version`): a bridge
 * started before an update keeps running its old code while Vite reloads the
 * page, so the page asks for a restart instead of misreading it.
 */
export const PCSC_BRIDGE_VERSION = 3;

const OUTDATED_BRIDGE =
  'The PC/SC bridge that is running was started before this version of comXplorer: close its window and start it again (start-pcsc-bridge.bat).';

interface BridgeState {
  /** Missing on bridges older than version 3. */
  version?: number;
  helper: 'stopped' | 'starting' | 'ready' | 'failed';
  helperError: string;
  platform: string;
  /** False when the system's smart card service is not running. */
  service: boolean;
  serviceError: string;
  readers: PcscReaderInfo[];
  session: PcscSession | null;
  capture: PcscCaptureStatus;
  /** Windows: whether the bridge runs as administrator (USBPcap needs it, or a UAC prompt); null elsewhere. */
  elevated?: boolean | null;
}

/** What the capture of one USB root hub has seen so far. */
export interface PcscCaptureHub {
  name: string;
  state: 'running' | 'ended';
  /** Bytes received from USBPcapCMD. */
  bytes: number;
  usbPackets: number;
  /** Smart card reader (CCID) answers decoded. */
  ccidMessages: number;
  apdus: number;
  /** USB devices that talked like a smart card reader, "bus.address". */
  readers: string[];
  error: string;
}

/** The bridge's USB capture of the readers' traffic (USBPcap). */
export interface PcscCaptureStatus {
  state: 'off' | 'starting' | 'running' | 'failed';
  error: string;
  interfaces: string[];
  hubs?: PcscCaptureHub[];
}

/** What the bridge decoded from the USB traffic of a reader. */
interface CaptureEvent {
  kind: 'apdu' | 'atr' | 'info';
  time: number;
  /** USBPcap root hub, bus, device address and CCID slot, e.g. "USBPcap1:1.5.0". */
  device: string;
  command?: string;
  response?: string;
  ms?: number;
  atr?: string;
  text?: string;
  error?: string;
  /** Sent by the bridge for the web app: already shown. */
  own?: boolean;
}

/**
 * Whether the web app hears from the bridge: 'unreachable' when nothing
 * answers (the bridge is not running, or the browser keeps the page from
 * reaching it), 'refused' when the bridge answers but does not let this page in.
 */
export type PcscBridgeStatus = 'off' | 'connecting' | 'online' | 'unreachable' | 'refused';

/** Why the bridge does not let this page in. */
export interface PcscBridgeRefusal {
  /** This page's origin, as the bridge saw it. */
  origin: string;
  /**
   * 'asking': the bridge window asks whether to allow the page; 'declined':
   * that was answered no; 'unavailable': the bridge cannot ask (no console, or
   * a bridge older than these answers); 'no-origin': the page has no origin.
   */
  prompt: 'asking' | 'declined' | 'unavailable' | 'no-origin';
  /** False when the bridge refused without saying why (a bridge older than these answers). */
  detailed: boolean;
}

/** Where the selected reader and its card stand. */
export type PcscCardState = 'unplugged' | 'empty' | 'present' | 'connecting' | 'connected' | 'mute' | 'failed' | 'unknown';

export interface PcscExchange extends TraceItem {
  /** An APDU exchange, the ATR of a card powered on, or a note (power off, failed power on). */
  kind: 'apdu' | 'atr' | 'info';
  /** Sent by comXplorer, or captured on the USB link (sent by any program). */
  source: 'app' | 'usb';
  /** The reader the USB capture saw it on. */
  device?: string;
  /** Time the card took to answer, as measured around SCardTransmit. */
  durationMs: number | null;
  /** GET RESPONSE or Le retry sent by the app after a 61xx / 6Cxx. */
  auto: boolean;
  /** Why the APDU got no answer; the response is empty then. */
  error?: string;
}

export interface PcscReader {
  bridgeUrl: string;
  bridgeStatus: PcscBridgeStatus;
  /** Set while the bridge refuses this page. */
  refusal: PcscBridgeRefusal | null;
  bridge: BridgeState | null;
  readers: PcscReaderInfo[];
  pickerOpen: boolean;
  openPicker: () => void;
  closePicker: () => void;
  /** Reader chosen by the user; '' while none is. */
  selectedReader: string;
  select: (reader: string) => void;
  /** The connection to the card of the selected reader. */
  session: PcscSession | null;
  cardState: PcscCardState;
  /** Why the last connection attempt failed. */
  connectError: string;
  retryConnect: () => void;
  capture: PcscCaptureStatus;
  /**
   * True while the view captures what other programs exchange with the card
   * (the default once a reader is selected): comXplorer then does not connect
   * to the card unless asked.
   */
  captureMode: boolean;
  /** Why the capture could not be started, '' otherwise. */
  captureError: string;
  /** The running bridge is older than this page: it must be restarted. */
  bridgeOutdated: boolean;
  /** Starts / stops the USB capture; start resolves to an error text, '' on success. */
  startCapture: () => Promise<string>;
  stopCapture: () => Promise<void>;
  exchanges: PcscExchange[];
  /** Successful exchanges as trace items, for the other tabs and the exports. */
  items: TraceItem[];
  busy: boolean;
  /** Sends the APDUs of a script (one per line); resolves to an error text, '' when all went through. */
  send: (script: string, autoGetResponse: boolean) => Promise<string>;
  reset: (cold: boolean) => Promise<void>;
  clear: () => void;
  /** Leaves the card, forgets the reader and returns to the file view. */
  close: () => void;
  /** True while a reader is selected: its view replaces the file view. */
  visible: boolean;
}

export interface PcscStatusLine {
  text: string;
  tone: 'ok' | 'wait' | 'ko';
}

/** Where the selected reader stands, in a few words: the reader view and the side panel show it. */
export function describePcscState(pcsc: Pick<PcscReader, 'bridgeStatus' | 'cardState' | 'session' | 'capture' | 'captureMode' | 'captureError' | 'bridgeOutdated'>): PcscStatusLine {
  if (pcsc.bridgeStatus === 'unreachable') return { text: 'PC/SC bridge not reachable', tone: 'ko' };
  if (pcsc.bridgeStatus === 'refused') return { text: 'The PC/SC bridge refuses this page', tone: 'ko' };
  if (pcsc.bridgeStatus !== 'online') return { text: 'Contacting the PC/SC bridge…', tone: 'wait' };
  if (pcsc.bridgeOutdated) return { text: 'Restart the PC/SC bridge (older than this page)', tone: 'ko' };
  const card = describeCard(pcsc);
  if (pcsc.capture.state === 'running') return { ...card, text: `Capturing USB · ${card.text}` };
  if (!pcsc.captureMode) return card;
  if (pcsc.capture.state === 'starting') return { text: 'Starting the USB capture…', tone: 'wait' };
  if (pcsc.capture.state === 'failed' || pcsc.captureError) return { text: 'USB capture failed', tone: 'ko' };
  return { ...card, text: `USB capture off · ${card.text}` };
}

function describeCard(pcsc: Pick<PcscReader, 'cardState' | 'session'>): PcscStatusLine {
  switch (pcsc.cardState) {
    case 'connected': return { text: `SIM card connected${pcsc.session ? ` · ${pcsc.session.protocol}` : ''}`, tone: 'ok' };
    case 'connecting': return { text: 'Connecting to the card…', tone: 'wait' };
    case 'empty': return { text: 'Waiting for a SIM card', tone: 'wait' };
    case 'present': return { text: 'SIM card inserted · left to the other program', tone: 'ok' };
    case 'unplugged': return { text: 'Reader not plugged in', tone: 'ko' };
    case 'mute': return { text: 'The card does not answer', tone: 'ko' };
    case 'failed': return { text: 'Cannot connect to the card', tone: 'ko' };
    default: return { text: 'Reader state unknown', tone: 'wait' };
  }
}

class BridgeCallError extends Error {
  code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}

function unreachableMessage(): string {
  return `Cannot reach the PC/SC bridge at ${BRIDGE_URL}. Start it on this machine with: ${pcscBridgeCommand()} (see local-bridge/README.md).`;
}

type BridgeProbe = { status: 'online' } | { status: 'unreachable' } | { status: 'refused'; refusal: PcscBridgeRefusal };

const PROMPTS: PcscBridgeRefusal['prompt'][] = ['asking', 'declined', 'unavailable', 'no-origin'];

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
    // Nothing readable came back. Either nothing answers — or something does
    // but refuses this page without letting it read why, as a bridge older
    // than the ORIGIN_NOT_ALLOWED answer does: an opaque request tells them apart.
    try {
      await fetch(`${BRIDGE_URL}/`, { mode: 'no-cors', cache: 'no-store' });
    } catch {
      return { status: 'unreachable' };
    }
  }
  return { status: 'refused', refusal: { origin: PAGE_ORIGIN, prompt: PAGE_HAS_ORIGIN ? 'unavailable' : 'no-origin', detailed: false } };
}

async function post<T>(path: string, body: object): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${BRIDGE_URL}${path}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
  } catch {
    throw new BridgeCallError('BRIDGE_UNREACHABLE', unreachableMessage());
  }
  const data = (await res.json().catch(() => ({}))) as { error?: string; message?: string };
  if (!res.ok) throw new BridgeCallError(data.error ?? `HTTP ${res.status}`, data.message ?? `the bridge answered HTTP ${res.status}`);
  return data as T;
}

export function usePcscReader(): PcscReader {
  const [bridgeStatus, setBridgeStatus] = useState<PcscBridgeStatus>('off');
  const [refusal, setRefusal] = useState<PcscBridgeRefusal | null>(null);
  const [bridge, setBridge] = useState<BridgeState | null>(null);
  const [pickerOpen, setPickerOpen] = useState(false);
  const [selectedReader, setSelectedReader] = useState('');
  const [connecting, setConnecting] = useState(false);
  const [connectError, setConnectError] = useState('');
  const [exchanges, setExchanges] = useState<PcscExchange[]>([]);
  const [busy, setBusy] = useState(false);
  const idRef = useRef(0);
  // The card is connected automatically whenever it is in the selected
  // reader without a connection — except after a failed attempt, which waits
  // for the card to be taken out (or for Retry) before trying again.
  const failedRef = useRef(false);

  const watching = pickerOpen || selectedReader !== '';
  const captureRef = useRef<(e: CaptureEvent) => void>(() => undefined);

  // Readers and cards are followed over SSE while the picker is open or a reader is selected.
  useEffect(() => {
    if (!watching) {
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
      // The stream may have come back meanwhile: its state events tell the rest.
      if (stopped || source?.readyState === EventSource.OPEN) return;
      if (probe.status === 'refused') {
        const next = probe.refusal;
        setRefusal(prev => (prev && prev.origin === next.origin && prev.prompt === next.prompt && prev.detailed === next.detailed ? prev : next));
        setBridgeStatus('refused');
      } else if (probe.status === 'unreachable') {
        setRefusal(null);
        setBridgeStatus('unreachable');
      }
      // 'online': the bridge answers and lets this page in — the next attempt connects.
    };

    const connect = () => {
      retryTimer = undefined;
      const es = new EventSource(`${BRIDGE_URL}/events`);
      source = es;
      es.addEventListener('state', event => {
        setBridge(JSON.parse((event as MessageEvent).data) as BridgeState);
        setRefusal(null);
        setBridgeStatus('online');
      });
      es.addEventListener('capture', event => {
        captureRef.current(JSON.parse((event as MessageEvent).data) as CaptureEvent);
      });
      // A browser stops retrying for good after an HTTP error such as the
      // bridge's 403, so the retries are made here, every PCSC_BRIDGE_RETRY_MS.
      es.onerror = () => {
        es.close();
        if (stopped || source !== es) return;
        source = null;
        retryTimer = setTimeout(connect, PCSC_BRIDGE_RETRY_MS);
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
  }, [watching]);

  const readers = useMemo(() => bridge?.readers ?? [], [bridge]);
  const capture: PcscCaptureStatus = bridge?.capture ?? { state: 'off', error: '', interfaces: [] };
  const [captureMode, setCaptureMode] = useState(false);
  const [captureError, setCaptureError] = useState('');
  // One automatic start per selected reader: after a failure the view waits for Retry.
  const captureAttemptedRef = useRef(false);
  const selected = readers.find(r => r.name === selectedReader);
  const session = bridge?.session && bridge.session.reader === selectedReader ? bridge.session : null;

  const connect = useCallback(async (reader: string) => {
    failedRef.current = false;
    setConnecting(true);
    setConnectError('');
    try {
      const result = await post<PcscSession>('/connect', { reader, protocol: 'any', share: 'shared' });
      // The SSE state follows; set it now so the view does not wait for the next poll.
      setBridge(prev => (prev ? { ...prev, session: result } : prev));
    } catch (err) {
      failedRef.current = true;
      setConnectError(err instanceof Error ? err.message : String(err));
    } finally {
      setConnecting(false);
    }
  }, []);

  useEffect(() => {
    if (!selectedReader || bridgeStatus !== 'online') return;
    if (!selected || selected.card !== 'present') {
      failedRef.current = false;
      setConnectError('');
      return;
    }
    // While capturing, the card belongs to the program under observation: no automatic connection.
    if (session || connecting || failedRef.current || captureMode) return;
    void connect(selectedReader);
  }, [selectedReader, selected, session, connecting, bridgeStatus, connect, captureMode]);

  const cardState: PcscCardState = !selected
    ? 'unplugged'
    : session
      ? 'connected'
      : connecting
        ? 'connecting'
        : selected.card === 'present'
          ? connectError ? 'failed' : captureMode ? 'present' : 'connecting'
          : selected.card === 'empty'
            ? 'empty'
            : selected.card === 'mute'
              ? 'mute'
              : 'unknown';

  const select = useCallback((reader: string) => {
    if (reader !== selectedReader) {
      failedRef.current = false;
      setConnectError('');
      // A newly selected reader is captured: the traffic of the program using it shows up.
      setCaptureMode(true);
      setCaptureError('');
      captureAttemptedRef.current = false;
    }
    setSelectedReader(reader);
    setPickerOpen(false);
  }, [selectedReader]);

  const retryConnect = useCallback(() => {
    if (selectedReader) void connect(selectedReader);
  }, [selectedReader, connect]);

  const record = useCallback((entry: Omit<PcscExchange, 'id'>) => {
    const row = { ...entry, id: idRef.current++ };
    setExchanges(prev => [...prev, row]);
  }, []);

  const recordCapture = useCallback((e: CaptureEvent) => {
    // The APDUs sent from this page are already shown, as they were sent.
    if (e.own) return;
    const at = new Date(e.time);
    const commandHex = e.command ?? '';
    record({
      kind: e.kind,
      source: 'usb',
      device: e.device,
      instructionName: e.kind === 'apdu' ? getEtsiInstructionName(commandHex) : e.kind === 'atr' ? 'ATR (card powered on)' : (e.text ?? ''),
      commandHex,
      responseHex: e.kind === 'atr' ? (e.atr ?? '') : (e.response ?? ''),
      timestamp: e.time,
      formattedTime: formatLiveTime(at),
      durationMs: e.ms ?? null,
      auto: false,
      error: e.error,
    });
  }, [record]);

  /** One APDU to the card; records the exchange and returns the response, null on failure. */
  const exchange = useCallback(async (commandHex: string, auto: boolean): Promise<{ response: string | null; error: string }> => {
    const sent = new Date();
    const base = {
      instructionName: getEtsiInstructionName(commandHex),
      commandHex,
      timestamp: sent.getTime(),
      formattedTime: formatLiveTime(sent),
      auto,
    };
    try {
      const result = await post<{ response: string; ms: number }>('/transmit', { apdu: commandHex });
      record({ ...base, kind: 'apdu', source: 'app', responseHex: result.response, durationMs: result.ms });
      return { response: result.response, error: '' };
    } catch (err) {
      const error = err instanceof BridgeCallError ? `${err.code}: ${err.message}` : String(err);
      record({ ...base, kind: 'apdu', source: 'app', responseHex: '', durationMs: null, error });
      return { response: null, error };
    }
  }, [record]);

  const send = useCallback(async (script: string, autoGetResponse: boolean): Promise<string> => {
    const parsed = parseApduScript(script);
    if (parsed.error) return parsed.error;
    if (parsed.apdus.length === 0) return 'Type an APDU first';
    setBusy(true);
    try {
      for (const apdu of parsed.apdus) {
        let command = apdu;
        let result = await exchange(command, false);
        for (let n = 0; autoGetResponse && result.response && n < MAX_FOLLOW_UPS; n++) {
          const next = followUpCommand(command, result.response);
          if (!next) break;
          command = next;
          result = await exchange(command, true);
        }
        if (result.response === null) return result.error;
      }
      return '';
    } finally {
      setBusy(false);
    }
  }, [exchange]);

  const reset = useCallback(async (cold: boolean) => {
    setBusy(true);
    try {
      const result = await post<PcscSession>('/reset', { cold });
      setBridge(prev => (prev ? { ...prev, session: result } : prev));
      setConnectError('');
    } catch (err) {
      setConnectError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }, []);

  captureRef.current = recordCapture;

  const startCapture = useCallback(async (): Promise<string> => {
    // Set first, so that the card is not connected again while it is being released.
    setCaptureMode(true);
    setCaptureError('');
    captureAttemptedRef.current = true;
    try {
      // The observed program must be free to take the card, exclusively if it wants.
      if (bridge?.session) await post('/disconnect', { disposition: 'leave' });
      const status = await post<PcscCaptureStatus>('/capture/start', {});
      // A bridge from before the USB capture answers any unknown request with a 200 text page.
      if (typeof status?.state !== 'string') throw new Error(OUTDATED_BRIDGE);
      setBridge(prev => (prev ? { ...prev, session: null, capture: status } : prev));
      return '';
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      setCaptureError(message);
      return message;
    }
  }, [bridge?.session]);

  const stopCapture = useCallback(async () => {
    // Back to the APDU console: comXplorer connects to the card again.
    setCaptureMode(false);
    setCaptureError('');
    const status = await post<PcscCaptureStatus>('/capture/stop', {}).catch(() => null);
    if (status) setBridge(prev => (prev ? { ...prev, capture: status } : prev));
  }, []);

  const bridgeOutdated = bridge !== null && (bridge.version ?? 0) < PCSC_BRIDGE_VERSION;

  // The capture starts by itself once a reader is selected and the bridge answers.
  useEffect(() => {
    if (bridgeStatus === 'unreachable') captureAttemptedRef.current = false;
    if (!selectedReader || !captureMode || bridgeStatus !== 'online' || bridgeOutdated || captureAttemptedRef.current) return;
    if (capture.state === 'running' || capture.state === 'starting') {
      captureAttemptedRef.current = true;
      return;
    }
    void startCapture();
  }, [selectedReader, captureMode, bridgeStatus, bridgeOutdated, capture.state, startCapture]);

  const clear = useCallback(() => setExchanges([]), []);

  const close = useCallback(() => {
    void post('/disconnect', { disposition: 'leave' }).catch(() => undefined);
    void post('/capture/stop', {}).catch(() => undefined);
    setSelectedReader('');
    setPickerOpen(false);
    setExchanges([]);
    setConnectError('');
    setCaptureMode(false);
    setCaptureError('');
    captureAttemptedRef.current = false;
    setBridge(prev => (prev ? { ...prev, session: null } : prev));
    failedRef.current = false;
  }, []);

  const items = useMemo<TraceItem[]>(() => {
    const out: TraceItem[] = [];
    for (const e of exchanges) {
      if (e.kind !== 'apdu' || e.error || !e.responseHex) continue;
      out.push({
        id: out.length,
        instructionName: e.instructionName,
        commandHex: e.commandHex,
        responseHex: e.responseHex,
        timestamp: e.timestamp,
        formattedTime: e.formattedTime,
      });
    }
    return out;
  }, [exchanges]);

  return {
    bridgeUrl: BRIDGE_URL,
    bridgeStatus,
    refusal,
    bridge,
    readers,
    pickerOpen,
    openPicker: useCallback(() => setPickerOpen(true), []),
    closePicker: useCallback(() => setPickerOpen(false), []),
    selectedReader,
    select,
    session,
    cardState,
    connectError,
    retryConnect,
    capture,
    captureMode,
    captureError,
    bridgeOutdated,
    startCapture,
    stopCapture,
    exchanges,
    items,
    busy,
    send,
    reset,
    clear,
    close,
    visible: selectedReader !== '',
  };
}
