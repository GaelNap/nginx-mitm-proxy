/**
 * React hook driving the SYSMOCOM live trace session: talks to the local
 * simtrace2 bridge (local-bridge/simtrace2-bridge.mjs), subscribes to its
 * SSE stream and turns the output into parsed live trace lines.
 */
import { useCallback, useEffect, useRef, useState } from 'react';
import { formatLiveTime, type LiveTraceLine } from './simtraceParser';
import { LiveLineAssembler } from './tpduReassembler';

export type LiveStatus = 'idle' | 'connecting' | 'streaming' | 'stopped' | 'exited' | 'error';

const BRIDGE_URL: string =
  (import.meta.env.VITE_SIMTRACE_BRIDGE_URL as string | undefined) ?? 'http://127.0.0.1:8732';

const MAX_LINES = 10000;

/** Lines are shown in batches, so the re-analysis of every tab is not run for each line. */
const FLUSH_DELAY_MS = 200;

/**
 * Fragments still waiting for their exchange to complete are shown after this
 * much silence: the sniffer prints an exchange within milliseconds, so a
 * pause this long means the rest of it is not coming.
 */
const FRAGMENT_IDLE_MS = 700;

export interface SimtraceLive {
  status: LiveStatus;
  error: string;
  lines: LiveTraceLine[];
  /** True whenever the live view should replace the file view. */
  visible: boolean;
  bridgeUrl: string;
  start: () => Promise<void>;
  stop: () => Promise<void>;
  toggle: () => void;
  clear: () => void;
  /** Stops the session, clears the lines and returns to the file view. */
  close: () => void;
}

export function useSimtraceLive(): SimtraceLive {
  const [status, setStatus] = useState<LiveStatus>('idle');
  const [error, setError] = useState('');
  const [lines, setLines] = useState<LiveTraceLine[]>([]);
  const esRef = useRef<EventSource | null>(null);
  const statusRef = useRef<LiveStatus>('idle');
  const idRef = useRef(0);
  // Flagged TPDU lines are put back together before they are shown.
  const assemblerRef = useRef<LiveLineAssembler | null>(null);
  if (assemblerRef.current === null) {
    assemblerRef.current = new LiveLineAssembler(() => idRef.current++);
  }
  // Incoming lines are buffered and flushed in batches so that the live
  // re-analysis (Session overview, TLS parser, exports) is not recomputed
  // on every single line.
  const pendingRef = useRef<LiveTraceLine[]>([]);
  const flushTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const idleTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const setStatusBoth = (s: LiveStatus) => {
    statusRef.current = s;
    setStatus(s);
  };

  const flushPending = useCallback(() => {
    flushTimerRef.current = null;
    if (pendingRef.current.length === 0) return;
    const batch = pendingRef.current;
    pendingRef.current = [];
    setLines(prev => {
      const next = [...prev, ...batch];
      return next.length > MAX_LINES ? next.slice(next.length - MAX_LINES) : next;
    });
  }, []);

  const scheduleFlush = useCallback(() => {
    if (flushTimerRef.current === null) {
      flushTimerRef.current = setTimeout(flushPending, FLUSH_DELAY_MS);
    }
  }, [flushPending]);

  /** Shows the fragments the assembler is still holding. */
  const flushFragments = useCallback(() => {
    idleTimerRef.current = null;
    const rows = assemblerRef.current!.flush();
    if (rows.length > 0) {
      pendingRef.current.push(...rows);
      scheduleFlush();
    }
  }, [scheduleFlush]);

  const clearTimers = useCallback(() => {
    if (flushTimerRef.current !== null) {
      clearTimeout(flushTimerRef.current);
      flushTimerRef.current = null;
    }
    if (idleTimerRef.current !== null) {
      clearTimeout(idleTimerRef.current);
      idleTimerRef.current = null;
    }
  }, []);

  const disconnect = useCallback(() => {
    esRef.current?.close();
    esRef.current = null;
    clearTimers();
    pendingRef.current.push(...assemblerRef.current!.flush());
    flushPending();
  }, [clearTimers, flushPending]);

  useEffect(() => () => clearTimers(), [clearTimers]);

  const start = useCallback(async () => {
    disconnect();
    setError('');
    setStatusBoth('connecting');

    try {
      const response = await fetch(`${BRIDGE_URL}/start`, { method: 'POST' });
      if (!response.ok) throw new Error(`bridge answered HTTP ${response.status}`);
    } catch {
      setStatusBoth('error');
      setError(
        `Cannot reach the SIMtrace bridge at ${BRIDGE_URL}. Start it on this machine with: node local-bridge/simtrace2-bridge.mjs (see local-bridge/README.md).`
      );
      return;
    }

    const es = new EventSource(`${BRIDGE_URL}/stream`);
    esRef.current = es;

    es.onopen = () => {
      if (statusRef.current === 'connecting') setStatusBoth('streaming');
    };

    es.addEventListener('line', event => {
      const raw = JSON.parse((event as MessageEvent).data) as string;
      const now = new Date();
      const rows = assemblerRef.current!.push(raw, formatLiveTime(now), now.getTime());
      if (rows.length > 0) {
        pendingRef.current.push(...rows);
        scheduleFlush();
      }
      // A fragment run that stops short is shown after a pause rather than
      // waiting for the next line, which may be a long time coming.
      if (idleTimerRef.current !== null) clearTimeout(idleTimerRef.current);
      idleTimerRef.current = assemblerRef.current!.pendingCount > 0 ? setTimeout(flushFragments, FRAGMENT_IDLE_MS) : null;
    });

    es.addEventListener('status', event => {
      const data = JSON.parse((event as MessageEvent).data) as { state: string; message?: string; code?: number | string };
      if (data.state === 'exited') {
        flushFragments();
        setStatusBoth('exited');
        setError(`simtrace2-napcom exited (code ${data.code ?? '?'}).`);
      } else if (data.state === 'error') {
        setStatusBoth('error');
        setError(data.message ?? 'Bridge reported an error.');
      } else if (data.state === 'started' && statusRef.current === 'connecting') {
        setStatusBoth('streaming');
      }
    });

    es.onerror = () => {
      if (statusRef.current === 'connecting') {
        setStatusBoth('error');
        setError(
          `Lost or failed connection to the SIMtrace bridge at ${BRIDGE_URL}. Is it running? Start it with: node local-bridge/simtrace2-bridge.mjs`
        );
        disconnect();
      }
      // While streaming, EventSource reconnects automatically.
    };
  }, [disconnect, flushFragments, scheduleFlush]);

  const stop = useCallback(async () => {
    disconnect();
    try {
      await fetch(`${BRIDGE_URL}/stop`, { method: 'POST' });
    } catch {
      // Bridge unreachable — nothing left to stop.
    }
    setStatusBoth('stopped');
  }, [disconnect]);

  const toggle = useCallback(() => {
    if (statusRef.current === 'connecting' || statusRef.current === 'streaming') {
      void stop();
    } else {
      void start();
    }
  }, [start, stop]);

  const clear = useCallback(() => {
    assemblerRef.current!.reset();
    pendingRef.current = [];
    setLines([]);
  }, []);

  const close = useCallback(() => {
    disconnect();
    void fetch(`${BRIDGE_URL}/stop`, { method: 'POST' }).catch(() => undefined);
    assemblerRef.current!.reset();
    pendingRef.current = [];
    setLines([]);
    setError('');
    setStatusBoth('idle');
  }, [disconnect]);

  return {
    status,
    error,
    lines,
    visible: status !== 'idle',
    bridgeUrl: BRIDGE_URL,
    start,
    stop,
    toggle,
    clear,
    close,
  };
}
