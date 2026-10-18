/**
 * Offline sessions (PLAN.md §4.4, "Load session…"): a session folder of the
 * bridge (listed by GET /sessions and read through GET /sessions/<stamp>/<file>),
 * or a folder / a flows.jsonl picked by hand, replayed without any bridge.
 * Records are re-numbered in file order.
 */
import { pairRecords, type Exchange, type FlowRecord } from '../utils/flowModel';
import type { DnsEvent } from './useProxyBridge';

export interface LoadedSession {
  /** "20261018-101500", or the picked file's name. */
  label: string;
  /** Where the exports go: the picked folder when there is one. */
  folder: FileSystemDirectoryHandle | null;
  flows: Exchange[];
  records: FlowRecord[];
  /** The first and last record times, for the strip under the tab bar. */
  firstAt: string;
  lastAt: string;
  dnsCount: number;
  apduCount: number;
  /** The queries of dns.jsonl, numbered in file order. */
  dns: DnsEvent[];
}

/** flows.jsonl text → records (a half-written last line or a foreign line is skipped). */
export function parseFlowsJsonl(text: string): FlowRecord[] {
  const records: FlowRecord[] = [];
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue;
    try {
      const r = JSON.parse(line) as FlowRecord;
      if (r && typeof r.flowId === 'string' && ['request', 'response', 'error'].includes(r.phase)) records.push(r);
    } catch {
      // not a record
    }
  }
  return records;
}

const countLines = (text: string | null) => (text ? text.split(/\r?\n/).filter(l => l.trim()).length : 0);

/** dns.jsonl text → events (file order gives the seq). */
export function parseDnsJsonl(text: string | null): DnsEvent[] {
  if (!text) return [];
  const out: DnsEvent[] = [];
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue;
    try {
      const e = JSON.parse(line) as Omit<DnsEvent, 'seq'>;
      if (e && typeof e.qname === 'string') out.push({ seq: out.length + 1, ...e });
    } catch {
      // not an event
    }
  }
  return out;
}

const clock = (seconds: number | undefined) => {
  if (!seconds) return '';
  const d = new Date(seconds * 1000);
  const p = (n: number, w = 2) => String(n).padStart(w, '0');
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${p(d.getMilliseconds(), 3)}`;
};

export function buildSession(label: string, flowsText: string, folder: FileSystemDirectoryHandle | null, dnsText: string | null = null, apduText: string | null = null): LoadedSession {
  const records = parseFlowsJsonl(flowsText);
  const flows = pairRecords(records);
  return {
    label,
    folder,
    flows,
    records,
    firstAt: clock(records[0]?.ts),
    lastAt: clock(records[records.length - 1]?.ts),
    dnsCount: countLines(dnsText),
    apduCount: countLines(apduText),
    dns: parseDnsJsonl(dnsText),
  };
}

async function readFileIn(dir: FileSystemDirectoryHandle, name: string): Promise<string | null> {
  try {
    const handle = await dir.getFileHandle(name);
    return await (await handle.getFile()).text();
  } catch {
    return null;
  }
}

/** Opens a session folder (showDirectoryPicker) or a .jsonl file; null when cancelled or unsupported. */
export async function pickSession(): Promise<LoadedSession | null> {
  if ('showDirectoryPicker' in window) {
    try {
      const dir = await (window as Window).showDirectoryPicker({ id: 'esipa-sessions', mode: 'readwrite' });
      const flows = await readFileIn(dir, 'flows.jsonl');
      if (flows === null) throw new Error(`${dir.name} holds no flows.jsonl`);
      return buildSession(dir.name, flows, dir, await readFileIn(dir, 'dns.jsonl'), await readFileIn(dir, 'apdus.jsonl'));
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') return null;
      throw err;
    }
  }
  return new Promise(resolve => {
    const input = document.createElement('input');
    input.type = 'file';
    input.accept = '.jsonl,application/json,text/plain';
    input.onchange = () => {
      const file = input.files?.[0];
      if (!file) return resolve(null);
      file.text().then(text => resolve(buildSession(file.name.replace(/\.jsonl$/, ''), text, null))).catch(() => resolve(null));
    };
    input.click();
  });
}
