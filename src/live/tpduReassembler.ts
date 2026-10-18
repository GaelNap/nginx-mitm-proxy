/**
 * Puts the TPDU fragments of a SYSMOCOM live trace back together.
 *
 * The sniffer prints every exchange it could follow as one "TPDU:" line. When
 * it loses track — a procedure byte it did not see, a speed change, a status
 * word where data was expected — it prints the bytes gathered so far as a
 * "TPDU (malformed):" or "TPDU (incomplete):" line and starts a new exchange
 * on the very next byte. A single long READ RECORD or GET RESPONSE then
 * shows up as a burst of 5-byte fragments, the following exchanges too until
 * the sniffer is back in step.
 *
 * This assembler collects consecutive fragments and walks their concatenated
 * bytes with the same T=0 rules the sniffer uses (5-byte header, P3 data
 * bytes, 2-byte status word). Every complete exchange found becomes a normal
 * TPDU row marked as rebuilt; bytes that form no exchange are kept together
 * in one FRAGMENT row instead of one row per fragment. Lines the sniffer
 * printed as complete are never touched.
 */
import {
  expectedDataLength,
  isPlausibleCla,
  isSw1,
  liveInstructionName,
  parseLiveLine,
  parseSnifferDataLine,
  splitTpdu,
  toHex,
  type LiveTraceLine,
} from './simtraceParser';

/** One flagged sniffer line waiting to be reassembled. */
export interface TpduFragment {
  bytes: number[];
  raw: string;
  time: string;
  timestamp: number;
  flags: string[];
}

/**
 * Status words that never precede response data — the card refused the
 * command outright (wrong length, file not found, conditions not satisfied…).
 * Response data can start with any other 6X / 9X byte (62 = FCP template,
 * 6F = FCI, 61 = application template in EF.DIR), so those are not listed.
 */
const NO_DATA_SW1 = new Set([0x6c, 0x6e, 0x6d, 0x6a, 0x69, 0x68, 0x67, 0x66, 0x65]);

export type T0Parse = { kind: 'complete'; end: number } | { kind: 'incomplete' } | { kind: 'invalid' };

/**
 * Reads one T=0 exchange starting at `start`: header, data, status word (the
 * procedure bytes are never in the sniffer output). `final` says no more
 * bytes will come, so an exchange that is only plausible is accepted then.
 */
export function parseT0Exchange(bytes: number[], start: number, final: boolean): T0Parse {
  const available = bytes.length - start;
  if (available < 5) return final ? { kind: 'invalid' } : { kind: 'incomplete' };

  const cla = bytes[start];
  const ins = bytes[start + 1];
  const p3 = bytes[start + 4];
  if (!isPlausibleCla(cla) || isSw1(ins)) return { kind: 'invalid' };

  const dataLength = expectedDataLength(ins, p3);
  const rest = available - 5;
  const sw1At = (offset: number) => isSw1(bytes[start + 5 + offset]);

  // P3 data bytes followed by a status word: the regular exchange.
  if (rest >= dataLength + 2 && sw1At(dataLength)) {
    return { kind: 'complete', end: start + 5 + dataLength + 2 };
  }

  // A status word right after the header: the card refused the command
  // (6C XX wrong length, 6A 82 file not found…) or a case 1 command. Data
  // may start with a 6X / 9X byte too, so this reading is only taken once the
  // P3 reading is ruled out, or when nothing else can follow.
  if (rest >= 2 && sw1At(0)) {
    const p3RuledOut = rest >= dataLength + 2;
    if (p3RuledOut || (final && (rest === 2 || NO_DATA_SW1.has(bytes[start + 5])))) {
      return { kind: 'complete', end: start + 7 };
    }
  }

  if (rest < dataLength + 2 && !final) return { kind: 'incomplete' };
  return { kind: 'invalid' };
}

const concat = (fragments: TpduFragment[]) => fragments.flatMap(f => f.bytes);

const uniqueFlags = (fragments: TpduFragment[]) => [...new Set(fragments.flatMap(f => f.flags))];

/**
 * Takes the first `count` bytes off the fragments. A fragment cut in the
 * middle leaves its tail behind as a fragment of its own (same line, time).
 */
function takeBytes(fragments: TpduFragment[], count: number): { taken: TpduFragment[]; rest: TpduFragment[] } {
  const taken: TpduFragment[] = [];
  let remaining = count;
  let i = 0;
  for (; i < fragments.length && remaining > 0; i++) {
    const f = fragments[i];
    if (f.bytes.length <= remaining) {
      taken.push(f);
      remaining -= f.bytes.length;
    } else {
      taken.push({ ...f, bytes: f.bytes.slice(0, remaining) });
      return { taken, rest: [{ ...f, bytes: f.bytes.slice(remaining) }, ...fragments.slice(i + 1)] };
    }
  }
  return { taken, rest: fragments.slice(i) };
}

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'}`;

/**
 * Feeds the sniffer lines one by one and returns the rows to display. Rows
 * come out in trace order: rebuilt exchanges and leftover fragments first,
 * then the line that ended the fragment run.
 */
export class LiveLineAssembler {
  /** Fragments that may still grow into an exchange. */
  private pending: TpduFragment[] = [];
  /** Fragments that cannot start an exchange, kept for one combined row. */
  private junk: TpduFragment[] = [];

  constructor(private readonly nextId: () => number) {}

  get pendingCount(): number {
    return this.pending.length + this.junk.length;
  }

  reset(): void {
    this.pending = [];
    this.junk = [];
  }

  push(raw: string, time: string, timestamp: number): LiveTraceLine[] {
    const data = parseSnifferDataLine(raw);
    if (data && data.kind === 'TPDU' && (data.flags.length > 0 || !data.bytes)) {
      if (!data.bytes) {
        // Not hex at all: shown as its own fragment row, on its own.
        return [...this.flush(), parseLiveLine(raw, this.nextId(), time, timestamp)];
      }
      this.pending.push({ bytes: data.bytes, raw: raw.trim(), time, timestamp, flags: data.flags });
      return this.drain(false);
    }
    // Anything else — a complete TPDU, an ATR, a PPS, an info line — closes
    // the fragment run: what the sniffer restarted on cannot continue it.
    return [...this.flush(), parseLiveLine(raw, this.nextId(), time, timestamp)];
  }

  /** Emits whatever is still pending: the stream paused, stopped, or moved on. */
  flush(): LiveTraceLine[] {
    return this.drain(true);
  }

  private drain(final: boolean): LiveTraceLine[] {
    const out: LiveTraceLine[] = [];
    while (this.pending.length > 0) {
      const bytes = concat(this.pending);
      const parsed = parseT0Exchange(bytes, 0, final);
      if (parsed.kind === 'incomplete') break;
      if (parsed.kind === 'invalid') {
        // The first fragment cannot start an exchange: the sniffer restarted
        // on the next one, so that is where the next attempt starts too.
        this.junk.push(this.pending.shift()!);
        continue;
      }
      if (this.junk.length > 0) {
        out.push(this.fragmentRow(this.junk));
        this.junk = [];
      }
      const { taken, rest } = takeBytes(this.pending, parsed.end);
      out.push(this.exchangeRow(taken));
      this.pending = rest;
    }
    if (final && this.junk.length > 0) {
      out.push(this.fragmentRow(this.junk));
      this.junk = [];
    }
    return out;
  }

  private exchangeRow(fragments: TpduFragment[]): LiveTraceLine {
    const bytes = concat(fragments);
    const first = fragments[0];
    const flags = uniqueFlags(fragments);
    return {
      id: this.nextId(),
      time: first.time,
      timestamp: first.timestamp,
      type: 'TPDU',
      raw: fragments.map(f => f.raw).join('\n'),
      ...splitTpdu(bytes),
      flags,
      fragmentCount: fragments.length,
      note: `Rebuilt from ${plural(fragments.length, 'sniffer line')} flagged ${flags.join(', ') || 'malformed'}: ${plural(bytes.length, 'byte')} forming one complete T=0 exchange (header, data, status word).`,
    };
  }

  private fragmentRow(fragments: TpduFragment[]): LiveTraceLine {
    const bytes = concat(fragments);
    const first = fragments[0];
    const flags = uniqueFlags(fragments);
    // Named after the instruction when the bytes start like a header (CLA, INS).
    const header = bytes.length >= 2 && isPlausibleCla(bytes[0]) && !isSw1(bytes[1]) ? liveInstructionName(bytes[1]) : '';
    return {
      id: this.nextId(),
      time: first.time,
      timestamp: first.timestamp,
      type: 'FRAGMENT',
      raw: fragments.map(f => f.raw).join('\n'),
      instructionName: header ? `${header} — ${plural(fragments.length, 'fragment')}` : `TPDU ${plural(fragments.length, 'fragment')}`,
      // One group of bytes per sniffer line, so the boundaries stay visible.
      commandHex: fragments.map(f => toHex(f.bytes)).join(' | '),
      responseHex: '',
      flags,
      fragmentCount: fragments.length,
      note: `${plural(bytes.length, 'byte')} from ${plural(fragments.length, 'sniffer line')} flagged ${flags.join(', ') || 'malformed'}; they do not add up to a complete T=0 exchange, so bytes were lost by the sniffer. The groups show where each line ended.`,
    };
  }
}
