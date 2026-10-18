/**
 * Parser for the live output of simtrace2-napcom.exe, dedicated to the
 * SYSMOCOM live trace feature (intentionally independent from the XTI
 * parsing pipeline).
 *
 * Recognized line shapes:
 *   ATR: 3b 9f 96 ...
 *   PPS: ff 10 96 79
 *   TPDU: 00 a4 00 04 02 3f 00 61 2f
 *   TPDU (malformed): 00 a4 00 04 02       -> the sniffer gave up on this exchange
 *   TPDU (incomplete): 00 b0 00              -> the waiting time ran out mid-exchange
 *   anything else (e.g. "Fi/Di switched to 512/32") -> INFO
 *
 * The sniffer follows the ISO 7816-3 T=0 protocol byte by byte. Whenever a
 * byte does not fit (a lost procedure byte, a speed change it missed, a
 * status word it did not expect) it prints what it had gathered so far with
 * a "(malformed)" or "(incomplete)" flag and starts over on the next byte.
 * At device boot, while the terminal reads its files at full speed, this can
 * turn one exchange into a burst of 3 to 5 byte fragments. The fragments are
 * put back together by tpduReassembler.ts; this module only recognizes the
 * lines and splits the bytes of a complete exchange.
 */

export type LiveLineType = 'ATR' | 'PPS' | 'TPDU' | 'FRAGMENT' | 'INFO';

export interface LiveTraceLine {
  id: number;
  time: string;
  /** Arrival time in epoch milliseconds. */
  timestamp: number;
  type: LiveLineType;
  raw: string;
  instructionName: string;
  commandHex: string;
  responseHex: string;
  /** Error flags the sniffer printed for the line: "malformed", "incomplete", "checksum error". */
  flags: string[];
  /** Sniffer lines merged into this row: 1 for a line shown as is, more once fragments were reassembled. */
  fragmentCount: number;
  /** What was rebuilt, or why the bytes could not be — shown when the row is unfolded. */
  note?: string;
}

/** The bytes of a sniffer data line once its prefix and flags are read. */
export interface SnifferDataLine {
  kind: 'ATR' | 'PPS' | 'TPDU';
  flags: string[];
  /** Null when the line does not hold plain hex bytes. */
  bytes: number[] | null;
  /** The text after the colon, for lines whose bytes could not be read. */
  text: string;
}

/** ETSI TS 102 221 instruction bytes (dedicated copy for the live viewer). */
const LIVE_ETSI_INSTRUCTIONS: Record<number, string> = {
  0x04: 'DEACTIVATE FILE',
  0x10: 'TERMINAL PROFILE',
  0x12: 'FETCH',
  0x14: 'TERMINAL RESPONSE',
  0x20: 'VERIFY PIN',
  0x24: 'CHANGE PIN',
  0x26: 'DISABLE PIN',
  0x28: 'ENABLE PIN',
  0x2C: 'UNBLOCK PIN',
  0x32: 'INCREASE',
  0x44: 'ACTIVATE FILE',
  0x50: 'INITIALIZE UPDATE',
  0x70: 'MANAGE CHANNEL',
  0x73: 'MANAGE SECURE CHANNEL',
  0x75: 'TRANSACT DATA',
  0x76: 'SUSPEND UICC',
  0x78: 'GET IDENTITY',
  0x7A: 'EXCHANGE CAPABILITIES',
  0x82: 'EXTERNAL AUTHENTICATE',
  0x84: 'GET CHALLENGE',
  0x88: 'AUTHENTICATE',
  0x89: 'AUTHENTICATE',
  0xA2: 'SEARCH RECORD',
  0xA4: 'SELECT',
  0xAA: 'TERMINAL CAPABILITY',
  0xB0: 'READ BINARY',
  0xB2: 'READ RECORD',
  0xC0: 'GET RESPONSE',
  0xC2: 'ENVELOPE',
  0xCA: 'GET DATA',
  0xCB: 'RETRIEVE DATA',
  0xD6: 'UPDATE BINARY',
  0xD8: 'PUT KEY',
  0xDB: 'SET DATA',
  0xDC: 'UPDATE RECORD',
  0xE2: 'STORE DATA',
  0xE4: 'DELETE',
  0xE6: 'INSTALL',
  0xE8: 'LOAD',
  0xF2: 'STATUS',
};

/**
 * Instructions whose data field travels from the card to the terminal.
 * For those, the bytes between the 5-byte TPDU header and the status word
 * are response data; for all others they are command data.
 */
const CARD_TO_TERMINAL_INS = new Set([
  0xB0, // READ BINARY
  0xB2, // READ RECORD
  0xC0, // GET RESPONSE
  0xCA, // GET DATA
  0xCB, // RETRIEVE DATA
  0x12, // FETCH
  0xF2, // STATUS
  0x84, // GET CHALLENGE
  0x70, // MANAGE CHANNEL (open returns the channel number)
]);

const HEX_TOKEN_RE = /^[0-9a-fA-F]{2}$/;

/** "TPDU: ...", "TPDU (malformed): ...", "ATR (incomplete): ..." — prefix, optional flags, colon, bytes. */
const DATA_LINE_RE = /^(ATR|PPS|TPDU)\s*(?:\(([^)]*)\))?\s*:\s*(.*)$/i;

function tokensToBytes(tokens: string[]): number[] | null {
  const bytes: number[] = [];
  for (const t of tokens) {
    if (!HEX_TOKEN_RE.test(t)) return null;
    bytes.push(parseInt(t, 16));
  }
  return bytes;
}

export const toHex = (bytes: number[]) => bytes.map(b => b.toString(16).padStart(2, '0')).join('');

/** True for a status word's first byte: 6X or 9X. */
export const isSw1 = (b: number) => (b & 0xf0) === 0x60 || (b & 0xf0) === 0x90;

/** True when the byte can be the first byte of a T=0 header (CLA); FF is reserved for the PPS. */
export const isPlausibleCla = (b: number) => b !== 0xff;

export function liveInstructionName(ins: number): string {
  return LIVE_ETSI_INSTRUCTIONS[ins] ?? `INS 0x${ins.toString(16).toUpperCase().padStart(2, '0')}`;
}

/** True when the instruction's data flows from the card to the terminal. */
export function isCardToTerminal(ins: number): boolean {
  return CARD_TO_TERMINAL_INS.has(ins);
}

/**
 * Number of data bytes a T=0 exchange carries for a header: P3 bytes, except
 * that P3 = 00 means 256 bytes when the data comes from the card (Le) and no
 * data at all when it goes to the card (case 1 command).
 */
export function expectedDataLength(ins: number, p3: number): number {
  if (isCardToTerminal(ins)) return p3 === 0 ? 256 : p3;
  return p3;
}

/** Reads the prefix, flags and bytes of an ATR / PPS / TPDU line; null for any other line. */
export function parseSnifferDataLine(line: string): SnifferDataLine | null {
  const match = line.trim().match(DATA_LINE_RE);
  if (!match) return null;
  const kind = match[1].toUpperCase() as SnifferDataLine['kind'];
  const flags = (match[2] ?? '')
    .split(',')
    .map(f => f.trim().toLowerCase())
    .filter(Boolean);
  const text = match[3].trim();
  const bytes = text ? tokensToBytes(text.split(/\s+/).filter(Boolean)) : [];
  return { kind, flags, bytes, text };
}

/**
 * Splits a raw TPDU exchange (command header + data + response + SW, all in
 * one line) into terminal->card and card->terminal halves.
 */
export function splitTpdu(bytes: number[]): { instructionName: string; commandHex: string; responseHex: string } {
  if (bytes.length < 4) {
    return { instructionName: '—', commandHex: toHex(bytes), responseHex: '' };
  }
  const ins = bytes[1];
  const instructionName = liveInstructionName(ins);

  if (bytes.length < 5) {
    // Header-only fragment (CLA INS P1 P2).
    return { instructionName, commandHex: toHex(bytes), responseHex: '' };
  }

  const header = bytes.slice(0, 5);
  const p3 = bytes[4];
  const rest = bytes.slice(5);

  // Only the status word follows the header (case 1, or rejected command).
  if (rest.length === 2) {
    return { instructionName, commandHex: toHex(header), responseHex: toHex(rest) };
  }

  // The expected data plus the status word — P3 = 00 meaning 256 bytes for
  // data coming from the card (STATUS or READ BINARY with Le = 00).
  const dataLength = expectedDataLength(ins, p3);
  if (rest.length === dataLength + 2) {
    if (isCardToTerminal(ins)) {
      return { instructionName, commandHex: toHex(header), responseHex: toHex(rest) };
    }
    return {
      instructionName,
      commandHex: toHex([...header, ...rest.slice(0, dataLength)]),
      responseHex: toHex(rest.slice(dataLength)),
    };
  }

  // Unexpected layout: the line still ends on a status word, so the bytes are
  // split by the direction the instruction implies; otherwise everything stays
  // visible on the command side.
  if (rest.length > 2 && isSw1(rest[rest.length - 2])) {
    if (isCardToTerminal(ins)) {
      return { instructionName, commandHex: toHex(header), responseHex: toHex(rest) };
    }
    return {
      instructionName,
      commandHex: toHex([...header, ...rest.slice(0, rest.length - 2)]),
      responseHex: toHex(rest.slice(rest.length - 2)),
    };
  }
  return { instructionName, commandHex: toHex(bytes), responseHex: '' };
}

/**
 * Parses one sniffer line on its own. A TPDU line the sniffer flagged
 * (malformed, incomplete) becomes a FRAGMENT row: tpduReassembler.ts merges
 * consecutive fragments back into exchanges before they reach the viewer.
 */
export function parseLiveLine(rawLine: string, id: number, time: string, timestamp: number): LiveTraceLine {
  const line = rawLine.trim();
  const base = { id, time, timestamp, raw: line, flags: [] as string[], fragmentCount: 1 };

  const data = parseSnifferDataLine(line);
  if (!data) {
    return { ...base, type: 'INFO', instructionName: '—', commandHex: '', responseHex: '' };
  }

  if (data.kind === 'TPDU') {
    const hex = data.bytes ? toHex(data.bytes) : data.text.replace(/\s+/g, '');
    if (data.flags.length > 0 || !data.bytes) {
      const ins = data.bytes && data.bytes.length >= 2 ? liveInstructionName(data.bytes[1]) : '';
      return {
        ...base,
        type: 'FRAGMENT',
        flags: data.flags,
        instructionName: ins ? `${ins} — fragment` : 'TPDU fragment',
        commandHex: hex,
        responseHex: '',
        note: `The sniffer flagged this line as ${data.flags.join(', ') || 'unreadable'}: ${data.bytes?.length ?? 0} byte(s) that do not form a complete exchange.`,
      };
    }
    return { ...base, type: 'TPDU', ...splitTpdu(data.bytes) };
  }

  const hex = data.bytes ? toHex(data.bytes) : data.text.replace(/\s+/g, '');
  if (data.kind === 'ATR') {
    return { ...base, type: 'ATR', flags: data.flags, instructionName: 'Answer To Reset', commandHex: '', responseHex: hex };
  }
  return { ...base, type: 'PPS', flags: data.flags, instructionName: 'Protocol/Parameter Selection', commandHex: hex, responseHex: '' };
}

export function formatLiveTime(date: Date): string {
  const hh = String(date.getHours()).padStart(2, '0');
  const mm = String(date.getMinutes()).padStart(2, '0');
  const ss = String(date.getSeconds()).padStart(2, '0');
  const ms = String(date.getMilliseconds()).padStart(3, '0');
  return `${hh}:${mm}:${ss}.${ms}`;
}
