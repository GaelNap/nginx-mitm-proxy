/**
 * ctlv-codec.mjs — COMPREHENSION-TLV builder and parser for the terminal emulator (PLAN.md §4.7, Appendix A.6),
 * written from ETSI TS 102 223 V18.3.0 / TS 101 220 and checked against card-trace's `ctlv.ts` on its real traces
 * (ctlv-codec.test.mjs re-encodes every proactive command, terminal response and envelope of the LE910 trace byte
 * for byte). Zero dependencies; bytes are plain arrays of numbers, hex is upper-case without spaces.
 *
 * Tag bytes are given as they go on the wire: `0x81` is Command details with CR, `0x40` the DNS server address
 * without CR (§4.7: Min = N objects carry CR = 0, as the LE910 does). The builders take an optional tag byte so that
 * the emulator can mirror a card's choice when it echoes an object.
 */

// ---- bytes and hex ------------------------------------------------------------------------------------------------

export const hexOf = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0').toUpperCase()).join('');
export function bytesOf(hex) {
  const clean = String(hex).replace(/[^0-9A-Fa-f]/g, '');
  if (clean.length % 2) throw new Error(`odd hex length: ${hex}`);
  const out = new Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
  return out;
}
export const spaced = (bytes) => hexOf(bytes).replace(/(..)(?=.)/g, '$1 ');

/** BER length: one byte below 128, `81 xx` to 255, `82 xx xx` beyond. */
export function encodeLength(n) {
  if (n < 0x80) return [n];
  if (n <= 0xff) return [0x81, n];
  if (n <= 0xffff) return [0x82, n >> 8, n & 0xff];
  throw new Error(`length ${n} too large`);
}
export function decodeLength(bytes, pos) {
  const first = bytes[pos];
  if (first === undefined) return null;
  if (first < 0x80) return { length: first, size: 1 };
  if (first === 0x81) return bytes.length > pos + 1 ? { length: bytes[pos + 1], size: 2 } : null;
  if (first === 0x82) return bytes.length > pos + 2 ? { length: (bytes[pos + 1] << 8) | bytes[pos + 2], size: 3 } : null;
  return null;
}

/** One TLV: tag byte as given (CR bit included), BER length, value. */
export const tlv = (tag, value) => [tag, ...encodeLength(value.length), ...value];

// ---- names --------------------------------------------------------------------------------------------------------

export const TAG = {
  commandDetails: 0x01, deviceIdentities: 0x02, result: 0x03, duration: 0x04, alphaIdentifier: 0x05, textString: 0x0d,
  fileList: 0x12, locationInformation: 0x13, imei: 0x14, eventList: 0x19, locationStatus: 0x1b, timerIdentifier: 0x24,
  timerValue: 0x25, dateTime: 0x26, language: 0x2d, bearerDescription: 0x35, channelData: 0x36, channelDataLength: 0x37,
  channelStatus: 0x38, bufferSize: 0x39, transportLevel: 0x3c, otherAddress: 0x3e, accessTechnology: 0x3f,
  dnsServerAddress: 0x40, networkAccessName: 0x47, imeisv: 0x62,
};

export const TAG_NAMES = {
  0x01: 'Command Details', 0x02: 'Device Identities', 0x03: 'Result', 0x04: 'Duration', 0x05: 'Alpha Identifier', 0x0d: 'Text String',
  0x12: 'File List', 0x13: 'Location Information', 0x14: 'IMEI', 0x19: 'Event List', 0x1b: 'Location Status', 0x24: 'Timer Identifier',
  0x25: 'Timer Value', 0x26: 'Date-Time and Time Zone', 0x2d: 'Language', 0x35: 'Bearer Description', 0x36: 'Channel Data',
  0x37: 'Channel Data Length', 0x38: 'Channel Status', 0x39: 'Buffer Size', 0x3c: 'UICC/Terminal Interface Transport Level',
  0x3e: 'Other Address', 0x3f: 'Access Technology', 0x40: 'DNS server address', 0x47: 'Network Access Name', 0x62: 'IMEISV',
};

export const COMMAND_NAMES = {
  0x01: 'REFRESH', 0x02: 'MORE TIME', 0x03: 'POLL INTERVAL', 0x04: 'POLLING OFF', 0x05: 'SET UP EVENT LIST', 0x10: 'SET UP CALL',
  0x11: 'SEND SS', 0x12: 'SEND USSD', 0x13: 'SEND SHORT MESSAGE', 0x14: 'SEND DTMF', 0x15: 'LAUNCH BROWSER', 0x20: 'PLAY TONE',
  0x21: 'DISPLAY TEXT', 0x22: 'GET INKEY', 0x23: 'GET INPUT', 0x24: 'SELECT ITEM', 0x25: 'SET UP MENU', 0x26: 'PROVIDE LOCAL INFORMATION',
  0x27: 'TIMER MANAGEMENT', 0x28: 'SET UP IDLE MODE TEXT', 0x35: 'LANGUAGE NOTIFICATION', 0x40: 'OPEN CHANNEL', 0x41: 'CLOSE CHANNEL',
  0x42: 'RECEIVE DATA', 0x43: 'SEND DATA', 0x44: 'GET CHANNEL STATUS', 0x47: 'DECLARE SERVICE', 0x73: 'ACTIVATE', 0x81: 'End of proactive session',
};
export const commandName = (type) => COMMAND_NAMES[type] ?? `command 0x${type.toString(16).padStart(2, '0').toUpperCase()}`;

/** TS 102 223 §8.6 — the names of the REFRESH modes. */
export const REFRESH_MODES = {
  0x00: 'NAA Initialization and Full File Change Notification', 0x01: 'File Change Notification', 0x02: 'NAA Initialization and File Change Notification',
  0x03: 'NAA Initialization', 0x04: 'UICC Reset', 0x05: 'NAA Application Reset', 0x06: 'NAA Session Reset', 0x07: 'Steering of Roaming',
  0x08: 'Steering of Roaming for I-WLAN', 0x09: 'eUICC Profile State Change', 0x0a: 'Application Update',
};

export const EVENT_NAMES = { 0x00: 'MT call', 0x01: 'Call connected', 0x02: 'Call disconnected', 0x03: 'Location status', 0x04: 'User activity', 0x05: 'Idle screen available', 0x07: 'Language selection', 0x09: 'Data available', 0x0a: 'Channel status', 0x0b: 'Access technology change', 0x0f: 'Network search mode change', 0x11: 'Network rejection' };

/** The names the APDU plane shows for the emulator's own commands (card-trace's `getEtsiInstructionName` agrees). */
export function apduInstructionName(bytes) {
  const ins = bytes[1];
  if (bytes[0] === 0x80 || bytes[0] === 0x00 || bytes[0] === 0x81) {
    if (ins === 0x10) return 'TERMINAL PROFILE';
    if (ins === 0x12) return 'FETCH';
    if (ins === 0x14) return 'TERMINAL RESPONSE';
    if (ins === 0xc2) return 'ENVELOPE';
    if (ins === 0xf2) return 'STATUS';
    if (ins === 0xc0) return 'GET RESPONSE';
    if (ins === 0xa4) return 'SELECT';
    if (ins === 0x70) return 'MANAGE CHANNEL';
  }
  return `INS ${hexOf([ins])}`;
}

// ---- parsing ------------------------------------------------------------------------------------------------------

/** Parses a run of COMPREHENSION-TLVs: [{ tag, base, cr, value, raw }]; stops at padding (00 / FF). */
export function parseTlvs(bytes, start = 0, end = bytes.length) {
  const out = [];
  let pos = start;
  while (pos < end) {
    const tag = bytes[pos];
    if (tag === 0x00 || tag === 0xff) break;
    const len = decodeLength(bytes, pos + 1);
    if (!len) throw new Error(`bad length at ${pos}`);
    const vStart = pos + 1 + len.size;
    const vEnd = vStart + len.length;
    if (vEnd > end) throw new Error(`TLV ${hexOf([tag])} runs past the end (${len.length} byte(s) declared, ${end - vStart} present)`);
    out.push({ tag, base: tag & 0x7f, cr: (tag & 0x80) !== 0, value: bytes.slice(vStart, vEnd), raw: bytes.slice(pos, vEnd) });
    pos = vEnd;
  }
  return out;
}

/** The inverse of parseTlvs: the same bytes when the lengths were canonical. */
export const encodeTlvs = (tlvs) => tlvs.flatMap((t) => tlv(t.tag, t.value));

/** A BER-TLV wrapper (D0 proactive command, D6 event download, D7 timer expiration): { tag, length, tlvs }. */
export function parseBer(bytes) {
  const tag = bytes[0];
  const len = decodeLength(bytes, 1);
  if (!len) throw new Error('bad BER length');
  const start = 1 + len.size;
  return { tag, length: len.length, tlvs: parseTlvs(bytes, start, start + len.length), trailer: bytes.slice(start + len.length) };
}

const find = (tlvs, base) => tlvs.find((t) => t.base === base);
const findAll = (tlvs, base) => tlvs.filter((t) => t.base === base);

/**
 * A proactive command (the FETCH response without its SW): { type, name, number, qualifier, details (raw TLV), source,
 * destination, tlvs, get(base), all(base) }.
 */
export function parseProactiveCommand(bytes) {
  if (bytes[0] !== 0xd0) throw new Error(`not a proactive command (tag ${hexOf([bytes[0]])})`);
  const ber = parseBer(bytes);
  const details = find(ber.tlvs, TAG.commandDetails);
  if (!details || details.value.length < 3) throw new Error('no Command details');
  const device = find(ber.tlvs, TAG.deviceIdentities);
  return {
    type: details.value[1],
    name: commandName(details.value[1]),
    number: details.value[0],
    qualifier: details.value[2],
    details: details.raw,
    source: device?.value[0] ?? 0x81,
    destination: device?.value[1] ?? 0x82,
    tlvs: ber.tlvs,
    get: (base) => find(ber.tlvs, base),
    all: (base) => findAll(ber.tlvs, base),
  };
}

export const ipv4Of = (bytes) => Array.from(bytes).join('.');
export function ipv4Bytes(ip) {
  const parts = String(ip).split('.').map(Number);
  if (parts.length !== 4 || parts.some((p) => !Number.isInteger(p) || p < 0 || p > 255)) throw new Error(`not an IPv4 address: ${ip}`);
  return parts;
}

/** An address object (Other address 3E / DNS server address 40): { type: 'ipv4' | 'ipv6' | 'dynamic', address }. */
export function decodeAddress(value) {
  if (!value.length) return { type: 'dynamic', address: '' };
  if (value[0] === 0x21 && value.length === 5) return { type: 'ipv4', address: ipv4Of(value.slice(1)) };
  if (value[0] === 0x57 && value.length === 17) return { type: 'ipv6', address: Array.from({ length: 8 }, (_, i) => ((value[1 + 2 * i] << 8) | value[2 + 2 * i]).toString(16)).join(':') };
  return { type: 'unknown', address: hexOf(value) };
}

export const TRANSPORT_NAMES = { 0x01: 'udp', 0x02: 'tcp', 0x03: 'tcp-server', 0x04: 'udp-local', 0x05: 'tcp-local', 0x06: 'direct' };

/** OPEN CHANNEL (§6.4.27): the facts the emulator acts on. */
export function decodeOpenChannel(cmd) {
  const q = cmd.qualifier;
  const bearer = cmd.get(TAG.bearerDescription);
  const buffer = cmd.get(TAG.bufferSize);
  const transport = cmd.get(TAG.transportLevel);
  const addresses = cmd.all(TAG.otherAddress);
  const apn = cmd.get(TAG.networkAccessName);
  // With a transport level the Other address that follows it is the destination; one before it is the local address.
  let local = null;
  let destination = null;
  for (const a of addresses) {
    const d = decodeAddress(a.value);
    const idx = cmd.tlvs.indexOf(a);
    if (transport && idx > cmd.tlvs.indexOf(transport)) destination = d;
    else local = d;
  }
  return {
    qualifier: q,
    immediate: (q & 0x01) !== 0,
    autoReconnect: (q & 0x02) !== 0,
    background: (q & 0x04) !== 0,
    dnsRequested: (q & 0x08) !== 0,
    bearerType: bearer?.value[0] ?? null,
    bearerBytes: bearer?.value ?? [],
    bufferSize: buffer ? (buffer.value[0] << 8) | buffer.value[1] : null,
    transport: transport ? { protocol: TRANSPORT_NAMES[transport.value[0]] ?? `0x${hexOf([transport.value[0]])}`, code: transport.value[0], port: (transport.value[1] << 8) | transport.value[2] } : null,
    destination,
    local,
    apn: apn ? decodeApn(apn.value) : null,
  };
}

/** A label-encoded APN ("eim.example" from 03 65 69 6D 07 …). */
export const decodeApn = (value) => {
  const labels = [];
  let i = 0;
  while (i < value.length) { const n = value[i]; labels.push(String.fromCharCode(...value.slice(i + 1, i + 1 + n))); i += 1 + n; }
  return labels.join('.');
};

export const channelOf = (cmd) => (cmd.destination >= 0x21 && cmd.destination <= 0x27 ? cmd.destination - 0x20 : null);

export function decodeSendData(cmd) {
  const data = cmd.get(TAG.channelData);
  return { channel: channelOf(cmd), immediate: (cmd.qualifier & 0x01) !== 0, data: data?.value ?? [] };
}
export function decodeReceiveData(cmd) {
  const len = cmd.get(TAG.channelDataLength);
  return { channel: channelOf(cmd), length: len?.value[0] ?? 0 };
}
export function decodeTimerManagement(cmd) {
  const id = cmd.get(TAG.timerIdentifier);
  const value = cmd.get(TAG.timerValue);
  const action = cmd.qualifier & 0x03;   // 00 start, 01 deactivate, 10 get current value
  return { action: action === 0 ? 'start' : action === 1 ? 'deactivate' : 'get', timerId: id?.value[0] ?? 0, seconds: value ? timerSeconds(value.value) : null };
}
export const decodePollInterval = (cmd) => { const d = cmd.get(TAG.duration); return d ? durationSeconds(d.value) : null; };
export const decodeSetUpEventList = (cmd) => Array.from(cmd.get(TAG.eventList)?.value ?? []);
export const decodeRefresh = (cmd) => ({ mode: cmd.qualifier, name: REFRESH_MODES[cmd.qualifier] ?? `mode 0x${hexOf([cmd.qualifier])}`, files: cmd.get(TAG.fileList)?.value ?? [] });
/** PLI qualifier (§8.6): 00 location, 01 IMEI, 03 date-time, 04 language, 06 access technology, 08 IMEISV, … */
export const PLI_KINDS = { 0x00: 'location information', 0x01: 'IMEI', 0x02: 'network measurement results', 0x03: 'date, time and time zone', 0x04: 'language', 0x05: 'timing advance', 0x06: 'access technology', 0x07: 'ESN', 0x08: 'IMEISV', 0x09: 'search mode', 0x0a: 'charge state of the battery', 0x0b: 'MEID', 0x0d: 'broadcast network information', 0x0e: 'multiple access technologies', 0x0f: 'location information for multiple access technologies', 0x10: 'network measurement results for multiple access technologies' };

/** Channel status (3 bytes of a B8 object for a packet data channel). */
export function decodeChannelStatus(value) {
  return { channel: value[0] & 0x07, established: (value[0] & 0x80) !== 0, info: value[1], text: value[1] === 0x05 ? 'link dropped' : value[1] === 0x00 ? 'no further info' : `info 0x${hexOf([value[1]])}` };
}

// ---- BCD helpers --------------------------------------------------------------------------------------------------

const swappedBcd = (n) => ((n % 10) << 4) | Math.floor(n / 10);
const fromSwappedBcd = (b) => (b & 0x0f) * 10 + (b >> 4);
export const timerSeconds = (v) => fromSwappedBcd(v[0]) * 3600 + fromSwappedBcd(v[1]) * 60 + fromSwappedBcd(v[2]);
export function durationSeconds(v) {
  const unit = v[0]; const n = v[1];
  return unit === 0x00 ? n * 60 : unit === 0x01 ? n : unit === 0x02 ? n / 10 : n;
}

// ---- builders (TS 102 223 §8; tag bytes carry the CR policy of §4.7) ------------------------------------------------

export const deviceIdentities = (source, destination, tag = 0x82) => tlv(tag, [source, destination]);
export const result = (general, additional = [], tag = 0x83) => tlv(tag, [general, ...additional]);
export const DEVICE = { keypad: 0x01, display: 0x02, earpiece: 0x03, uicc: 0x81, terminal: 0x82, network: 0x83, channel: (n) => 0x20 + n };
export const RESULT = { ok: 0x00, partial: 0x01, missingInfo: 0x02, okWithModification: 0x07, beyondCapabilities: 0x30, typeNotUnderstood: 0x31, dataNotUnderstood: 0x32, numberNotKnown: 0x33, bearerError: 0x3a, meUnable: 0x20, meBusy: 0x21 };
/** Additional information for 3A (bearer independent protocol error, §8.12.11). */
export const BIP_ERROR = { noInfo: 0x00, noChannel: 0x01, channelClosed: 0x02, channelIdNotValid: 0x03, bufferTooSmall: 0x04, securityError: 0x05, transportNotAvailable: 0x06, remoteNotReachable: 0x07, serviceError: 0x08, serviceIdUnknown: 0x09, portNotAvailable: 0x10, launchFailed: 0x11, appLaunchFailed: 0x12 };

/** Channel status for a packet data channel: byte 1 = id (bits 1-3) + link established (bit 8), byte 2 = 00 / 05 link dropped. */
export const channelStatus = (channel, established, info = 0x00, tag = 0xb8) => tlv(tag, [(channel & 0x07) | (established ? 0x80 : 0), info]);
export const bufferSize = (n, tag = 0x39) => tlv(tag, [n >> 8, n & 0xff]);
export const bearerDescription = (bytes, tag = 0x35) => tlv(tag, Array.from(bytes));
export const dnsServerAddress = (ip, tag = 0x40) => tlv(tag, [0x21, ...ipv4Bytes(ip)]);
export const otherAddress = (ip, tag = 0x3e) => tlv(tag, ip ? [0x21, ...ipv4Bytes(ip)] : []);
export const channelData = (bytes, tag = 0x36) => tlv(tag, Array.from(bytes));
export const channelDataLength = (n, tag = 0xb7) => tlv(tag, [Math.min(n, 0xff)]);
export const duration = (unit, value, tag = 0x84) => tlv(tag, [unit, value]);
export const eventList = (events, tag = 0x99) => tlv(tag, events);
export const locationStatus = (status, tag = 0x9b) => tlv(tag, [status]);
export const LOCATION_STATUS = { normal: 0x00, limited: 0x01, 'no-service': 0x02 };
export const timerIdentifier = (id, tag = 0xa4) => tlv(tag, [id]);
export const timerValue = (seconds, tag = 0xa5) => tlv(tag, [swappedBcd(Math.floor(seconds / 3600) % 100), swappedBcd(Math.floor(seconds / 60) % 60), swappedBcd(seconds % 60)]);
export const accessTechnology = (at, tag = 0xbf) => tlv(tag, [at]);
export const language = (code, tag = 0xad) => tlv(tag, Array.from(code.slice(0, 2), (c) => c.charCodeAt(0)));
export const transportLevel = (protocol, port, tag = 0xbc) => tlv(tag, [protocol, port >> 8, port & 0xff]);

/** MCC/MNC as TS 24.008 §10.5.1.3: "001" / "01" → 00 F1 10; a 3-digit MNC fills the F nibble. */
export function plmnBytes(mcc, mnc) {
  const m = String(mcc).padStart(3, '0');
  const n = String(mnc).length === 3 ? String(mnc) : `${mnc}F`;
  const d = (c) => (c === 'F' ? 0xf : Number(c));
  return [(d(m[1]) << 4) | d(m[0]), (d(n[2]) << 4) | d(m[2]), (d(n[1]) << 4) | d(n[0])];
}
export function decodePlmn(b) {
  const mcc = `${b[0] & 0xf}${b[0] >> 4}${b[1] & 0xf}`;
  const third = b[1] >> 4;
  const mnc = `${b[2] & 0xf}${b[2] >> 4}${third === 0xf ? '' : third}`;
  return { mcc, mnc };
}

/**
 * Location Information (§8.19): 9-byte E-UTRAN form (TAC + 4-byte ECI) and UTRAN (C-id + RNC-id in the last 4 bytes),
 * 7-byte GERAN form (LAC + 2-byte Cell Identity) when accessTechnology is 00.
 */
export function locationInformation({ mcc, mnc, tac, cellId, accessTechnology: at = 0x08 }, tag = 0x93) {
  const plmn = plmnBytes(mcc, mnc);
  const lac = bytesOf(String(tac).padStart(4, '0'));
  const cell = bytesOf(String(cellId).padStart(at === 0x00 ? 4 : 8, '0'));
  return tlv(tag, [...plmn, ...lac, ...(at === 0x00 ? cell.slice(-2) : cell.slice(-4))]);
}
export function decodeLocationInformation(v) {
  const { mcc, mnc } = decodePlmn(v);
  return { mcc, mnc, tac: hexOf(v.slice(3, 5)), cellId: hexOf(v.slice(5)), form: v.length === 7 ? 'GERAN (7 bytes)' : v.length === 9 ? 'E-UTRAN / UTRAN (9 bytes)' : `${v.length} bytes` };
}

/** IMEI as TS 24.008 §10.5.1.4: digit 1 with the odd/even bit and the type of identity (010 = IMEI) in the first octet, then swapped pairs. */
export function imei(digits, tag = 0x94) {
  const d = String(digits).replace(/\D/g, '');
  if (d.length !== 15) throw new Error(`IMEI must have 15 digits (got ${d.length})`);
  const out = [(Number(d[0]) << 4) | 0x0a];
  for (let i = 1; i < 15; i += 2) out.push((Number(d[i + 1]) << 4) | Number(d[i]));
  return tlv(tag, out);
}
/** IMEISV (16 digits, type of identity 011, even) as §10.5.1.4; tag 62. */
export function imeisv(digits, tag = 0xe2) {
  const d = String(digits).replace(/\D/g, '').padEnd(16, '0').slice(0, 16);
  const out = [(Number(d[0]) << 4) | 0x03];
  for (let i = 1; i < 15; i += 2) out.push((Number(d[i + 1]) << 4) | Number(d[i]));
  out.push(0xf0 | Number(d[15]));
  return tlv(tag, out);
}

/** Date-Time and Time Zone (§8.52, TS 23.040 coding): yy mm dd hh mm ss tz, swapped BCD; tz in quarter hours, sign in bit 3 of the first nibble. */
export function dateTime(date = new Date(), tag = 0xa6) {
  const tzMin = -date.getTimezoneOffset();
  const q = Math.round(Math.abs(tzMin) / 15);
  let tz = swappedBcd(q);
  if (tzMin < 0) tz |= 0x08;
  return tlv(tag, [swappedBcd(date.getFullYear() % 100), swappedBcd(date.getMonth() + 1), swappedBcd(date.getDate()), swappedBcd(date.getHours()), swappedBcd(date.getMinutes()), swappedBcd(date.getSeconds()), tz]);
}

// ---- APDUs ---------------------------------------------------------------------------------------------------------

export const terminalProfileApdu = (profile) => [0x80, 0x10, 0x00, 0x00, profile.length, ...profile];
export const fetchApdu = (length) => [0x80, 0x12, 0x00, 0x00, length];
export const statusApdu = (le = 0x00) => [0x80, 0xf2, 0x00, 0x00, le];
export const getResponseApdu = (le) => [0x00, 0xc0, 0x00, 0x00, le];
/** The proprietary polling kick seen in the LE910 trace (§4.7 (d)): CLA 81. */
export const FORCE_POLLING_APDU = [0x81, 0x00, 0x00, 0x00, 0x03, 0x40, 0x01, 0x01];

/** TERMINAL RESPONSE: the echoed Command details, Device identities terminal → UICC, the Result, then the extras. */
export function terminalResponse(commandDetailsRaw, resultBytes, extras = [], device = deviceIdentities(DEVICE.terminal, DEVICE.uicc)) {
  const body = [...commandDetailsRaw, ...device, ...resultBytes, ...extras.flat()];
  if (body.length > 0xff) throw new Error(`TERMINAL RESPONSE body of ${body.length} bytes does not fit Lc`);
  return [0x80, 0x14, 0x00, 0x00, body.length, ...body];
}

/** ENVELOPE with a BER-TLV body (D6 event download, D7 timer expiration). */
export function envelope(berTag, tlvs) {
  const inner = tlvs.flat();
  const body = [berTag, ...encodeLength(inner.length), ...inner];
  if (body.length > 0xff) throw new Error(`ENVELOPE of ${body.length} bytes does not fit Lc`);
  return [0x80, 0xc2, 0x00, 0x00, body.length, ...body];
}
export const eventDownload = (event, extras = [], device = deviceIdentities(DEVICE.terminal, DEVICE.uicc)) => envelope(0xd6, [eventList([event]), device, ...extras]);
export const dataAvailableEnvelope = (channel, waiting, status = 0x00) => eventDownload(0x09, [channelStatus(channel, true, status), channelDataLength(waiting)]);
export const channelStatusEnvelope = (channel, established, info) => eventDownload(0x0a, [channelStatus(channel, established, info)]);
export const locationStatusEnvelope = (status, location) => eventDownload(0x03, [locationStatus(status), location]);
/** Timer expiration (§7.5): the LE910 sends the three objects with CR = 0 (`02 … 24 … 25 …`); the emulator does the same. */
export const timerExpirationEnvelope = (timerId, seconds, cr = false) => envelope(0xd7, [deviceIdentities(DEVICE.terminal, DEVICE.uicc, cr ? 0x82 : 0x02), timerIdentifier(timerId, cr ? 0xa4 : 0x24), timerValue(seconds, cr ? 0xa5 : 0x25)]);

/** The §4.7 answer to a qualifier-09 OPEN CHANNEL: channel status, bearer echoed, buffer size, one DNS object per server (CR = 0). */
export function dnsTerminalResponse(cmd, { channel = 1, dns = [], bufferSize: buf = 1400, bearer = null, dnsTag = 0x40 }) {
  return terminalResponse(cmd.details, result(RESULT.ok), [
    channelStatus(channel, true),
    bearerDescription(bearer ?? (cmd.get(TAG.bearerDescription)?.value ?? [0x03])),
    bufferSize(buf),
    ...dns.map((ip) => dnsServerAddress(ip, dnsTag)),
  ]);
}

/** Splits a status word off a response: { data, sw, sw1, sw2 }. */
export function splitResponse(bytes) {
  if (bytes.length < 2) return { data: [], sw: hexOf(bytes), sw1: 0, sw2: 0 };
  return { data: bytes.slice(0, -2), sw: hexOf(bytes.slice(-2)), sw1: bytes[bytes.length - 2], sw2: bytes[bytes.length - 1] };
}

/** One line about a proactive command, for the `cat` events and the Session overview. */
export function describeProactive(cmd) {
  switch (cmd.type) {
    case 0x40: {
      const o = decodeOpenChannel(cmd);
      const flags = [o.immediate ? 'immediate link' : '', o.dnsRequested ? 'DNS requested' : '', o.background ? 'background' : '', o.autoReconnect ? 'auto-reconnect' : ''].filter(Boolean).join(', ');
      const where = o.transport ? `${o.transport.protocol.toUpperCase()} to ${o.destination?.address ?? '?'}:${o.transport.port}` : 'bearer only';
      return `OPEN CHANNEL q${hexOf([cmd.qualifier])} (${flags || 'no flags'}) — ${where}, bearer ${hexOf(o.bearerBytes)}, buffer ${o.bufferSize ?? '?'}${o.apn ? `, APN ${o.apn}` : ''}`;
    }
    case 0x41: return `CLOSE CHANNEL ${channelOf(cmd) ?? '?'}`;
    case 0x42: return `RECEIVE DATA channel ${channelOf(cmd) ?? '?'}, ${decodeReceiveData(cmd).length} byte(s)`;
    case 0x43: { const s = decodeSendData(cmd); return `SEND DATA channel ${s.channel ?? '?'}, ${s.data.length} byte(s)${s.immediate ? ', immediately' : ', buffered'}`; }
    case 0x03: return `POLL INTERVAL ${decodePollInterval(cmd)} s`;
    case 0x27: { const t = decodeTimerManagement(cmd); return `TIMER MANAGEMENT ${t.action} timer ${t.timerId}${t.seconds !== null ? ` (${t.seconds} s)` : ''}`; }
    case 0x05: return `SET UP EVENT LIST ${decodeSetUpEventList(cmd).map((e) => EVENT_NAMES[e] ?? hexOf([e])).join(', ') || '(empty)'}`;
    case 0x26: return `PROVIDE LOCAL INFORMATION (${PLI_KINDS[cmd.qualifier] ?? `qualifier ${hexOf([cmd.qualifier])}`})`;
    case 0x01: { const r = decodeRefresh(cmd); return `REFRESH mode ${hexOf([r.mode])} (${r.name})`; }
    default: return `${cmd.name} q${hexOf([cmd.qualifier])}`;
  }
}
