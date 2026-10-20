#!/usr/bin/env node
/**
 * fake-euicc.mjs — the scripted fake card of PLAN.md §4.3 / §4.7: answers TERMINAL PROFILE with `91 xx`, replays the
 * LE910 command sequence (SET UP EVENT LIST, PLI, TIMER MANAGEMENT, POLL INTERVAL, OPEN CHANNEL q09, UDP open,
 * SEND / RECEIVE DATA, TCP open, CLOSE CHANNEL) and asserts each terminal response, so the emulator is tested without
 * hardware. Two uses:
 *
 *   import { FakeEuicc, le910Script } from '../tools/fake-euicc.mjs'   — in node --test, as the emulator's `card`;
 *   node tools/fake-euicc.mjs <port>                                   — as a stand-in for pcsc-helper.cs: connects
 *       to 127.0.0.1:<port> and speaks the helper's JSON lines (list, connect, transmit, reset, disconnect), so the
 *       CAT bridge runs end to end with `lab.ini [paths] pcsc_helper = tools/fake-euicc.mjs`. FAKE_EUICC_UDP and
 *       FAKE_EUICC_TCP ("host:port") name the peers the scripted channels go to (defaults: the lab responder at
 *       FAKE_EUICC_DNS_IP:53 with a real DNS query for FAKE_EUICC_FQDN, and FAKE_EUICC_TCP for a plain TCP peer).
 */
import net from 'node:net';
import { fileURLToPath } from 'node:url';
import * as C from '../local-bridge/ctlv-codec.mjs';

const ATR = '3B9F96801FC78031E073FE211B6407F5000080A0000000000000';   // a plausible UICC ATR (not a real card's)

/** A DNS query for `name` (A by default) with the given 16-bit id. */
export function dnsQuery(name, id = 0x1234, qtype = 1) {
  const labels = name.split('.').flatMap((l) => [l.length, ...Array.from(l, (c) => c.charCodeAt(0))]);
  return [id >> 8, id & 0xff, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, ...labels, 0, qtype >> 8, qtype & 0xff, 0, 1];
}

const proactive = (details, deviceIds, ...objects) => {
  const body = [...C.tlv(0x81, details), ...C.tlv(0x82, deviceIds), ...objects.flat()];
  return [0xd0, ...C.encodeLength(body.length), ...body];
};
const toTerminal = [0x81, 0x82];
const toChannel = (n) => [0x81, 0x20 + n];

/** The proactive commands of the LE910 trace, as builders (command number 01 as the card sends them). */
export const CMD = {
  setUpEventList: (events) => proactive([0x01, 0x05, 0x00], toTerminal, C.eventList(events)),
  pli: (kind) => proactive([0x01, 0x26, kind], toTerminal),
  timerStart: (id, seconds) => proactive([0x01, 0x27, 0x00], toTerminal, C.timerIdentifier(id), C.timerValue(seconds)),
  timerDeactivate: (id) => proactive([0x01, 0x27, 0x01], toTerminal, C.timerIdentifier(id)),
  pollInterval: (seconds) => proactive([0x01, 0x03, 0x00], toTerminal, C.duration(0x01, seconds)),
  pollingOff: () => proactive([0x01, 0x04, 0x00], toTerminal),
  openQ09: () => C.bytesOf('D0128103014009820281820500350103390205 78'.replace(' ', '')),
  openUdp: (ip, port) => proactive([0x01, 0x40, 0x03], toTerminal, C.tlv(0x05, []), C.bearerDescription([0x03]), C.bufferSize(1400), C.transportLevel(0x01, port, 0x3c), C.otherAddress(ip, 0x3e)),
  openTcp: (ip, port) => proactive([0x01, 0x40, 0x03], toTerminal, C.tlv(0x05, []), C.bearerDescription([0x03]), C.bufferSize(1400), C.transportLevel(0x02, port, 0x3c), C.otherAddress(ip, 0x3e)),
  sendData: (channel, data, immediate = true) => proactive([0x01, 0x43, immediate ? 0x01 : 0x00], toChannel(channel), C.tlv(0x05, []), C.channelData(data, 0x36)),
  receiveData: (channel, length) => proactive([0x01, 0x42, 0x00], toChannel(channel), C.tlv(0x05, []), C.channelDataLength(length, 0xb7)),
  closeChannel: (channel) => proactive([0x01, 0x41, 0x00], toChannel(channel), C.tlv(0x05, [])),
  getChannelStatus: () => proactive([0x01, 0x44, 0x00], toTerminal),
  refresh: (mode) => proactive([0x01, 0x01, mode], toTerminal),
  displayText: () => proactive([0x01, 0x21, 0x80], [0x81, 0x02], C.tlv(0x8d, [0x04, 0x48, 0x69])),
};

/** Reads a terminal response body (after Lc) into { result, additional, objects, get(base) }. */
export function readTerminalResponse(apdu) {
  const tlvs = C.parseTlvs(apdu.slice(5));
  const res = tlvs.find((t) => t.base === 0x03);
  return { result: res?.value[0], additional: res?.value.slice(1) ?? [], objects: tlvs, get: (base) => tlvs.find((t) => t.base === base), all: (base) => tlvs.filter((t) => t.base === base) };
}

export class FakeEuicc {
  /**
   * @param {object} o
   * @param {(card: FakeEuicc) => void} [o.onProfile]   called when TERMINAL PROFILE arrives (queue the first commands here)
   * @param {number} [o.busyFirst]                       answer the first n envelopes with 93 00
   * @param {boolean} [o.tpduLevel]                      answer STATUS with Le = 00 by 6C xx as a TPDU-level reader does
   * @param {string} [o.profileSw]                       '9000' (default: 91 xx when commands wait) or a refusal such as '6D00'
   */
  constructor({ onProfile = () => {}, busyFirst = 0, tpduLevel = false, profileSw = null, log = () => {} } = {}) {
    this.onProfile = onProfile;
    this.busyFirst = busyFirst;
    this.tpduLevel = tpduLevel;
    this.profileSw = profileSw;
    this.log = log;
    this.init();
    this.failures = [];
    this.done = false;
    this.resets = 0;
    this.profiles = [];
    this.timerExpirations = [];
    this.channelStatusEvents = [];
    this.hooks = { onRegistered: null, onReceived: null, onEnvelope: null };
  }

  init() {
    this.pending = [];
    this.current = null;
    this.envelopesSeen = 0;
    this.received = {};
    this.receiving = {};
    this.registered = false;
  }

  /** A cold or warm reset: the proactive session is gone, the ATR comes back; counted in `resets`. */
  reset() {
    this.init();
    this.resets++;
    return { atr: ATR };
  }

  /** Queues one proactive command; `expect(tr)` runs on its TERMINAL RESPONSE, `after()` once it was answered. */
  issue(bytes, expect = null, after = null) { this.pending.push({ bytes, expect, after }); }

  sw() { return this.pending.length ? [0x91, this.pending[0].bytes.length] : [0x90, 0x00]; }

  check(fn, tr) {
    try { fn(tr); } catch (e) { this.failures.push(e.message); this.log(`assertion failed: ${e.message}`); }
  }

  async transmit(bytes) {
    const ins = bytes[1];
    if (bytes[0] === 0x81 && ins === 0x00) return [0x90, 0x00];                  // proprietary force polling
    switch (ins) {
      case 0x10: {                                                                 // TERMINAL PROFILE
        const profile = bytes.slice(5);
        this.profiles.push(C.hexOf(profile));
        if (this.profileSw) return C.bytesOf(this.profileSw);
        this.onProfile(this, profile);
        return this.sw();
      }
      case 0xf2: {                                                                 // STATUS
        const body = C.bytesOf('623A820278218410A0000000871002FF33FFFF89062100FFA50E8103020A');
        if (this.tpduLevel && bytes[4] === 0x00) return [0x6c, body.length];
        return [...(bytes[4] ? body.slice(0, bytes[4]) : body), ...this.sw()];
      }
      case 0x12: {                                                                 // FETCH
        const step = this.pending.shift();
        if (!step) return [0x6f, 0x00];
        this.current = step;
        return [...step.bytes, 0x90, 0x00];
      }
      case 0x14: {                                                                 // TERMINAL RESPONSE
        const step = this.current;
        this.current = null;
        const tr = readTerminalResponse(bytes);
        tr.apdu = bytes;
        if (!step) return [0x6f, 0x00];
        if (step.expect) this.check(step.expect, tr);
        this.afterReceive(step, tr);
        if (step.after) step.after(this, tr);
        return this.sw();
      }
      case 0xc2: {                                                                 // ENVELOPE
        if (this.envelopesSeen < this.busyFirst) { this.envelopesSeen++; return [0x93, 0x00]; }
        this.envelopesSeen++;
        const ber = C.parseBer(bytes.slice(5));
        if (ber.tag === 0xd7) {
          const id = ber.tlvs.find((t) => t.base === 0x24)?.value[0];
          this.timerExpirations.push(id);
          this.hooks.onEnvelope?.('timer', { id });
        } else if (ber.tag === 0xd6) {
          const event = ber.tlvs.find((t) => t.base === 0x19)?.value[0];
          if (event === 0x03 && !this.registered) { this.registered = true; this.hooks.onRegistered?.(this); }
          if (event === 0x09) {
            const status = C.decodeChannelStatus(ber.tlvs.find((t) => t.base === 0x38).value);
            const len = ber.tlvs.find((t) => t.base === 0x37)?.value[0] ?? 0;
            this.receiving[status.channel] = true;
            this.issue(CMD.receiveData(status.channel, len));
          }
          if (event === 0x0a) { this.channelStatusEvents.push(C.decodeChannelStatus(ber.tlvs.find((t) => t.base === 0x38).value)); this.hooks.onEnvelope?.('channel-status', this.channelStatusEvents.at(-1)); }
        }
        return this.sw();
      }
      case 0xc0: return [0x90, 0x00];
      default: return [0x6d, 0x00];
    }
  }

  /** After a RECEIVE DATA terminal response: collect the chunk, ask for more while the card is told more is left. */
  afterReceive(step, tr) {
    const cmd = C.parseProactiveCommand(step.bytes);
    if (cmd.type !== 0x42) return;
    const channel = C.channelOf(cmd);
    const data = tr.get(0x36)?.value ?? [];
    const remaining = tr.get(0x37)?.value[0] ?? 0;
    this.received[channel] = [...(this.received[channel] ?? []), ...data];
    if (remaining > 0) this.issue(CMD.receiveData(channel, remaining));
    else { this.receiving[channel] = false; const got = this.received[channel]; this.received[channel] = []; this.hooks.onReceived?.(channel, got, this); }
  }
}

// ---- the LE910 replay --------------------------------------------------------------------------------------------------

const eq = (a, b, what) => { if (a !== b) throw new Error(`${what}: expected ${b}, got ${a}`); };
const hex = (t) => (t ? C.hexOf(t.value) : '(absent)');

/**
 * Builds the script: SET UP EVENT LIST → PLI → TIMER MANAGEMENT → POLL INTERVAL, then after Location status:
 * OPEN CHANNEL q09 (expects the DNS objects), CLOSE, UDP open + SEND + Data available + RECEIVE, CLOSE, TCP open +
 * SEND + RECEIVE loop, CLOSE; `card.done` is true at the end. `udp` / `tcp` are the peers { host, port } the card
 * names in its OPEN CHANNELs; `expectDns` is the DNS list the terminal must hand out; `timerS` the timer length.
 */
export function le910Script({ udp, tcp, expectDns = ['192.168.1.10'], expectPlmn = '00F110', udpPayload = dnsQuery('eim.test.example', 0x1234), tcpPayload = Array.from(Buffer.from('GET / HTTP/1.0\r\n\r\n')), timerS = 1, pollS = 30, udpEcho = null, tcpEchoLength = null }) {
  return {
    onProfile(card, profile) {
      eq(profile.length, 33, 'TERMINAL PROFILE length');
      card.issue(CMD.setUpEventList([0x03, 0x09, 0x0a]), (tr) => eq(tr.result, 0x00, 'SET UP EVENT LIST result'));
      card.issue(CMD.pli(0x00), (tr) => { eq(tr.result, 0x00, 'PLI result'); eq(hex(tr.get(0x13)).slice(0, 6), expectPlmn, 'PLI PLMN'); eq(tr.get(0x13).value.length, 9, 'PLI 9-byte form'); });
      card.issue(CMD.pli(0x01), (tr) => eq(tr.get(0x14)?.value.length, 8, 'IMEI length'));
      card.issue(CMD.timerStart(1, timerS), (tr) => { eq(tr.result, 0x00, 'TIMER MANAGEMENT result'); eq(hex(tr.get(0x24)), '01', 'timer id echoed'); });
      card.issue(CMD.pollInterval(pollS), (tr) => eq(hex(tr.get(0x04)), C.hexOf([0x01, pollS]), 'POLL INTERVAL granted'));
      card.hooks.onRegistered = (c) => {
        c.issue(CMD.openQ09(), (tr) => {
          eq(tr.result, 0x00, 'q09 result');
          eq(hex(tr.get(0x38)), '8100', 'channel 1 established');
          const dns = tr.all(0x40).map((t) => C.decodeAddress(t.value).address);
          eq(dns.join(','), expectDns.join(','), 'DNS server addresses');
          eq(tr.all(0x40).every((t) => !t.cr), true, 'DNS objects without CR');
          eq(hex(tr.get(0x39)), '0578', 'buffer size 1400');
        });
        c.issue(CMD.closeChannel(1), (tr) => eq(tr.result, 0x00, 'CLOSE q09 channel'));
        c.issue(CMD.openUdp(udp.host, udp.port), (tr) => { eq(tr.result, 0x00, 'UDP open result'); eq(hex(tr.get(0x38)), '8100', 'UDP channel 1 established'); });
        c.issue(CMD.sendData(1, udpPayload), (tr) => { eq(tr.result, 0x00, 'UDP SEND DATA result'); eq(tr.get(0x37)?.value[0] > 0, true, 'room left in the buffer'); });
        card.hooks.onReceived = (channel, got, cc) => {
          if (channel === 1 && !cc.tcpStarted) {
            cc.udpAnswer = got;
            if (udpEcho) eq(C.hexOf(got), C.hexOf(udpEcho), 'UDP answer');
            cc.issue(CMD.closeChannel(1), (tr) => eq(tr.result, 0x00, 'CLOSE UDP channel'));
            cc.tcpStarted = true;
            cc.issue(CMD.openTcp(tcp.host, tcp.port), (tr) => { eq(tr.result, 0x00, 'TCP open result'); eq(hex(tr.get(0x38)), '8100', 'TCP channel 1 established'); });
            cc.issue(CMD.sendData(1, tcpPayload), (tr) => eq(tr.result, 0x00, 'TCP SEND DATA result'));
          } else if (channel === 1 && cc.tcpStarted) {
            cc.tcpAnswer = got;
            if (tcpEchoLength !== null) eq(got.length, tcpEchoLength, 'TCP answer length');
            cc.issue(CMD.closeChannel(1), (tr) => eq(tr.result, 0x00, 'CLOSE TCP channel'), (c3) => { c3.done = true; });
          }
        };
      };
    },
  };
}

/** The emulator's `card` interface over a FakeEuicc: transmit returns bytes, reset returns the ATR. */
export const cardOf = (fake) => ({ transmit: (bytes) => fake.transmit(bytes), reset: (cold) => Promise.resolve(fake.reset(cold)) });

// ---- helper mode: the pcsc-helper.cs JSON-lines protocol over loopback TCP -----------------------------------------------

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const port = Number(process.argv[2]);
  if (!port) { console.error('usage: node tools/fake-euicc.mjs <bridge port>'); process.exit(2); }
  const peer = (env, dflt) => { const [host, p] = (process.env[env] ?? dflt).split(':'); return { host, port: Number(p) }; };
  const dnsIp = process.env.FAKE_EUICC_DNS_IP ?? '127.0.0.1';
  const script = le910Script({
    udp: peer('FAKE_EUICC_UDP', `${dnsIp}:53`),
    tcp: peer('FAKE_EUICC_TCP', '127.0.0.1:9'),
    expectDns: (process.env.FAKE_EUICC_EXPECT_DNS ?? dnsIp).split(','),
    udpPayload: dnsQuery(process.env.FAKE_EUICC_FQDN ?? 'eim.test.example', 0x4242),
    timerS: Number(process.env.FAKE_EUICC_TIMER_S ?? 5),
  });
  let card = new FakeEuicc({ onProfile: script.onProfile, log: (m) => console.error(`[fake-euicc] ${m}`) });
  let connected = false;
  const sock = net.connect(port, '127.0.0.1', () => sock.write(JSON.stringify({ ready: true, platform: 'fake' }) + '\n'));
  sock.setEncoding('utf8');
  let buf = '';
  const reader = () => ({ name: 'Fake eUICC (scripted)', card: 'present', inUse: connected, exclusive: connected, atr: ATR });
  sock.on('data', async (chunk) => {
    buf += chunk;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i).trim(); buf = buf.slice(i + 1);
      if (!line) continue;
      const req = JSON.parse(line);
      const reply = (body) => sock.write(JSON.stringify({ id: req.id, ok: true, ...body }) + '\n');
      const fail = (error, message) => sock.write(JSON.stringify({ id: req.id, ok: false, error, message }) + '\n');
      try {
        if (req.cmd === 'list') reply({ readers: [reader()], service: true });
        else if (req.cmd === 'connect') { connected = true; reply({ reader: reader().name, protocol: 'T=0', atr: ATR }); }
        else if (req.cmd === 'transmit') { if (!connected) fail('SCARD_E_INVALID_HANDLE', 'not connected'); else { const t0 = Date.now(); const r = await card.transmit(C.bytesOf(req.apdu)); reply({ response: C.hexOf(r), ms: Date.now() - t0 }); } }
        else if (req.cmd === 'reset') { card.reset(req.cold === 'true' || req.cold === true); reply({ reader: reader().name, protocol: 'T=0', atr: ATR }); }
        else if (req.cmd === 'disconnect') { connected = false; reply({}); }
        else fail('BAD_REQUEST', `unknown command ${req.cmd}`);
      } catch (e) { fail('FAKE_ERROR', e.message); }
    }
  });
  sock.on('close', () => process.exit(0));
  sock.on('error', (e) => { console.error(`[fake-euicc] ${e.message}`); process.exit(1); });
}
