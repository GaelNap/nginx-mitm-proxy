// node --test local-bridge/*.test.mjs — the COMPREHENSION-TLV codec (PLAN.md §4.7, A.6): the §4.7 qualifier-09 terminal
// response and the Location status envelope byte for byte, the LE910's two-DNS variant, the A.6 Data available envelope,
// the trace's Timer expiration envelope, the builders, and a byte-for-byte re-encoding of every proactive command,
// terminal response and envelope of card-trace's LE910 trace (skipped when the read-only checkout is not next to this repo).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as C from './ctlv-codec.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const CARD_TRACE = process.env.CARD_TRACE_DIR ?? resolve(here, '..', '..', 'card-trace');
const TRACE = join(CARD_TRACE, 'src', 'assets', 'le910q1_directDownload_withNewGSMACi_NOK_01.xti');

const H = (hex) => C.bytesOf(hex);
const strip = (hex) => hex.replace(/\s+/g, '').toUpperCase();

test('the §4.7 qualifier-09 OPEN CHANNEL is answered with the DNS terminal response, byte for byte', () => {
  const cmd = C.parseProactiveCommand(H('D0 12 81 03 01 40 09 82 02 81 82 05 00 35 01 03 39 02 05 78'));
  assert.equal(cmd.name, 'OPEN CHANNEL');
  const o = C.decodeOpenChannel(cmd);
  assert.equal(o.immediate, true);
  assert.equal(o.dnsRequested, true);
  assert.equal(o.transport, null, 'bearer only');
  assert.equal(o.bufferSize, 1400);
  assert.equal(o.bearerType, 0x03);
  const tr = C.dnsTerminalResponse(cmd, { channel: 1, dns: ['192.168.1.10'] });
  assert.equal(C.hexOf(tr), strip('80 14 00 00 1E 81 03 01 40 09 82 02 82 81 83 01 00 B8 02 81 00 35 01 03 39 02 05 78 40 05 21 C0 A8 01 0A'));
  // the LE910's real answer: two DNS objects, CR bit clear, 35 / 39 without CR
  const le910 = C.dnsTerminalResponse(cmd, { channel: 1, dns: ['212.30.200.199', '212.30.200.200'] });
  assert.equal(C.hexOf(le910), '8014000025810301400982028281830100B802810035010339020578400521D41EC8C7400521D41EC8C8');
  assert.equal(C.describeProactive(cmd), 'OPEN CHANNEL q09 (immediate link, DNS requested) — bearer only, bearer 03, buffer 1400');
});

test('envelopes: Location status (§4.7), Data available (A.6), Timer expiration (LE910 trace), Channel status', () => {
  const loc = C.locationInformation({ mcc: '001', mnc: '01', tac: '0001', cellId: '00000001', accessTechnology: 0x08 });
  assert.equal(C.hexOf(loc), '930900F110000100000001');
  assert.equal(C.hexOf(C.locationStatusEnvelope(C.LOCATION_STATUS.normal, loc)), strip('80 C2 00 00 17 D6 15 99 01 03 82 02 82 81 9B 01 00 93 09 00 F1 10 00 01 00 00 00 01'));
  assert.equal(C.hexOf(C.dataAvailableEnvelope(2, 45)), strip('80 C2 00 00 10 D6 0E 99 01 09 82 02 82 81 B8 02 82 00 B7 01 2D'));
  assert.equal(C.hexOf(C.dataAvailableEnvelope(1, 223)), '80C2000010D60E99010982028281B8028100B701DF', 'as the LE910 sent it');
  assert.equal(C.hexOf(C.timerExpirationEnvelope(1, 3601)), '80C200000ED70C020282812401012503100010', 'timer 1, 01:00:01 swapped BCD');
  assert.equal(C.hexOf(C.channelStatusEnvelope(1, false, 0x05)), '80C200000DD60B99010A82028281B8020105', 'link dropped');
  assert.deepEqual(C.decodeChannelStatus([0x01, 0x05]), { channel: 1, established: false, info: 5, text: 'link dropped' });
});

test('builders: PLMN, GERAN form, IMEI, IMEISV, timer value, duration, date-time, APN', () => {
  assert.deepEqual(C.plmnBytes('001', '01'), [0x00, 0xf1, 0x10]);
  assert.deepEqual(C.plmnBytes('208', '20'), [0x02, 0xf8, 0x02]);
  assert.deepEqual(C.decodePlmn([0x02, 0xf8, 0x02]), { mcc: '208', mnc: '20' });
  assert.deepEqual(C.plmnBytes('310', '410'), [0x13, 0x00, 0x14]);
  assert.equal(C.hexOf(C.locationInformation({ mcc: '001', mnc: '01', tac: '0001', cellId: '0001', accessTechnology: 0x00 })), '930700F11000010001', '7-byte GERAN form');
  assert.equal(C.hexOf(C.imei('350295609433943')), '94083A0592659034933 4'.replace(/\s/g, ''));
  assert.equal(C.imeisv('3502956094339401').length, 11, '16 digits + type nibble + F filler = 9 value bytes');
  assert.equal(C.hexOf(C.timerValue(3601)), 'A503100010');
  assert.equal(C.timerSeconds([0x10, 0x00, 0x10]), 3601);
  assert.equal(C.durationSeconds([0x01, 0x1e]), 30);
  assert.equal(C.dateTime(new Date(2026, 9, 18, 10, 15, 0)).length, 9);
  assert.equal(C.decodeApn([0x03, 0x65, 0x69, 0x6d, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65]), 'eim.example');
  assert.deepEqual(C.encodeLength(237), [0x81, 0xed]);
  assert.deepEqual(C.encodeLength(300), [0x82, 0x01, 0x2c]);
  assert.equal(C.apduInstructionName([0x80, 0x12, 0x00, 0x00, 0x12]), 'FETCH');
});

test('decoders on the LE910 commands: UDP open to the returned DNS, TCP open to the eIM, SEND / RECEIVE DATA, TIMER MANAGEMENT, POLL INTERVAL', () => {
  const udp = C.decodeOpenChannel(C.parseProactiveCommand(H('D01E8103014003820281820500350103390205783C030100353E0521D41EC8C7')));
  assert.deepEqual(udp.transport, { protocol: 'udp', code: 1, port: 53 });
  assert.equal(udp.destination.address, '212.30.200.199');
  assert.equal(udp.immediate, true);
  assert.equal(udp.dnsRequested, false);
  const tcp = C.decodeOpenChannel(C.parseProactiveCommand(H('D01E8103014003820281820500350103390205783C030201BB3E05210D26D453')));
  assert.deepEqual(tcp.transport, { protocol: 'tcp', code: 2, port: 443 });
  assert.equal(tcp.destination.address, '13.38.212.83');
  const send = C.decodeSendData(C.parseProactiveCommand(H('D0108103014301820281210500360301020 3'.replace(' ', ''))));
  assert.deepEqual(send, { channel: 1, immediate: true, data: [1, 2, 3] });
  const recv = C.decodeReceiveData(C.parseProactiveCommand(H('D00E8103014200820281210500B701DF')));
  assert.deepEqual(recv, { channel: 1, length: 223 });
  const timer = C.decodeTimerManagement(C.parseProactiveCommand(H('D011810301270082028182A40101A503100000')));
  assert.deepEqual(timer, { action: 'start', timerId: 1, seconds: 3600 });
  assert.equal(C.decodePollInterval(C.parseProactiveCommand(H('D00D8103010300820281828402011E'))), 30);
  assert.equal(C.describeProactive(C.parseProactiveCommand(H('D0098103012600820281829000'.slice(0, -4)))), 'PROVIDE LOCAL INFORMATION (location information)');
  assert.deepEqual(C.decodeRefresh(C.parseProactiveCommand(H('D009810301010982028182'))), { mode: 9, name: 'eUICC Profile State Change', files: [] });
  const tr = C.terminalResponse(H('8103012700820281 82'.replace(' ', '')).slice(0, 5), C.result(C.RESULT.ok), [C.timerIdentifier(1)]);
  assert.equal(C.hexOf(tr), '801400000F810301270082028281830100A40101', 'the trace\'s TIMER MANAGEMENT answer');
});

test('every proactive command, terminal response and envelope of the LE910 trace re-encodes byte for byte', { skip: !existsSync(TRACE) && `card-trace trace not found at ${TRACE}` }, () => {
  const xml = readFileSync(TRACE, 'utf8');
  const items = [...xml.matchAll(/<traceitem protocol="ISO7816" type="(apducommand|apduresponse)">[\s\S]*?rawhex="([0-9A-Fa-f]*)"/g)].map((m) => ({ kind: m[1], hex: m[2].toUpperCase() }));
  const pairs = [];
  for (const it of items) { if (it.kind === 'apducommand') pairs.push({ cmd: it.hex, resp: '' }); else if (pairs.length) pairs[pairs.length - 1].resp = it.hex; }
  let commands = 0, responses = 0, envelopes = 0;
  const types = new Set();
  for (const { cmd, resp } of pairs) {
    const ins = cmd.slice(2, 4);
    if (ins === '12' && resp.startsWith('D0')) {
      const body = H(resp.slice(0, -4));
      const ber = C.parseBer(body);
      assert.equal(C.hexOf([0xd0, ...C.encodeLength(ber.length), ...C.encodeTlvs(ber.tlvs)]), C.hexOf(body));
      const p = C.parseProactiveCommand(body);
      types.add(p.name);
      assert.ok(C.describeProactive(p).length > 0);
      commands++;
    } else if (ins === '14') {
      const body = H(cmd.slice(10));
      assert.equal(C.hexOf(C.encodeTlvs(C.parseTlvs(body))), C.hexOf(body));
      responses++;
    } else if (ins === 'C2') {
      const body = H(cmd.slice(10));
      const ber = C.parseBer(body);
      assert.equal(C.hexOf([ber.tag, ...C.encodeLength(ber.length), ...C.encodeTlvs(ber.tlvs)]), C.hexOf(body));
      envelopes++;
    }
  }
  assert.equal(commands, 116);
  assert.equal(responses, 116);
  assert.equal(envelopes, 30);
  assert.deepEqual([...types].sort(), ['CLOSE CHANNEL', 'OPEN CHANNEL', 'POLL INTERVAL', 'POLLING OFF', 'PROVIDE LOCAL INFORMATION', 'RECEIVE DATA', 'SEND DATA', 'TIMER MANAGEMENT']);
});
