/**
 * pcsc-helper.mjs — drives card-trace's pcsc-helper.cs (PLAN.md §4.7): the C# 5 source is compiled on the fly by
 * PowerShell `Add-Type`, connects back over loopback TCP and answers JSON lines (list, connect, transmit, reset,
 * disconnect). The spawn, the ready handshake, the ordered calls and the reader poll are those of card-trace's
 * pcsc-bridge.mjs. A helper path ending in `.mjs` (lab.ini [paths] pcsc_helper, or PCSC_HELPER) is run with Node
 * instead — that is how tools/fake-euicc.mjs stands in for the card in node --test and on a PC without a reader.
 */
import { spawn } from 'node:child_process';
import { createServer } from 'node:net';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { BridgeError } from './bridge-common.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
export const HELPER_SOURCE = join(HERE, 'pcsc-helper.cs');
const HELPER_START_TIMEOUT_MS = 60000;
const RESTART_DELAY_MS = 5000;
/** Codes after which the connection to the card is gone (pcsc-bridge.mjs). */
export const CARD_GONE = new Set(['SCARD_W_REMOVED_CARD', 'SCARD_E_INVALID_HANDLE', 'SCARD_E_READER_UNAVAILABLE', 'SCARD_E_UNKNOWN_READER', 'SCARD_E_NO_SMARTCARD']);

/** JSON with every non-ASCII character escaped, so reader names cross the pipe intact. */
const asciiJson = (value) => JSON.stringify(value).replace(/[\u007f-￿]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);

export class PcscHelper {
  /**
   * @param {object} o
   * @param {string} [o.source]      pcsc-helper.cs, or a .mjs stand-in
   * @param {string} [o.powershell]  powershell.exe (Windows) / pwsh
   * @param {object} [o.env]         extra environment for a .mjs stand-in
   */
  constructor({ source = HELPER_SOURCE, powershell = process.env.PCSC_POWERSHELL ?? (process.platform === 'win32' ? 'powershell.exe' : 'pwsh'), env = {}, log = () => {}, onChange = () => {} } = {}) {
    this.source = source;
    this.powershell = powershell;
    this.env = env;
    this.log = log;
    this.onChange = onChange;
    this.helper = null;
    this.state = 'stopped';          // stopped | starting | ready | failed
    this.error = '';
    this.failedAt = 0;
    this.platform = '';
    this.readers = [];
    this.service = true;
    this.serviceError = '';
    this.session = null;             // { reader, protocol, atr }
    this.polling = false;
  }

  snapshot() {
    return { helper: this.state, helperError: this.error, platform: this.platform, service: this.service, serviceError: this.serviceError, readers: this.readers, session: this.session };
  }

  start() {
    if (this.helper) return this.helper.ready;
    const h = { pending: new Map(), nextId: 1, socket: null, child: null, ready: null };
    this.helper = h;
    this.state = 'starting';
    this.error = '';
    const fake = /\.mjs$/i.test(this.source);
    this.log(fake ? `starting the fake card ${this.source}` : `starting the PC/SC helper with ${this.powershell}…`);
    h.ready = new Promise((resolve, reject) => {
      const tcp = createServer();
      let output = '';
      let settled = false;
      let dead = false;
      const timer = setTimeout(() => fail(`the PC/SC helper did not start within ${HELPER_START_TIMEOUT_MS / 1000} s`), HELPER_START_TIMEOUT_MS);
      const fail = (message) => {
        if (dead) return;
        dead = true;
        clearTimeout(timer);
        tcp.close();
        if (this.helper === h) this.helper = null;
        this.state = 'failed';
        this.error = output.trim() ? `${message}\n${output.trim().slice(-1500)}` : message;
        this.failedAt = Date.now();
        for (const { reject: r } of h.pending.values()) r(new BridgeError(503, 'HELPER_DOWN', this.error));
        h.pending.clear();
        h.socket?.destroy();
        if (h.child && h.child.exitCode === null) h.child.kill();
        if (!settled) { settled = true; reject(new BridgeError(503, 'HELPER_DOWN', this.error)); }
        this.log(this.error);
        this.session = null;
        this.onChange();
      };
      tcp.listen(0, '127.0.0.1', () => {
        const port = tcp.address().port;
        let child;
        if (fake) child = spawn(process.execPath, [this.source, String(port)], { env: { ...process.env, ...this.env }, stdio: ['ignore', 'pipe', 'pipe'] });
        else {
          const source = this.source.replace(/'/g, "''");
          const command = `Add-Type -IgnoreWarnings -Path '${source}'; exit [CardTracePcsc.Helper]::Run(${port})`;
          child = spawn(this.powershell, ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', command], { windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
        }
        h.child = child;
        child.stdout.on('data', (c) => { output += c.toString(); });
        child.stderr.on('data', (c) => { output += c.toString(); });
        child.on('error', (err) => fail(`cannot start ${fake ? process.execPath : this.powershell}: ${err.message}`));
        child.on('close', (code) => fail(`the PC/SC helper exited (code ${code})`));
      });
      tcp.on('connection', (socket) => {
        tcp.close();
        h.socket = socket;
        socket.setEncoding('utf8');
        socket.setNoDelay(true);
        let buffer = '';
        socket.on('data', (chunk) => {
          buffer += chunk;
          let i;
          while ((i = buffer.indexOf('\n')) >= 0) {
            const line = buffer.slice(0, i).trim();
            buffer = buffer.slice(i + 1);
            if (!line) continue;
            let message;
            try { message = JSON.parse(line); } catch { this.log(`unreadable helper output: ${line}`); continue; }
            if (message.ready) {
              clearTimeout(timer);
              settled = true;
              this.platform = message.platform;
              this.state = 'ready';
              this.log(`helper ready (${this.platform})`);
              resolve();
              this.onChange();
              continue;
            }
            const call = h.pending.get(message.id);
            if (!call) continue;
            h.pending.delete(message.id);
            if (message.ok) call.resolve(message);
            else call.reject(new BridgeError(409, message.error, message.message, message.code));
          }
        });
        socket.on('close', () => { if (h.child && h.child.exitCode === null) h.child.kill(); });
        socket.on('error', () => undefined);
      });
    });
    return h.ready;
  }

  /** One request to the helper; answered in order. */
  async call(cmd, params = {}) {
    await this.start();
    const h = this.helper;
    if (!h?.socket) throw new BridgeError(503, 'HELPER_DOWN', this.error || 'the PC/SC helper is not running');
    const id = h.nextId++;
    return new Promise((resolve, reject) => {
      h.pending.set(id, { resolve, reject });
      h.socket.write(`${asciiJson({ id, cmd, ...params })}\n`);
    });
  }

  /** Reads the readers; notices a pulled card or an unplugged reader. */
  async poll() {
    if (this.polling) return;
    if (!this.helper && this.state === 'failed' && Date.now() - this.failedAt < RESTART_DELAY_MS) return;
    this.polling = true;
    try {
      const result = await this.call('list');
      this.readers = result.readers;
      this.service = result.service;
      this.serviceError = '';
      if (this.session) {
        const reader = this.readers.find((r) => r.name === this.session.reader);
        if (!reader || reader.card !== 'present') {
          await this.call('disconnect').catch(() => undefined);
          this.log(`card removed from ${this.session.reader}`);
          this.session = null;
          this.onChange('card-gone');
        } else if (reader.atr && reader.atr !== this.session.atr) this.session = { ...this.session, atr: reader.atr };
      }
    } catch (err) {
      if (err instanceof BridgeError && err.error !== 'HELPER_DOWN') { this.readers = []; this.serviceError = `${err.error}: ${err.message}`; }
    } finally {
      this.polling = false;
      this.onChange();
    }
  }

  async connect(reader, protocol = 'any', share = 'exclusive') {
    this.session = null;
    try {
      const result = await this.call('connect', { reader, protocol, share });
      this.session = { reader: result.reader, protocol: result.protocol, atr: result.atr };
      this.log(`connected to the card in ${reader} (${result.protocol}, ${share}, ATR ${result.atr})`);
      return this.session;
    } finally { this.onChange(); }
  }

  /** One APDU (hex in, hex out) with the helper's own timing; the card-gone codes clear the session. */
  async transmit(apduHex) {
    if (!this.session) throw new BridgeError(409, 'NO_CARD', 'no card connected — select a reader with a card first');
    try {
      const result = await this.call('transmit', { apdu: apduHex });
      return { response: result.response, ms: result.ms };
    } catch (err) {
      if (err instanceof BridgeError && CARD_GONE.has(err.error)) { this.session = null; this.onChange('card-gone'); }
      throw err;
    }
  }

  async reset(cold) {
    if (!this.session) throw new BridgeError(409, 'NO_CARD', 'no card connected');
    const result = await this.call('reset', { cold: cold === true });
    this.session = { reader: result.reader, protocol: result.protocol, atr: result.atr };
    this.onChange();
    return this.session;
  }

  async disconnect(disposition = 'leave') {
    if (this.session || this.helper) await this.call('disconnect', { disposition }).catch(() => undefined);
    this.session = null;
    this.onChange();
  }

  stop() {
    const h = this.helper;
    if (h?.child && h.child.exitCode === null) h.child.kill();
    this.helper = null;
    this.state = 'stopped';
  }
}
