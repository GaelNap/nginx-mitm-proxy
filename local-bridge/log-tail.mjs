/**
 * Tails a text file the way PLAN.md §4.3 describes: fs.watchFile every 500 ms
 * plus createReadStream({ start: lastSize }); a shrunk file (truncation,
 * rotation) resets lastSize to 0; a half-written last line is held back until
 * its newline arrives. Used for nginx's access and error logs, mitmdump's log
 * and the addon's flows.jsonl.
 */
import { createReadStream, statSync, unwatchFile, watchFile } from 'node:fs';

export class LogTail {
  /**
   * @param {string} path
   * @param {(line: string) => void} onLine
   * @param {{ interval?: number, fromStart?: boolean }} [opts] fromStart replays what the file already holds
   */
  constructor(path, onLine, { interval = 500, fromStart = false } = {}) {
    this.path = path;
    this.onLine = onLine;
    this.interval = interval;
    this.lastSize = 0;
    this.partial = '';
    this.reading = false;
    this.pending = false;
    this.stopped = false;
    if (!fromStart) {
      try { this.lastSize = statSync(path).size; } catch { this.lastSize = 0; }
    }
    this.listener = (curr) => this.check(curr);
    watchFile(path, { interval, persistent: false }, this.listener);
    this.check(null);
  }

  /** Reads what was appended since the last check; `curr` is the Stats fs.watchFile hands over (null = look now). */
  check(curr) {
    if (this.stopped) return;
    let size;
    try {
      size = (curr ?? statSync(this.path)).size;
    } catch {
      return; // not there yet
    }
    if (size < this.lastSize) { this.lastSize = 0; this.partial = ''; }   // truncated or rotated: start again
    if (size === this.lastSize) return;
    if (this.reading) { this.pending = true; return; }
    this.reading = true;
    const start = this.lastSize;
    const end = size - 1;
    this.lastSize = size;
    let text = '';
    const stream = createReadStream(this.path, { start, end, encoding: 'utf8' });
    stream.on('data', (chunk) => { text += chunk; });
    const done = () => {
      this.reading = false;
      this.emit(text);
      if (this.pending) { this.pending = false; this.check(null); }
    };
    stream.on('end', done);
    stream.on('error', () => { this.reading = false; });
  }

  emit(text) {
    const whole = this.partial + text;
    const lines = whole.split('\n');
    this.partial = lines.pop();                     // '' when the chunk ended with a newline, else the half line
    for (const raw of lines) {
      const line = raw.endsWith('\r') ? raw.slice(0, -1) : raw;
      if (line.length) this.onLine(line);
    }
  }

  /** Forces a check now (tests, or before a snapshot). */
  poll() { this.check(null); }

  stop() {
    this.stopped = true;
    unwatchFile(this.path, this.listener);
  }
}
