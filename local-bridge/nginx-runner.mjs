/**
 * Runs nginx for the proxy bridge (PLAN.md §4.1 "Interactions", §4.3
 * endpoints /nginx/*). Every invocation carries the same -p / -c pair: -s
 * parses the configuration to find the pid file (ngx_init_cycle runs before
 * ngx_signal_process), and without -c it would open the stock
 * <prefix>/conf/nginx.conf, which this layout does not use.
 *
 *   test()      nginx -t -p <prefix> -c <conf>          → { ok, output }
 *   effective() nginx -T -p <prefix> -c <conf>          → the configuration nginx reads
 *   start()     test, then spawn the same pair (windowsHide); state from the pid file
 *   stop()      nginx -s stop, then after 1.5 s taskkill /PID <master> /T /F (Windows) or SIGKILL
 *   reload()    nginx -s reload
 *
 * On Windows nginx stays a console child of the bridge; on Linux the master
 * daemonises and the launcher exits at once. Both are handled the same way:
 * the state is the master pid read from <prefix>/logs/nginx.pid and checked
 * with process.kill(pid, 0) every second.
 */
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

const STOP_GRACE_MS = 1500;
const START_WAIT_MS = 4000;

export class NginxRunner {
  /**
   * @param {{ exe: string, prefix: string, conf: string, argsPrefix?: string[], log?: (line: string) => void, onChange?: () => void, platform?: string }} opts
   */
  constructor({ exe, prefix, conf, argsPrefix = [], log = () => undefined, onChange = () => undefined, platform = process.platform }) {
    this.exe = exe;
    this.prefix = prefix;
    this.conf = conf;
    this.argsPrefix = argsPrefix;
    this.log = log;
    this.onChange = onChange;
    this.platform = platform;
    this.state = 'off';          // off | starting | running | failed
    this.pid = null;
    this.child = null;
    this.lastTest = null;        // { ok, output, at }
    this.error = '';             // why the last start failed
    this.stderrTail = [];
    this.listen = [];
    this.timer = null;
  }

  get pidFile() { return join(this.prefix, 'logs', 'nginx.pid'); }

  /** The master pid from the pid file when that process is alive, else null. */
  masterPid() {
    try {
      const pid = Number(readFileSync(this.pidFile, 'utf8').trim());
      if (!pid) return null;
      process.kill(pid, 0);
      return pid;
    } catch {
      return null;
    }
  }

  run(args, timeout = 15000) {
    const r = spawnSync(this.exe, [...this.argsPrefix, ...args], { encoding: 'utf8', windowsHide: true, timeout });
    const output = `${r.stdout ?? ''}${r.stderr ?? ''}`.trim() || (r.error ? r.error.message : '');
    return { ok: r.status === 0, status: r.status, output };
  }

  pair() { return ['-p', this.prefix, '-c', this.conf]; }

  test() {
    if (!existsSync(this.exe) && !this.argsPrefix.length) {
      this.lastTest = { ok: false, output: `nginx.exe not found at ${this.exe} — unpack nginx-1.31.7.zip to the folder lab.ini [paths] nginx_prefix names`, at: Date.now() };
      return this.lastTest;
    }
    const r = this.run(['-t', ...this.pair()]);
    this.lastTest = { ok: r.ok, output: r.output, at: Date.now() };
    if (!r.ok && this.state !== 'running') { this.state = 'failed'; this.error = r.output; }
    this.log(`nginx -t: ${r.ok ? 'ok' : 'failed'}`);
    this.onChange();
    return this.lastTest;
  }

  effective() {
    const r = this.run(['-T', ...this.pair()]);
    return { ok: r.ok, output: r.output };
  }

  /** Starts nginx (after nginx -t). Resolves to { ok, output } when the master pid is seen or the start failed. */
  async start(listen = []) {
    if (this.state === 'running' && this.masterPid()) return { ok: true, output: `nginx already running (pid ${this.pid})`, pid: this.pid };
    const t = this.test();
    if (!t.ok) {
      this.state = 'failed';
      this.error = t.output;
      this.onChange();
      return { ok: false, output: t.output };
    }
    this.listen = listen;
    this.state = 'starting';
    this.error = '';
    this.stderrTail = [];
    this.onChange();
    const child = spawn(this.exe, [...this.argsPrefix, ...this.pair()], { windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
    this.child = child;
    const tail = (chunk) => {
      for (const line of String(chunk).split(/\r?\n/)) if (line.trim()) { this.stderrTail.push(line); if (this.stderrTail.length > 20) this.stderrTail.shift(); this.log(`nginx: ${line}`); }
    };
    child.stdout.on('data', tail);
    child.stderr.on('data', tail);
    child.on('error', (err) => { tail(err.message); });
    const exited = new Promise((resolve) => child.on('exit', (code, signal) => resolve({ code, signal })));
    child.on('exit', (code) => {
      if (this.child === child) this.child = null;
      // Linux: the launcher exits 0 once the master daemonised; Windows: the console child is the master and its exit means stopped.
      if (code !== 0 && code !== null) {
        const wasRunning = this.state === 'running';
        this.state = 'failed';
        this.error = this.stderrTail.join('\n') || (wasRunning ? `nginx (pid ${this.pid}) exited with code ${code} — see the error log` : `nginx exited with code ${code} before writing its pid file`);
        if (wasRunning) this.log(this.error);
        this.pid = null;
        if (this.timer) { clearInterval(this.timer); this.timer = null; }
        this.onChange();
      } else this.poll();
    });
    const deadline = Date.now() + START_WAIT_MS;
    while (Date.now() < deadline) {
      const pid = this.masterPid();
      if (pid) {
        this.pid = pid;
        this.state = 'running';
        this.log(`nginx started (master pid ${pid}) on ${listen.join(', ') || 'the addresses of lab.conf'}`);
        this.watch();
        this.onChange();
        return { ok: true, output: this.stderrTail.join('\n'), pid };
      }
      if (this.state === 'failed') break;
      await Promise.race([exited, new Promise((r) => setTimeout(r, 150))]);
      if (this.state === 'failed') break;
    }
    if (this.state !== 'failed') {
      this.state = 'failed';
      this.error = this.stderrTail.join('\n') || 'nginx did not write its pid file within 4 s';
    }
    this.log(`nginx did not start — ${this.error.split('\n').pop()}`);
    this.onChange();
    return { ok: false, output: this.error };
  }

  /** Follows the master pid every second: a master that vanishes turns the state red. */
  watch() {
    if (this.timer) clearInterval(this.timer);
    this.timer = setInterval(() => this.poll(), 1000);
    this.timer.unref?.();
  }

  poll() {
    const pid = this.masterPid();
    if (pid) {
      if (this.state !== 'running') { this.state = 'running'; this.pid = pid; this.onChange(); }
      return;
    }
    if (this.state === 'running') {
      this.state = this.stopping ? 'off' : 'failed';
      if (!this.stopping) { this.error = `nginx master ${this.pid} is gone (killed by hand, or it exited — see the error log)`; this.log(this.error); }
      this.pid = null;
      this.onChange();
      if (this.timer) { clearInterval(this.timer); this.timer = null; }
    }
  }

  async stop() {
    const pid = this.masterPid() ?? this.pid;
    this.stopping = true;
    if (pid) {
      this.run(['-s', 'stop', ...this.pair()]);
      await new Promise((r) => setTimeout(r, STOP_GRACE_MS));
      if (this.masterPid()) {
        if (this.platform === 'win32') spawnSync('taskkill', ['/PID', String(pid), '/T', '/F'], { windowsHide: true });
        else { try { process.kill(pid, 'SIGKILL'); } catch { /* gone */ } }
        this.log(`nginx master ${pid} did not stop on -s stop — killed`);
      } else this.log(`nginx stopped (pid ${pid})`);
    }
    if (this.timer) { clearInterval(this.timer); this.timer = null; }
    this.child = null;
    this.pid = null;
    this.state = 'off';
    this.error = '';
    this.stopping = false;
    this.onChange();
    return { ok: true, output: pid ? `stopped pid ${pid}` : 'nginx was not running' };
  }

  reload() {
    if (!this.masterPid()) return { ok: false, output: 'nginx is not running' };
    const r = this.run(['-s', 'reload', ...this.pair()]);
    this.log(`nginx -s reload: ${r.ok ? 'sent' : r.output}`);
    return { ok: r.ok, output: r.output || 'reload signal sent' };
  }

  snapshot() {
    return { state: this.state, source: 'runner', pid: this.pid, listen: this.listen, test: this.lastTest, error: this.error, stderrTail: this.stderrTail };
  }
}
