/**
 * Runs mitmdump for the proxy bridge (PLAN.md §4.2 "Interactions" and
 * "Failure mode — mitmdump is down", Appendix A.2): the reverse-mode command
 * line with the esipa_tap.py addon, MITMPROXY_SSLKEYLOGFILE in the session
 * folder, stdout and stderr read line by line into log events (the
 * PyInstaller build is unbuffered) and appended to <session>/mitmdump.log,
 * an unexpected exit turned into state 'failed' with the exit code and the
 * last 20 stderr lines, and the automatic restart ([mitm] restart = auto: at
 * most 3 times, 2 s, 4 s, 8 s back-off) after which the runner gives up and
 * nginx keeps running so that the APDU plane still shows how the IPAe retries.
 *
 * Stopping: child.kill() is abrupt on Windows and Python may have a child,
 * so the runner sends the kill, waits 1.5 s and runs taskkill /PID <pid> /T /F.
 */
import { spawn } from 'node:child_process';
import { appendFileSync } from 'node:fs';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

const STOP_GRACE_MS = 1500;
const DEFAULT_BACKOFF_MS = [2000, 4000, 8000];
const SETTLE_MS = 1500;

/** The mitmdump arguments of A.2 for one session (the executable is separate). */
export function mitmArgs({ upstream, listen, sni, sessionDir, bridgeUrl, trustedCa, tcpTimeoutS = 600, addon, web = false }) {
  const args = [
    '--mode', `reverse:${upstream}@${listen}`,
    '--set', 'keep_host_header=true',
    '--set', `esipa_sni=${sni}`,
    '--set', `esipa_dir=${sessionDir}`,
    '--set', `esipa_bridge=${bridgeUrl}`,
    '--set', `ssl_verify_upstream_trusted_ca=${trustedCa}`,
    '--set', 'upstream_cert=false',
    '--set', 'http2=false',
    '--set', 'connection_strategy=lazy',
    '--set', 'body_size_limit=8m',
    '--set', `tcp_timeout=${tcpTimeoutS}`,
    '-s', addon,
    '-w', `+${join(sessionDir, 'flows.mitm')}`,
    '--set', 'flow_detail=1',
  ];
  if (web) args.push('--web-port', '8081', '--no-web-open-browser');
  return args;
}

export class MitmRunner {
  /**
   * @param {{ exe: string, argsPrefix?: string[], log?: (line: string) => void, onChange?: () => void, platform?: string, backoffMs?: number[], restart?: boolean }} opts
   */
  constructor({ exe, argsPrefix = [], log = () => undefined, onChange = () => undefined, platform = process.platform, backoffMs = DEFAULT_BACKOFF_MS, restart = true }) {
    this.exe = exe;
    this.argsPrefix = argsPrefix;
    this.log = log;
    this.onChange = onChange;
    this.platform = platform;
    this.backoffMs = backoffMs;
    this.restart = restart;
    this.state = 'off';          // off | starting | running | failed
    this.pid = null;
    this.child = null;
    this.args = [];
    this.env = {};
    this.sessionDir = null;
    this.restarts = 0;
    this.lastExit = null;        // { code, signal, at }
    this.stderrTail = [];
    this.error = '';
    this.stopping = false;
    this.restartTimer = null;
  }

  /** Starts mitmdump with the given arguments; resolves once it has run for 1.5 s (or failed before). */
  start({ args, env = {}, sessionDir, keylog = true, fresh = true }) {
    if (this.child) return Promise.resolve({ ok: true, output: `mitmdump already running (pid ${this.pid})`, pid: this.pid });
    if (fresh) this.restarts = 0;
    this.args = args;
    this.sessionDir = sessionDir;
    this.env = { ...process.env, ...env };
    if (keylog && sessionDir) this.env.MITMPROXY_SSLKEYLOGFILE = join(sessionDir, 'sslkeys.log');
    else delete this.env.MITMPROXY_SSLKEYLOGFILE;
    this.state = 'starting';
    this.error = '';
    this.stderrTail = [];
    this.stopping = false;
    this.onChange();
    const child = spawn(this.exe, [...this.argsPrefix, ...args], { windowsHide: true, env: this.env, stdio: ['ignore', 'pipe', 'pipe'] });
    this.child = child;
    this.pid = child.pid ?? null;
    this.log(`mitmdump starting (pid ${this.pid}): ${this.exe} ${args.join(' ')}`);
    const onLine = (line) => {
      // mitmproxy logs its startup errors on stdout ("failed to listen on … address already in use"), so the tail keeps both streams.
      this.stderrTail.push(line);
      if (this.stderrTail.length > 20) this.stderrTail.shift();
      this.log(`mitm: ${line}`);
      if (this.sessionDir) { try { appendFileSync(join(this.sessionDir, 'mitmdump.log'), line + '\n'); } catch { /* folder gone */ } }
    };
    this.attach(child.stdout, onLine);
    this.attach(child.stderr, onLine);
    child.on('error', (err) => { onLine(`cannot start ${this.exe}: ${err.message}`); });
    return new Promise((resolve) => {
      let settled = false;
      const settle = setTimeout(() => {
        if (settled) return;
        settled = true;
        this.state = 'running';
        this.log(`mitmdump running (pid ${this.pid})`);
        this.onChange();
        resolve({ ok: true, output: this.stderrTail.join('\n'), pid: this.pid });
      }, SETTLE_MS);
      child.on('exit', (code, signal) => {
        clearTimeout(settle);
        if (this.child === child) this.child = null;
        this.lastExit = { code, signal, at: Date.now() };
        const wasStopping = this.stopping;
        this.pid = null;
        if (wasStopping) {
          this.state = 'off';
          this.onChange();
          if (!settled) { settled = true; resolve({ ok: false, output: 'stopped' }); }
          return;
        }
        this.state = 'failed';
        this.error = this.describeExit(code, signal);
        this.log(this.error);
        this.onChange();
        if (!settled) { settled = true; resolve({ ok: false, output: this.error }); }
        this.scheduleRestart();
      });
    });
  }

  describeExit(code, signal) {
    const tail = this.stderrTail.join('\n');
    const addr = /address already in use|only one usage of each socket address|EADDRINUSE|failed to listen on/i.test(tail);
    const listen = (this.args.find((a) => a.startsWith('reverse:')) ?? '').split('@')[1] ?? '';
    if (addr) return `mitmdump exited (code ${code ?? signal}) — \`Address already in use\` on ${listen}: another mitmdump or a dev server holds ${listen.split(':').pop()}`;
    const last = this.stderrTail.filter((l) => !/^\s*$/.test(l) && !/Error logged during startup/.test(l)).pop() ?? '';
    return `mitmdump exited (code ${code ?? signal})${last ? ` — ${last}` : ''}`;
  }

  scheduleRestart() {
    if (!this.restart) { this.log('mitmdump not restarted ([mitm] restart = off) — Start mitmdump from the Proxy tab'); return; }
    if (this.restarts >= this.backoffMs.length) { this.log(`mitmdump gave up after ${this.restarts} restart(s); nginx keeps running — the eUICC gets 502 from nginx until mitmdump is started again`); return; }
    const delay = this.backoffMs[this.restarts];
    this.restarts++;
    this.log(`mitmdump restart ${this.restarts}/${this.backoffMs.length} in ${delay / 1000} s`);
    this.restartTimer = setTimeout(() => {
      this.restartTimer = null;
      if (this.stopping || this.child) return;
      void this.start({ args: this.args, env: {}, sessionDir: this.sessionDir, keylog: Boolean(this.env.MITMPROXY_SSLKEYLOGFILE), fresh: false });
    }, delay);
    this.restartTimer.unref?.();
  }

  attach(stream, onLine) {
    let buffer = '';
    stream.on('data', (chunk) => {
      buffer += chunk.toString('utf8');
      let i;
      while ((i = buffer.indexOf('\n')) >= 0) {
        const line = buffer.slice(0, i).replace(/\r$/, '');
        buffer = buffer.slice(i + 1);
        if (line.trim()) onLine(line);
      }
    });
    stream.on('end', () => { if (buffer.trim()) onLine(buffer); buffer = ''; });
  }

  async stop() {
    this.stopping = true;
    if (this.restartTimer) { clearTimeout(this.restartTimer); this.restartTimer = null; }
    const child = this.child;
    const pid = this.pid;
    if (child) {
      child.kill();
      await Promise.race([new Promise((r) => child.on('exit', r)), new Promise((r) => setTimeout(r, STOP_GRACE_MS))]);
      if (child.exitCode === null && child.signalCode === null) {
        if (this.platform === 'win32') spawnSync('taskkill', ['/PID', String(pid), '/T', '/F'], { windowsHide: true });
        else { try { process.kill(pid, 'SIGKILL'); } catch { /* gone */ } }
        this.log(`mitmdump ${pid} did not stop on kill — killed with its children`);
      } else this.log(`mitmdump stopped (pid ${pid})`);
    }
    this.child = null;
    this.pid = null;
    this.state = 'off';
    this.error = '';
    this.onChange();
    return { ok: true, output: pid ? `stopped pid ${pid}` : 'mitmdump was not running' };
  }

  snapshot() {
    return { state: this.state, source: 'runner', pid: this.pid, restarts: this.restarts, lastExit: this.lastExit, error: this.error, stderrTail: this.stderrTail, args: this.args };
  }
}
