/**
 * The per-run session folder (PLAN.md §4.3): <sessions_dir>/YYYYMMDD-HHmmss/
 * with flows.jsonl (the addon's), flows.mitm, sslkeys.log, dns.jsonl (M2),
 * the rendered lab.conf, nginx-T.txt, and nginx's access and error logs copied
 * in at session end. Also the listing GET /sessions reads and the safe file
 * access of GET /sessions/<stamp>/<file>.
 */
import { copyFileSync, existsSync, mkdirSync, readdirSync, statSync, createReadStream, readFileSync, writeFileSync } from 'node:fs';
import { basename, join, resolve, sep } from 'node:path';
import { createInterface } from 'node:readline';

export const STAMP_RE = /^\d{8}-\d{6}$/;

export function stampOf(date = new Date()) {
  const p = (n, w = 2) => String(n).padStart(w, '0');
  return `${date.getFullYear()}${p(date.getMonth() + 1)}${p(date.getDate())}-${p(date.getHours())}${p(date.getMinutes())}${p(date.getSeconds())}`;
}

/** Creates a new session folder under sessionsDir and returns its path (a second one in the same second gets a suffix). */
export function newSessionDir(sessionsDir, date = new Date()) {
  mkdirSync(sessionsDir, { recursive: true });
  let stamp = stampOf(date);
  let dir = join(sessionsDir, stamp);
  for (let i = 2; existsSync(dir); i++) { stamp = `${stampOf(date)}-${i}`; dir = join(sessionsDir, stamp); }
  mkdirSync(dir);
  return dir;
}

/** The newest session folder, or null. */
export function newestSessionDir(sessionsDir) {
  const list = listSessions(sessionsDir);
  return list.length ? list[0].dir : null;
}

/** Counts the lines of a JSONL file without reading it whole. */
export async function countLines(path) {
  if (!existsSync(path)) return 0;
  let n = 0;
  const rl = createInterface({ input: createReadStream(path), crlfDelay: Infinity });
  for await (const line of rl) if (line.trim()) n++;
  return n;
}

/** [{ dir, stamp, startedAt, flows, dns, apdus, bytes }] newest first (cheap: line counts only on request, see describeSession). */
export function listSessions(sessionsDir) {
  if (!existsSync(sessionsDir)) return [];
  return readdirSync(sessionsDir, { withFileTypes: true })
    .filter((d) => d.isDirectory() && /^\d{8}-\d{6}(-\d+)?$/.test(d.name))
    .map((d) => {
      const dir = join(sessionsDir, d.name);
      const m = /^(\d{4})(\d{2})(\d{2})-(\d{2})(\d{2})(\d{2})/.exec(d.name);
      const startedAt = new Date(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]).getTime();
      let bytes = 0;
      const files = {};
      for (const f of readdirSync(dir)) {
        try { const s = statSync(join(dir, f)); if (s.isFile()) { bytes += s.size; files[f] = s.size; } } catch { /* vanished */ }
      }
      return { dir, stamp: d.name, startedAt, bytes, files };
    })
    .sort((a, b) => b.stamp.localeCompare(a.stamp));
}

/** The listing entry with its line counts (flows, dns, apdus). */
export async function describeSession(entry) {
  return {
    ...entry,
    flows: await countLines(join(entry.dir, 'flows.jsonl')),
    dns: await countLines(join(entry.dir, 'dns.jsonl')),
    apdus: await countLines(join(entry.dir, 'apdus.jsonl')),
  };
}

/**
 * The absolute path of <sessionsDir>/<stamp>/<file>, or null when stamp or
 * file try to leave the folder ("..", an absolute path, a separator in file).
 */
export function sessionFilePath(sessionsDir, stamp, file) {
  if (!/^\d{8}-\d{6}(-\d+)?$/.test(stamp)) return null;
  if (typeof file !== 'string' || !file || file.includes('/') || file.includes('\\') || file === '.' || file === '..' || file !== basename(file)) return null;
  const root = resolve(sessionsDir, stamp);
  const path = resolve(root, file);
  if (path !== join(root, file) || !path.startsWith(root + sep)) return null;
  return path;
}

/** The time of one nginx log line: the JSON access log's ts, or the error log's "YYYY/MM/DD HH:MM:SS" (local time); null when neither. */
export function nginxLineTime(line) {
  if (line.startsWith('{')) {
    try { const t = Date.parse(JSON.parse(line).ts); return Number.isNaN(t) ? null : t; } catch { return null; }
  }
  const m = /^(\d{4})\/(\d{2})\/(\d{2}) (\d{2}):(\d{2}):(\d{2}) /.exec(line);
  return m ? new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6])).getTime() : null;
}

/**
 * Copies nginx's logs into the session at its end, under the names PLAN §4.3 gives. nginx's files grow across
 * sessions (the prefix's logs/ is never truncated), so with `since` (ms, the session's start) only the lines of this
 * session are written — one second of tolerance, and lines without a timestamp follow the line before them.
 */
export function archiveNginxLogs(nginxPrefix, sessionDir, since = null) {
  const copied = [];
  for (const [from, to] of [['esipa.json.log', 'nginx-access.json.log'], ['error.log', 'nginx-error.log']]) {
    const src = join(nginxPrefix, 'logs', from);
    if (!existsSync(src) || !existsSync(sessionDir)) continue;
    try {
      if (since === null) { copyFileSync(src, join(sessionDir, to)); copied.push(to); continue; }
      const out = [];
      let keep = false;
      for (const line of readFileSync(src, 'utf8').split(/\r?\n/)) {
        if (!line) continue;
        const t = nginxLineTime(line);
        if (t !== null) keep = t >= since - 1000;
        if (keep) out.push(line);
      }
      writeFileSync(join(sessionDir, to), out.length ? out.join('\n') + '\n' : '');
      copied.push(to);
    } catch { /* nginx may hold it; the live tail already captured it */ }
  }
  return copied;
}
