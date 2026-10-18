#!/usr/bin/env node
/**
 * Checks the files copied from card-trace (PLAN.md §5, VENDORED.md).
 *
 * VENDORED.md holds one table row per copied file: the local path, the source
 * path in card-trace, whether the copy is verbatim (*) or carries recorded
 * edits (°), the SHA-256 of the source at the recorded commit and the SHA-256
 * of the local file. This script reads that table and reports drift:
 *
 *   npm run vendor:check                        the local files against their recorded SHA-256 (no checkout needed)
 *   npm run vendor:check -- <path-to-card-trace>   and the source files of that read-only checkout against theirs
 *   npm run vendor:check -- --record [<path>]   rewrites the SHA-256 columns from the files as they are now
 *                                               (after a deliberate edit, or after copying a newer card-trace)
 *   npm run vendor:check -- --copy <path>       copies every verbatim file from the checkout again
 *
 * A verbatim file whose local SHA-256 differs from the source's is reported; an
 * edited file is expected to differ from the source and must match its own
 * recorded SHA-256. Exit code 1 on any drift. card-trace itself is never written.
 */
import { createHash } from 'node:crypto';
import { copyFileSync, existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const MANIFEST = join(ROOT, 'VENDORED.md');

const sha256 = (path) => (existsSync(path) ? createHash('sha256').update(readFileSync(path)).digest('hex') : null);

/** The rows of VENDORED.md's table: { local, source, status, sourceSha, localSha, line }. */
export function parseManifest(text) {
  const rows = [];
  text.split(/\r?\n/).forEach((line, i) => {
    const m = /^\|\s*`([^`]+)`\s*\|\s*`([^`]+)`\s*\|\s*([*°])\s*\|\s*`?([0-9a-f]{64}|—)`?\s*\|\s*`?([0-9a-f]{64}|—)`?\s*\|/.exec(line);
    if (m) rows.push({ local: m[1], source: m[2], status: m[3], sourceSha: m[4] === '—' ? null : m[4], localSha: m[5] === '—' ? null : m[5], line: i });
  });
  return rows;
}

function rewriteManifest(text, rows) {
  const lines = text.split(/\r?\n/);
  for (const r of rows) {
    lines[r.line] = `| \`${r.local}\` | \`${r.source}\` | ${r.status} | \`${r.sourceSha ?? '—'}\` | \`${r.localSha ?? '—'}\` |`;
  }
  return lines.join('\n');
}

export function main(argv = process.argv.slice(2)) {
  let record = false;
  let copy = false;
  let checkout = null;
  for (const a of argv) {
    if (a === '--record') record = true;
    else if (a === '--copy') copy = true;
    else if (a.startsWith('-')) { console.error(`unknown option ${a}`); return 2; }
    else checkout = resolve(a);
  }
  if (copy && !checkout) { console.error('--copy needs the path of a card-trace checkout'); return 2; }
  const text = readFileSync(MANIFEST, 'utf8');
  const rows = parseManifest(text);
  if (!rows.length) { console.error('VENDORED.md: no table row found'); return 2; }
  if (checkout && !existsSync(join(checkout, 'src'))) { console.error(`${checkout}: not a card-trace checkout (no src/)`); return 2; }

  let drift = 0;
  for (const r of rows) {
    const localPath = join(ROOT, r.local);
    const sourcePath = checkout ? join(checkout, r.source) : null;
    if (copy && r.status === '*') {
      copyFileSync(sourcePath, localPath);
      console.log(`copied  ${r.local}`);
    }
    const local = sha256(localPath);
    const source = sourcePath ? sha256(sourcePath) : null;
    if (record) {
      r.localSha = local;
      if (source) r.sourceSha = source;
      continue;
    }
    const problems = [];
    if (!local) problems.push('local file missing');
    else if (r.localSha && local !== r.localSha) problems.push(r.status === '*' ? 'local copy changed since it was recorded' : 'edited file changed since its edits were recorded');
    if (sourcePath) {
      if (!source) problems.push('source file missing in the checkout');
      else if (r.sourceSha && source !== r.sourceSha) problems.push('card-trace source changed since the recorded commit (upstream drift)');
      if (source && local && r.status === '*' && source !== local) problems.push('verbatim copy differs from the source');
      if (source && local && r.status === '°' && source === local) problems.push('marked as edited but identical to the source');
    }
    if (problems.length) { drift++; console.log(`DRIFT   ${r.local} (${r.status}): ${problems.join('; ')}`); }
    else console.log(`ok      ${r.local} (${r.status === '*' ? 'verbatim' : 'edited, as recorded'})`);
  }
  if (record) {
    writeFileSync(MANIFEST, rewriteManifest(text, rows));
    console.log(`VENDORED.md: SHA-256 columns rewritten for ${rows.length} file(s)${checkout ? ' (source and local)' : ' (local only)'}`);
    return 0;
  }
  console.log(drift ? `${drift} file(s) drifted` : `${rows.length} file(s) match VENDORED.md`);
  return drift ? 1 : 0;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) process.exitCode = main();
