/**
 * INI files in card-trace's syntax, kept with their comments.
 *
 *   key = value        ; or # starts a comment, also at the end of a value line
 *   [section]
 *
 * parseIni() gives { section: { key: value } } (keys before the first [section]
 * land in ''); setIniValue() changes one value in the text itself, so a file
 * written back keeps its comments, blank lines and key order — the diff is the
 * one edited line (PLAN.md §4.3, POST /config and POST /network).
 */

export function parseIni(text) {
  const ini = {};
  let section = '';
  for (const raw of String(text).split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith(';') || line.startsWith('#')) continue;
    const sec = /^\[(.+)\]$/.exec(line);
    if (sec) { section = sec[1].trim(); ini[section] ||= {}; continue; }
    const eq = line.indexOf('=');
    if (eq < 1) continue;
    const key = line.slice(0, eq).trim();
    ini[section] ||= {};
    ini[section][key] = stripComment(line.slice(eq + 1));
  }
  return ini;
}

/** The value part of a key line without its trailing comment and spaces. */
function stripComment(value) {
  const cut = value.search(/[;#]/);
  return (cut >= 0 ? value.slice(0, cut) : value).trim();
}

export function iniGet(ini, section, key, fallback = '') {
  const v = ini?.[section]?.[key];
  return v === undefined || v === '' ? fallback : v;
}

/**
 * Returns the text with [section] key set to value. The key line keeps its
 * alignment and its comment; a missing key is appended to its section, a
 * missing section at the end. Line endings of the file are kept.
 */
export function setIniValue(text, section, key, value) {
  const eol = text.includes('\r\n') ? '\r\n' : '\n';
  const lines = String(text).split(/\r?\n/);
  let current = '';
  let sectionStart = -1;
  let sectionEnd = -1;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    const sec = /^\[(.+)\]$/.exec(line);
    if (sec) {
      if (current === section && sectionStart >= 0 && sectionEnd < 0) sectionEnd = i;
      current = sec[1].trim();
      if (current === section) sectionStart = i;
      continue;
    }
    if (current !== section) continue;
    if (!line || line.startsWith(';') || line.startsWith('#')) continue;
    const m = /^(\s*)([^=;#]+?)(\s*=\s*)([^;#]*?)(\s*)((?:[;#].*)?)$/.exec(lines[i]);
    if (!m || m[2].trim() !== key) continue;
    const pad = m[4].length + m[5].length;                     // keep the comment column when the new value fits
    const padded = value.length < pad && m[6] ? value + ' '.repeat(pad - value.length) : value + (m[6] ? ' ' : '');
    lines[i] = m[1] + m[2] + m[3] + (m[6] ? padded : value) + m[6];
    return lines.join(eol);
  }
  const newLine = `${key} = ${value}`;
  if (sectionStart < 0) {
    while (lines.length && lines[lines.length - 1].trim() === '') lines.pop();
    lines.push('', `[${section}]`, newLine);
  } else {
    let at = sectionEnd < 0 ? lines.length : sectionEnd;
    while (at > sectionStart + 1 && lines[at - 1].trim() === '') at--;
    lines.splice(at, 0, newLine);
  }
  return lines.join(eol);
}
