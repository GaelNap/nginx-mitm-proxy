/**
 * What the two local bridges share (PLAN.md §4.3): the contract card-trace's
 * pcsc-bridge.mjs established, so that a page talks to both the same way.
 *
 * - which web pages may use a bridge: pages served from this computer always,
 *   any other origin only when allowed (--allow <origin>, the *_ORIGINS
 *   environment variable, a line of the gitignored allowed-origins file, or
 *   "y" typed in the bridge window); a refused page gets
 *   403 { error: "ORIGIN_NOT_ALLOWED", origin, prompt, message } with CORS
 *   headers so that it can read why; a request not addressed to loopback is
 *   refused outright (DNS rebinding);
 * - BridgeError(status, error, message, code) and the JSON error shape;
 * - CORS headers echoing the origin, plus Access-Control-Allow-Private-Network;
 * - Server-Sent Events written as "id: <seq>\nevent: <kind>\ndata: <json>\n\n";
 * - the elevation check of Windows (token integrity level).
 */
import { appendFileSync, readFileSync, statSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { spawn } from 'node:child_process';

export class BridgeError extends Error {
  constructor(status, error, message, code) {
    super(message);
    this.status = status;
    this.error = error;
    this.code = code;
  }
}

/** Host names that resolve to this computer — *.localhost too, as browsers do. */
export function isLoopback(hostname) {
  const h = String(hostname).toLowerCase();
  return h === 'localhost' || h.endsWith('.localhost') || h === '[::1]' || /^127(?:\.\d{1,3}){3}$/.test(h);
}

/**
 * "https://Host.example:443/path" → "https://host.example"; a pattern
 * "https://*.example.com[:port]" is kept as it is; null for anything else
 * ("*", "null", a file: URL…), which can never be allowed.
 */
export function normalizeOrigin(text) {
  const value = String(text ?? '').trim().replace(/\/+$/, '');
  if (!value) return null;
  const pattern = /^(https?):\/\/\*\.([a-z0-9.-]+)(?::(\d+))?$/i.exec(value);
  if (pattern) {
    const scheme = pattern[1].toLowerCase();
    const defaultPort = scheme === 'https' ? '443' : '80';
    return `${scheme}://*.${pattern[2].toLowerCase()}${pattern[3] && pattern[3] !== defaultPort ? `:${pattern[3]}` : ''}`;
  }
  try {
    const url = new URL(value);
    return url.protocol === 'http:' || url.protocol === 'https:' ? url.origin : null;
  } catch {
    return null;
  }
}

export function originMatches(entry, origin) {
  if (!entry.includes('*')) return entry === origin;
  let url;
  try {
    url = new URL(origin);
  } catch {
    return false;
  }
  const [scheme, rest] = entry.split('://*.');
  const [suffix, port = ''] = rest.split(':');
  return url.protocol === `${scheme}:` && url.port === port && url.hostname.endsWith(`.${suffix}`);
}

/**
 * The allow-list of one bridge. `tag` prefixes the console lines ("[proxy]"),
 * `file` is the gitignored allowed-origins file next to the bridge, `what` is
 * what the page would get ("the proxy and its records").
 */
export class OriginGuard {
  constructor({ tag, file, envVar, argv = process.argv.slice(2), what, canAsk = Boolean(process.stdin.isTTY), onShutdown = () => process.exit(0) }) {
    this.tag = tag;
    this.file = file;
    this.what = what;
    this.canAsk = canAsk;
    this.onShutdown = onShutdown;
    this.sessionOrigins = new Set();
    this.refused = new Map();
    this.askQueue = [];
    this.asking = false;
    this.cache = { mtimeMs: -1, origins: [] };
    this.rest = [];
    const argOrigins = [];
    for (let i = 0; i < argv.length; i++) {
      const arg = argv[i];
      if (arg === '--allow' && i + 1 < argv.length) argOrigins.push(argv[++i]);
      else if (arg.startsWith('--allow=')) argOrigins.push(arg.slice('--allow='.length));
      else if (arg === '--allow') console.warn(`${tag} --allow needs an origin, e.g. --allow https://esipaxplorer.example.com`);
      else this.rest.push(arg);
    }
    this.fixed = [
      ...this.normalizeAll((process.env[envVar] ?? '').split(','), envVar),
      ...this.normalizeAll(argOrigins, '--allow'),
    ];
  }

  normalizeAll(entries, source) {
    const origins = [];
    for (const entry of entries) {
      if (!String(entry ?? '').trim()) continue;
      const origin = normalizeOrigin(entry);
      if (origin) origins.push(origin);
      else console.warn(`${this.tag} ${source}: "${entry}" is not a web page origin (https://host[:port], or https://*.domain) — ignored`);
    }
    return origins;
  }

  /** The origins of the allowed-origins file, read again whenever the file changes. */
  fileOrigins() {
    let mtimeMs;
    try {
      mtimeMs = statSync(this.file).mtimeMs;
    } catch {
      return [];
    }
    if (mtimeMs !== this.cache.mtimeMs) {
      let text = '';
      try {
        text = readFileSync(this.file, 'utf8');
      } catch (err) {
        console.warn(`${this.tag} cannot read ${this.file}: ${err.message}`);
      }
      const lines = text.split(/\r?\n/).map((line) => line.replace(/#.*$/, '').trim());
      this.cache = { mtimeMs, origins: this.normalizeAll(lines, this.file) };
    }
    return this.cache.origins;
  }

  isAllowed(origin) {
    let url;
    try {
      url = new URL(origin);
    } catch {
      return false; // "null": a file opened from disk, a sandboxed frame — never allowed
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return false;
    if (isLoopback(url.hostname)) return true;
    return [...this.fixed, ...this.sessionOrigins, ...this.fileOrigins()].some((entry) => originMatches(entry, url.origin));
  }

  /**
   * Why a request is refused ('host' | 'origin'), or null when it may go on.
   * Requests without an Origin do not come from a page's script (curl, the
   * addon's POST /ingest, the address bar) and are let through.
   */
  refusalOf(req) {
    let hostname;
    try {
      hostname = new URL(`http://${req.headers.host ?? ''}`).hostname;
    } catch {
      return 'host';
    }
    if (!isLoopback(hostname)) return 'host';
    const origin = req.headers.origin;
    return !origin || this.isAllowed(origin) ? null : 'origin';
  }

  /** Notes a refused page (once) and says where it stands: 'asking' | 'declined' | 'unavailable' | 'no-origin'. */
  noteRefused(origin) {
    const known = this.refused.get(origin);
    if (known) return known;
    if (this.refused.size >= 200) return 'unavailable';
    let state;
    if (normalizeOrigin(origin) === null) {
      state = 'no-origin';
      console.warn(`${this.tag} refused a page without a usable origin (${origin}) — a file opened from disk or a sandboxed frame: serve esipaXplorer from a web server (npm run dev, or the deployed site).`);
    } else {
      console.warn(`${this.tag} refused ${origin}: only pages served from this computer may use the bridge until you allow others.`);
      if (this.canAsk && this.askQueue.length < 3) {
        state = 'asking';
        this.askQueue.push(origin);
        setImmediate(() => this.askNext());
      } else {
        state = 'unavailable';
        console.warn(`${this.tag} to allow it, start the bridge with --allow ${origin} (or add that line to ${this.file})`);
      }
    }
    this.refused.set(origin, state);
    return state;
  }

  askNext() {
    if (this.asking || this.askQueue.length === 0) return;
    const origin = this.askQueue.shift();
    if (this.isAllowed(origin)) {
      this.refused.delete(origin);
      this.askNext();
      return;
    }
    this.asking = true;
    let answered = false;
    const rl = createInterface({ input: process.stdin, output: process.stdout });
    rl.on('SIGINT', this.onShutdown);
    rl.on('close', () => {
      if (answered) return;
      this.asking = false;
      this.refused.set(origin, 'unavailable');
    });
    rl.question(`${this.tag} allow ${origin} to use ${this.what}? [y/N] `, (answer) => {
      answered = true;
      rl.close();
      this.asking = false;
      if (/^\s*y(?:es)?\s*$/i.test(answer)) this.allow(origin);
      else {
        this.refused.set(origin, 'declined');
        console.log(`${this.tag} ${origin} stays refused — restart the bridge to be asked again.`);
      }
      this.askNext();
    });
  }

  allow(origin) {
    this.refused.delete(origin);
    try {
      let prefix = '';
      try {
        const text = readFileSync(this.file, 'utf8');
        if (text.length > 0 && !text.endsWith('\n')) prefix = '\n';
      } catch {
        prefix =
          `# Web pages served from other sites that may use this bridge, one origin per line\n` +
          '# (https://host[:port], or https://*.domain for its subdomains). The bridge adds a line\n' +
          '# when you answer "y" in its window; delete a line to refuse that page again.\n';
      }
      appendFileSync(this.file, `${prefix}${origin}\n`);
      this.cache = { mtimeMs: -1, origins: [] };
      console.log(`${this.tag} allowed ${origin} — remembered in ${this.file}`);
    } catch (err) {
      this.sessionOrigins.add(origin);
      console.log(`${this.tag} allowed ${origin} until the bridge stops (cannot save it in ${this.file}: ${err.message})`);
    }
  }

  refusalMessage(origin, prompt) {
    switch (prompt) {
      case 'asking':
        return `This page (${origin}) is not served from this computer. The bridge window asks whether to allow it: type y and press Enter there.`;
      case 'declined':
        return `This page (${origin}) was refused in the bridge window. Restart the bridge to be asked again, or start it with --allow ${origin}.`;
      case 'no-origin':
        return 'This page has no origin (a file opened from disk?): serve esipaXplorer from a web server.';
      default:
        return `Only pages served from this computer may use the bridge. Start it with --allow ${origin} to allow this one.`;
    }
  }

  /** The console lines of a bridge that just started listening. */
  announce() {
    const others = [...new Set([...this.fixed, ...this.fileOrigins()])];
    console.log(`${this.tag} pages served from this computer may use it${others.length ? `, and pages from ${others.join(', ')}` : ''}`);
    console.log(this.canAsk ? `${this.tag} a page from another site is asked about here` : `${this.tag} start the bridge with --allow <origin> to admit a page from another site`);
  }
}

// ---- HTTP helpers

export function corsHeaders(req) {
  const headers = { Vary: 'Origin' };
  if (req.headers.origin) {
    headers['Access-Control-Allow-Origin'] = req.headers.origin;
    headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS';
    headers['Access-Control-Allow-Headers'] = 'Content-Type, Last-Event-ID';
    if (req.headers['access-control-request-private-network'] === 'true') {
      headers['Access-Control-Allow-Private-Network'] = 'true';
    }
  }
  return headers;
}

export function sendJson(req, res, status, body) {
  res.writeHead(status, { ...corsHeaders(req), 'Content-Type': 'application/json' });
  res.end(JSON.stringify(body));
}

export function sendText(req, res, status, text, type = 'text/plain') {
  res.writeHead(status, { ...corsHeaders(req), 'Content-Type': type });
  res.end(text);
}

export function sendError(req, res, err) {
  if (err instanceof BridgeError) {
    sendJson(req, res, err.status, { error: err.error, code: err.code, message: err.message });
  } else {
    sendJson(req, res, 500, { error: 'BRIDGE_ERROR', message: err instanceof Error ? err.message : String(err) });
  }
}

/** The request body as text, bounded by maxBytes (413 TOO_LARGE beyond). */
export function readRawBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(new BridgeError(413, 'TOO_LARGE', `request body larger than ${maxBytes} bytes`));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

/** The request body as JSON ({} when empty; 400 BAD_REQUEST when not JSON). */
export async function readJsonBody(req, maxBytes = 1 << 20) {
  const text = (await readRawBody(req, maxBytes)).toString('utf8');
  if (!text.trim()) return {};
  try {
    return JSON.parse(text);
  } catch {
    throw new BridgeError(400, 'BAD_REQUEST', 'the request body is not JSON');
  }
}

/** One SSE event: "id: <seq>\nevent: <kind>\ndata: <json>\n\n" (id omitted when undefined). */
export function sseText(event, data, id) {
  return `${id !== undefined ? `id: ${id}\n` : ''}event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
}

/** Opens an SSE response: CORS, text/event-stream, retry: 2000 as pcsc-bridge does. */
export function openSse(req, res) {
  res.writeHead(200, {
    ...corsHeaders(req),
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-cache',
    Connection: 'keep-alive',
  });
  res.write('retry: 2000\n\n');
}

/**
 * Windows: whether the process runs elevated, from its token's integrity level
 * (High S-1-16-12288 or System S-1-16-16384). cb(null) when whoami cannot tell;
 * never called on other platforms.
 */
export function checkElevation(cb) {
  if (process.platform !== 'win32') return;
  let output = '';
  const child = spawn('whoami', ['/groups', '/fo', 'csv', '/nh'], { windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'] });
  child.stdout.on('data', (chunk) => { output += chunk; });
  child.on('error', () => cb(null));
  child.on('close', (code) => cb(code === 0 ? /"S-1-16-(12288|16384)"/.test(output) : null));
}
