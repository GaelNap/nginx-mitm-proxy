# Local bridges

A browser cannot start nginx or mitmproxy, read a session folder, tail a log
file, answer DNS queries or drive a smart card reader by itself, so two small
zero-dependency Node helpers run next to the web app, one per live source, so
that a restart of one never takes the other down:

- [`proxy-bridge.mjs`](#proxy-local-bridge) for the proxy side — **Start the
  proxy** in the web app, the ESipa exchanges and the Proxy tab (port 8734);
- `cat-bridge.mjs` for the card side — **Connect the eUICC…**, the Network and
  APDU tabs (port 8735; milestone M3, not written yet).

Both follow the contract of comXplorer's `pcsc-bridge.mjs`: they listen on
`127.0.0.1` only, let pages served from this computer in, refuse any other
page until it is allowed, answer `403 { error: "ORIGIN_NOT_ALLOWED", origin,
prompt, message }` so that the page can say what to do, echo the page's origin
in the CORS headers (with `Access-Control-Allow-Private-Network`), stream
Server-Sent Events, carry their version in `GET /state` so that a page newer
than a running bridge asks for a restart, and print a plain-text banner on any
other path.

## Proxy local bridge

### Start the bridge

```
node local-bridge/proxy-bridge.mjs
```

or double-click `start-proxy-bridge.bat` on Windows (it does not ask for
administrator rights — nothing here needs them; `PROXY_BRIDGE_ELEVATE=1` asks
once for the optional `netsh` / Npcap helpers of later milestones). It listens
on `http://127.0.0.1:8734` (`PROXY_BRIDGE_PORT` changes the port; the web app
reads the matching `VITE_PROXY_BRIDGE_URL` at build time). It reads
`local-bridge/lab.ini` (`PROXY_BRIDGE_LAB_INI` names another file) for the
sessions folder, the nginx prefix whose `logs/` it tails, and the eIM
settings it reports.

The bridge starts and stops nginx, mitmdump and its own DNS responder
(`POST /start`, `/stop`, `/nginx/*`, `/mitm/*`, `/dns/*`, below);
`start-proxy.bat` remains the manual path and, when the bridge is running,
asks it for the session folder (`POST /session/new`) and points the addon at
`POST /ingest`.

### How it works

- `GET /state` — the snapshot: `version` (1), `elevated`, `session { dir,
  startedAt }`, `nginx { state, pid }` (in M1 from nginx's pid file in
  `<prefix>/logs/`), `mitm { state, listen, upstream, sni, addonSeenAt,
  addonSilentMs, addonState }`, `dns` (M2), `consistency` (the `ko` / `warn`
  lines: `bind_ip` against `network.ini [bearer] dns` and `proxy_ip`, a stale
  `lab.conf`, an addon that never reported), `lab` (the lab as `lab.ini`
  describes it — `bindIp`, `httpsPort`, `fqdn`, `eimId`, `upstream`,
  `adminProtocol`, `pkiDir`, `chain`, `curve`, `tls13`, `keepaliveS`,
  `mitmListen`, `dnsPort`, `nginxPrefix`, `nginxConf`, `repoRoot`,
  `sessionsDir` — with `servedChainFile` / `servedChainB64` (the certificates
  of the file nginx serves, base64 DER, leaf first) and `ciRootFile` /
  `ciRootB64`, read for the Lab setup dialog, the Wireshark card and the
  TLS & HTTP list), `flows { count, lastSeq, gaps, dropped }`,
  `logs { count }`, `clients`.
- `GET /events` — SSE: `retry: 2000`, a `state` event first and whenever the
  snapshot changes, then `flow` and `log` events, each with `id: <seq>`. A
  browser that reconnects sends `Last-Event-ID` and receives only the events
  it missed (5 000-event backlog). A `flow` event is one record of the addon
  (`phase` request, response or error) plus `via` (`post`, `file`,
  `nginx-log`); the page pairs them by `flowId`. A body over 256 kB is not in
  the event: `bodyTruncated: true` and `bodyFile` say so, and `GET /body`
  fetches it.
- `POST /ingest` — the addon's records (`schema: 1`). The bridge assigns the
  `seq`, de-duplicates by `flowId` + `phase`, and never writes `flows.jsonl`:
  the addon owns it. Any other `schema` is answered `409 SCHEMA_MISMATCH` and
  the log says to restart mitmdump. Records without an `Origin` header are
  let through (the addon is not a web page).
- `GET /flows?since=<seq>` — the exchanges (paired records) with a `seq` above
  `since`, for a page without SSE or after a long gap.
- `GET /body?flow=<flowId>&phase=request|response` — the exact bytes of one
  message, read back from the session's `flows.jsonl`, as
  `application/octet-stream`.
- `POST /session/new` — copies the session's lines of nginx's `esipa.json.log`
  and `error.log` (from the session's start; the files in `<prefix>/logs/`
  grow across sessions) into the current session folder (as
  `nginx-access.json.log` and `nginx-error.log`), then opens `<sessions_dir>\YYYYMMDD-HHMMSS\` and empties
  the in-memory backlog. With `Accept: text/plain` the answer is the folder's
  path alone (what `start-proxy.bat` reads). At start the bridge adopts the
  newest folder (or `--session <dir>`).
- `GET /sessions` — `[{ dir, stamp, startedAt, flows, dns, apdus, bytes,
  current }]`, newest first, for *Load session…*.
- `GET /sessions/<stamp>/<file>` — one file of a past session as on disk;
  `..`, separators and absolute paths are refused with `400 BAD_REQUEST`.
- `GET /config`, `POST /config` — `lab.ini` as `{ text, values }`; `POST` with
  `{ section, key, value }` (or `{ values: [...] }`) edits one line, keeps the
  comments, renders `nginx/conf/lab.conf` again and, with `bind_ip = auto`,
  writes the address into `network.ini [bearer]`.
- `POST /clear` — empties the in-memory backlog; the session folder is
  untouched.
- `POST /start` — the whole lab in order: the consistency check (`409
  CONSISTENCY` with the `ko` lines), `lab.conf` rendered from `lab.ini`
  (`409 LAB_INI`), `nginx -t` (`409 NGINX_TEST` with its output; nothing is
  started), a new session folder when the current one holds exchanges, the
  DNS responder (next component), mitmdump, then nginx. Answers
  `{ ok, session, nginx, mitm, hints }`. `POST /stop` takes them down in
  reverse and copies nginx's logs into the session folder.
- `POST /nginx/test` · `/start` · `/stop` · `/reload` — `nginx -t -p <prefix>
  -c <repository>/nginx/conf/nginx.conf` → `{ ok, output }`; the same pair to
  start (state from the master pid in `<prefix>/logs/nginx.pid`); `-s stop`
  then, after 1.5 s, `taskkill /PID <master> /T /F`; `-s reload` after a
  fresh render. `POST /nginx/debug { on }` renders the server-level
  `error_log … debug` and reloads (*Debug handshake*); `GET /nginx/effective`
  is `nginx -T`.
- `POST /mitm/start` · `/stop` — mitmdump with the command line of PLAN A.2
  (`MITMPROXY_SSLKEYLOGFILE` in the session folder, console lines into `log`
  events and `<session>/mitmdump.log`); an unexpected exit is named
  ("`Address already in use` on 127.0.0.1:8080…") and, with `[mitm] restart =
  auto`, followed by up to 3 restarts (2 s, 4 s, 8 s); nginx keeps running.
- `POST /dns/start` · `/stop` — the DNS responder on `[front] bind_ip`:`[dns]
  port` (never 0.0.0.0): `[eim] fqdn` A → `network.ini [bearer] proxy_ip`
  with TTL 60, AAAA → NOERROR/NODATA, every other name forwarded to `[dns]
  upstream` (`auto` = the DNS of the adapter that owns `bind_ip`; 1.1.1.1
  only when it has none, logged) with a 2 s SERVFAIL, shadow mode asking the
  upstream for the fqdn too and recording the answer it never uses, an
  optional TCP listener (`[dns] tcp = on`). Every query is a `dns` SSE event
  `{ id, from, dnsId, qname, qtype, answer, source, rcode, ttl, flags, ms,
  queryHex, answerHex, shadow }` and a line of `<session>/dns.jsonl`. A port
  held (EACCES / EADDRINUSE, SharedAccess on Windows) or a `bind_ip` that is
  not an address of this PC is answered `409` with the catalogue sentence.
- The snapshot's `hints` (and `nginx.hints`, `mitm.hints`) carry the port
  self-check: who holds TCP 443 / 8080 / 8734 / 8735 and UDP 53 (HTTP.sys,
  SharedAccess, another mitmdump…) and the Windows excluded port ranges, with
  the sentence of PLAN A.9 for each.

The addon's `flows.jsonl` is tailed too (`fs.watchFile` every 500 ms): a
record whose `POST /ingest` never arrived — bridge restarted, queue full — is
read from the file and shown once; `addonSeenAt` only moves on a real POST, so
the mitmproxy card can read "addon silent for 14 s" while the file still
feeds the view. nginx's access log (one JSON line per request) and error log
are tailed into `log` events; an access-log line with status 502 or 504 that
no ingest record claims within 2 s becomes a red row of its own
(`origin: "nginx"`: nginx could not reach mitmdump), while a 502 produced by
mitmproxy itself arrives as the addon's `error` record.

### Pages served from another site

Pages served from this computer (`localhost`, `*.localhost`, `127.0.0.1`)
may use the bridge right away. A page served from anywhere else — a deployed
esipaXplorer, a preview — is refused until you allow it:

- When such a page asks, the bridge names it in its window and asks
  `allow https://… to use the proxy records and nginx logs of this computer?
  [y/N]`. Type `y` and *Enter*. The answer is remembered in
  `local-bridge/proxy-allowed-origins.txt` (one origin per line, kept out of
  git); delete a line to refuse that page again.
- Or start the bridge with the page's origin:

  ```
  node local-bridge/proxy-bridge.mjs --allow https://esipaxplorer.example.com
  ```

  `PROXY_BRIDGE_ORIGINS` (comma separated) does the same, and a pattern such
  as `https://*.example.com` allows its subdomains.

### Troubleshooting

- **`cannot listen on 127.0.0.1:8734: EADDRINUSE`** — another proxy bridge is
  running; close its window.
- **"Restart the proxy bridge (older than this page)" in the web app** — the
  bridge was started before an update of the page: close its window and start
  it again.
- **`ingest refused: the addon writes schema 2, this bridge reads 1`** —
  mitmdump runs an `esipa_tap.py` newer or older than this bridge: restart
  mitmdump (`stop-proxy.bat`, `start-proxy.bat`) after updating both.
- **The mitmproxy card says "addon silent"** while requests flow — the addon's
  `esipa_bridge` option does not point at this bridge (`start-proxy.bat` sets
  it from `PROXY_BRIDGE_URL`); the records still reach the page through the
  `flows.jsonl` tail.
- **`ko` consistency lines at start** — `lab.ini [front] bind_ip` (or what
  `auto` resolved) differs from `network.ini [bearer] dns` / `proxy_ip`:
  `start-proxy.bat` or `POST /config` writes the resolved address back.

## CAT local bridge

The one process that owns the eUICC in its PC/SC reader (PLAN.md §4.3, §4.7,
A.4): it drives card-trace's `pcsc-helper.cs` in exclusive mode, runs the
terminal emulator (`cat-emulator.mjs`: TERMINAL PROFILE, STATUS polling, the
FETCH loop, PLI, timers, OPEN CHANNEL with real sockets, the qualifier-09 DNS
answer, the envelopes, REFRESH) and streams every APDU and every emulator
event to the page.

### Start the bridge

```
node local-bridge/cat-bridge.mjs
```

or double-click `start-cat-bridge.bat` on Windows (no administrator rights).
It listens on `http://127.0.0.1:8735` (`CAT_BRIDGE_PORT`; the web app reads
`VITE_CAT_BRIDGE_URL`), reads `local-bridge/lab.ini` (`CAT_BRIDGE_LAB_INI`;
`network.ini` next to it) and compiles `pcsc-helper.cs` with PowerShell at
start so that the first click does not wait. `PCSC_HELPER` (or `lab.ini
[paths] pcsc_helper`) names another helper: a path ending in `.mjs` is run
with Node — `tools/fake-euicc.mjs` is the scripted fake card, which is how
`node --test` and a PC without a reader exercise the whole bridge.

### How it works

- `GET /state` — `version` (3: the counter starts at 3 so that comXplorer's
  `PCSC_BRIDGE_VERSION = 3` is satisfied too), the pcsc-bridge fields
  (`helper`, `helperError`, `platform`, `service`, `serviceError`, `readers`,
  `session`, `capture { state: 'off' }`, `elevated`), `selectedReader`,
  `emulator` (state, profile in force, poll interval, STATUS counters,
  registered, channels with local port and byte counters, timers, queued
  envelopes, policies, `notFaithful`, the last error), `settings` (what
  `network.ini` says), `lab` (`bindIp`, `dnsPort`, `httpsPort`, `fqdn`),
  `sessionDir`, `apdus { count, lastSeq }`, `events { count }`.
- `GET /events` — SSE: `state` now and on change, then `apdu` (card-trace's
  `PcscExchange` shape plus `durationMs`, `auto`, `manual`) and `cat` events
  (`kind`, `text`, `time`, `state`, …) with `id: <seq>`; `Last-Event-ID`
  replays what was missed (5 000-event backlog). `GET /apdus?since=` is the
  JSON backlog.
- `POST /connect { reader, protocol, share }` — exclusive by default
  (`SCARD_SHARE_EXCLUSIVE`); `SCARD_E_SHARING_VIOLATION` answers "The reader
  is held by another program — close the PC/SC reader view in comXplorer (or
  any LPA) and connect again."
- `POST /start` — asks the proxy bridge (`PROXY_BRIDGE_URL`, 8734) for the
  current session folder (else the newest one), then TERMINAL PROFILE and the
  loop; `apdus.jsonl` and `cat.jsonl` are appended there. `409` with the
  catalogue sentence when the card rejects the profile.
- `POST /stop` — stops the loop, the timers and the sockets, keeps the
  connection; `POST /disconnect` also releases the reader (*Release the
  eUICC*); `POST /reset { cold }` — SCardReconnect, then TERMINAL PROFILE
  again (*Apply and reset the card*).
- `GET /network`, `POST /network { section, key, value } | { values }` —
  `network.ini` read and written with its comments kept; the new settings
  apply at once and a Location status envelope is re-sent while the loop runs.
- `POST /action { name }` — `location-status`, `fire-timers`,
  `force-polling` (409 unless `[terminal] force_polling = on`), `poll-now`,
  `reference-profile` (writes `profile_active = reference`, cold reset,
  TERMINAL PROFILE again).
- `POST /transmit { apdu }` — a manual APDU, only while the loop is paused
  (`409 LOOP_RUNNING` otherwise); `POST /clear` empties the backlog.
- The same 403 contract and origin prompt as the proxy bridge
  (`--allow <origin>`, `CAT_BRIDGE_ORIGINS`, `cat-allowed-origins.txt`).

### Troubleshooting

- **"The PC/SC helper failed"** — the `Add-Type` output is in the panel's
  status box: PowerShell missing, or the smart card service stopped.
- **"The reader is held by another program"** — another application has the
  card (comXplorer's PC/SC view, an LPA): close it and connect again.
- **"The card rejected TERMINAL PROFILE (SW 6D 00)"** — CAT is not available
  on this logical channel or protocol: check T=0/T=1 in the reader picker.
- **amber "N STATUS, no proactive command yet"** — after 10 STATUS the
  Network tab offers *Send Location status again*, *Fire the timers*, *Use the
  reference profile* and *Force polling* (PLAN §4.7).
- **`rewritten` / `not faithful`** — a policy of `network.ini` changed where a
  channel went; the Network tab names the case.
