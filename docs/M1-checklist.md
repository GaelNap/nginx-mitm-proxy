# M1 — acceptance checklist (PLAN.md §7)

Status on 18 October 2026. Everything ran in the Linux development container
(nginx 1.31.7 built against OpenSSL 3.5.9, mitmproxy 12.2.3, Node 22.22,
headless Chromium through Playwright); "PC" marks what the Windows PC must
confirm. Nothing in M1 needs the eUICC.

## Deliverables

| Deliverable (§7 M1) | File(s) | Status |
|---|---|---|
| `proxy-bridge.mjs` (ingest, SSE, log tail, session folder; process control still through `start-proxy.bat`) | `local-bridge/proxy-bridge.mjs`, `bridge-common.mjs`, `flow-store.mjs`, `log-tail.mjs`, `session-folder.mjs`, `proxy-bridge.test.mjs`, `start-proxy-bridge.bat` | committed, 19 tests, live run |
| the Vite app with ESipa exchanges, Proxy (logs only) and ASN.1 parser tabs | `src/App.tsx`, `components/EsipaExchanges.tsx`, `ProxyTab.tsx`, `Asn1Parser.tsx` (copied) | committed |
| ActionPanel | `src/components/ActionPanel.tsx` | committed (Start / Stop the proxy disabled until M2; Connect the eUICC… until M3) |
| `useProxyBridge` | `src/live/useProxyBridge.ts` | committed |
| *Load session…* | `src/live/sessionFolder.ts`, the picker in `App.tsx` | committed |
| exports, screenshot | `_Flows.jsonl`, `_ESipa.txt`, `_Table.txt`, `_overview.png` in `App.tsx` | committed; **PC**: the save dialog / folder flow needs a real browser session |
| `VENDORED.md` | `VENDORED.md`, `tools/sync-from-card-trace.mjs` | committed, 42 files recorded |
| `local-bridge/README.md` | `local-bridge/README.md` | committed |
| `tools/fixtures/` | `tools/fixtures/session-20261018-m1/flows.jsonl` + README | committed |

## Acceptance tests

| Test (§7 M1) | Result |
|---|---|
| side-by-side screenshot against comXplorer (style gate) | **Passed (Linux, headless Chromium)**: comXplorer built from the read-only checkout and served next to esipaXplorer; the root, tab bar, active tab and `w-80` panel class strings are byte-identical; the compact grid `grid-cols-[22px_150px_minmax(0,1fr)_100px_100px_84px_170px]`, the chips, pills, tone colours, empty states and buttons follow §4.4 (screenshots in the session's scratch folder, not committed) |
| the M0 `flows.jsonl` loads offline as paired exchanges with both trees | **Passed**: *Load session…* → the bridge's list → "Session 20261018-201752 · 4 exchange(s) · 0 DNS query(ies) · 0 APDU(s) · 20:18:44.439 → 20:20:08.888", 4 rows, each unfolding into the Sent / Received trees; status box "offline — session …"; *Clear* disabled; *Close session* returns to the live rows |
| live, a synthetic request appears as a pending row within 200 ms and merges when the response arrives | **Passed**: a curl request sent while the page was open showed as a merged row 236–241 ms after curl started (that time includes curl's own TLS handshake and the stub's answer; the bridge flushes every 200 ms); request records arrive first and show the amber pulsing dot until the response record merges |
| a 204 reads "notification acknowledged" | **Passed**: result pill "HTTP 204 · notification acknowledged", card text "The eIM answered HTTP/1.1 204 No Content — notification acknowledged, no payload." |
| reopening the page replays only missed events | **Passed (bridge level)**: `GET /events` with `Last-Event-ID` replays only the later events (node --test); the hook carries `?lastEventId=` on its own reconnections; a page opened late reads `GET /flows` once |
| `npm run typecheck && npm run lint && npm run build` | **Passed** (0 errors, 0 warnings) |
| `npm run vendor:check` reports drift only in the recorded edits | **Passed**: 42 files match VENDORED.md; the four edited files (`sideFiles.ts`, `ctlv.ts`, `terminalInfo.ts`, `Asn1Parser.tsx`) carry their recorded SHA-256 and differ from the source as expected |
| `node --test local-bridge/*.test.mjs` | **Passed**: 19 tests (ingest pairing, 409 schema, body truncation, 502-without-ingest rule, addonSeenAt and recovery, log tailer, session folders, the HTTP contract, EADDRINUSE) |
| a page on a foreign origin is refused with the bridge's sentence | **Passed**: the panel shows the refusal and `node local-bridge/proxy-bridge.mjs --allow http://evil.example` |

## To run on the PC

1. `npm install`, `npm run build` (or `npm run dev`); `local-bridge\start-proxy-bridge.bat`; open `http://localhost:5173` (dev) or serve `dist/`.
2. `local-bridge\start-proxy.bat` — it asks the bridge for the session folder; the status box turns "nginx :443 up · mitmdump :8080 up · …".
3. The curl line of the README: the row appears live; unfold it.
4. *Load session…* → *Open a folder or a .jsonl…* → `tools\fixtures\session-20261018-m1` (Chrome / Edge: the folder picker); then the four export chips (the save dialog or the folder).
5. Side-by-side with comXplorer on the PC's screen for the final look.

## Next milestone — M2, first step

`local-bridge/nginx-runner.mjs` and `mitm-runner.mjs` behind `POST /nginx/test|start|stop|reload`, `POST /mitm/start|stop`, `POST /start|/stop` (consistency check → `lab.conf` render → `nginx -t` → DNS bind → mitmdump → nginx), then `dns-responder.mjs` on `bind_ip:53` with shadow mode, the DNS tab, the TLS & HTTP list and `LabSetupDialog.tsx`.
