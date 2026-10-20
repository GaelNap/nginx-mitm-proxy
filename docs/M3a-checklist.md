# M3a — acceptance checklist (PLAN.md §7)

Status on 18 October 2026. Everything ran in the Linux development container
with the scripted fake card (`tools/fake-euicc.mjs`) standing in for
`pcsc-helper.cs`, against the real lab (nginx 1.31.7, mitmproxy 12.2.3, the
DNS responder); "PC" marks what the Windows PC must confirm, "card" what needs
the eUICC in its reader. The user said: stop before any step that needs the
eUICC until the card is in the reader — nothing here touched a card.

## Deliverables

| Deliverable (§7 M3a) | File(s) | Status |
|---|---|---|
| `ctlv-codec.mjs` | `local-bridge/ctlv-codec.mjs`, `ctlv-codec.test.mjs` | committed (`2eaff1e`), 5 tests |
| `cat-emulator.mjs` (TERMINAL PROFILE, STATUS, FETCH loop, PLI, Location status, timers, OPEN CHANNEL TCP/UDP, data loop, policies) | `local-bridge/cat-emulator.mjs`, `cat-emulator.test.mjs` | committed (`0e3a3b2`), 6 tests |
| `tools/fake-euicc.mjs` | `tools/fake-euicc.mjs` | committed (`0e3a3b2`): in-process card for the tests, helper stand-in for the bridge |
| exclusive-mode connect through `pcsc-helper.cs` | `local-bridge/pcsc-helper.cs` (verbatim, VENDORED.md), `pcsc-helper.mjs` | committed (`f3e5c4c`); **PC + card**: the real `Add-Type` compile and `SCARD_SHARE_EXCLUSIVE` |
| `cat-bridge.mjs` (8735) | `local-bridge/cat-bridge.mjs`, `cat-bridge.test.mjs`, `start-cat-bridge.bat` | committed (`f3e5c4c`), 1 end-to-end test |
| Network and APDU tabs, *Connect the eUICC…*, exports | `src/live/useCatBridge.ts`, `components/NetworkTab.tsx`, `ApduTab.tsx`, `ActionPanel.tsx`, `App.tsx`, `live/sessionFolder.ts` | committed (`cc3a66b`) |
| policies `force-nginx` and `answer-in-emulator` | `cat-emulator.mjs` `route()` / `answerDnsInEmulator()`, the Network tab selects | committed, tested |

## Acceptance tests

| Test | Result |
|---|---|
| `node --test local-bridge/*.test.mjs` passes against the scripted fake card before hardware (§4.3) | **Passed**: `# tests 45 · # pass 45 · # fail 0` |
| `ctlv-codec.mjs` parses every proactive command, terminal response and envelope of card-trace's LE910 trace and re-encodes them byte for byte | **Passed**: 116 commands, 116 responses, 30 envelopes; command types CLOSE CHANNEL, OPEN CHANNEL, POLL INTERVAL, POLLING OFF, PLI, RECEIVE DATA, SEND DATA, TIMER MANAGEMENT (the second sample trace of card-trace is a text ME/CARD trace without CAT APDUs) |
| it builds the §4.7 qualifier-09 terminal response and the Location status envelope exactly, and the LE910 two-DNS variant | **Passed**: `80 14 00 00 1E 81 03 01 40 09 82 02 82 81 83 01 00 B8 02 81 00 35 01 03 39 02 05 78 40 05 21 C0 A8 01 0A`; `8014000025…400521D41EC8C7400521D41EC8C8`; `80 C2 00 00 17 D6 15 99 01 03 82 02 82 81 9B 01 00 93 09 00 F1 10 00 01 00 00 00 01` |
| the state machine runs against the scripted fake card: `91 xx` after TERMINAL PROFILE, SET UP EVENT LIST, PLI, TIMER MANAGEMENT, OPEN CHANNEL q09, UDP open, SEND/RECEIVE DATA, TCP open, each terminal response asserted | **Passed**: `cat-emulator.test.mjs` test 1 with real UDP and TCP peers (a 600-byte TCP answer in 237 + 237 + 126 with `37 01 FF`, `37 01 7E`, `37 01 00`), timer 1 of 1 s → `D7` envelope accepted |
| policies flagged `rewritten` | **Passed**: `force-nginx` → "TCP to 15.188.250.192:443 forced to nginx 127.0.0.1:<port>", `dns = redirect` → "The eUICC queried 8.8.8.8 — redirected to the lab responder", `answer-in-emulator` → A `eim.test.example` = proxy_ip, same ID, NOERROR |
| busy card | **Passed**: two `93 00` → retried, accepted, `retries93 = 2` |
| REFRESH by mode | **Passed**: 09 → TERMINAL PROFILE re-sent, no reset; 04 → cold reset then TERMINAL PROFILE; 07 → `83 01 30` |
| rejected TERMINAL PROFILE, idle counters, `6C xx` | **Passed**: "The card rejected TERMINAL PROFILE (SW 6D 00) — CAT is not available…"; "Profile sent · 3 STATUS, no proactive command yet — the IPAe has not started a session."; "No proactive command after 10 STATUS — the IPAe may be deactivated…"; `6C 1E` on STATUS re-sent with Le = 1E |
| the CAT bridge end to end through the helper protocol | **Passed**: `/state` version 3 with the pcsc-bridge fields; `/connect` exclusive; `/start` → Registered, 3 CLOSE CHANNEL, timer envelope; `apdus.jsonl` and `cat.jsonl` in the session folder; `POST /network location_status = limited` → envelope `9B 01 01` re-sent, comments kept; actions; `/transmit` 409 while the loop runs then `62…` after `/stop`; SSE `Last-Event-ID`; 403 for a foreign origin |
| `npm run typecheck && npm run lint && npm run build` | **Passed** (one Vite note on the bundle size, 489 kB gzip 136 kB — card-trace's build carries the same) |
| `npm run vendor:check -- ../card-trace` | **Passed**: 43 files match VENDORED.md (`pcsc-helper.cs` added) |

### Live run with the fake card against the real lab (headless Chromium)

| Check | Result |
|---|---|
| *Connect the eUICC…* → picker → "Fake eUICC (scripted) · SIM card inserted" → click | panel: "Fake eUICC (scripted) · Registered on 001-01 · 37 APDU(s)", "T=0 · ATR 3B9F…", "apdus.jsonl in 20261018-211147" |
| Network tab | "Registered on 001-01 · 0 STATUS · 16 proactive command(s) · poll 30 s · 4 envelope(s)", profile chips (BIP commands, transports, 2 channels, events), network.ini chips and the three selects, timer 1 "15 s left of 20", 37 events |
| the fake's DNS query reached the lab responder | DNS tab: "A eim.test.example → 127.0.0.1 · shadow NXDOMAIN · from 127.0.0.1:58137 · local · 0.6 ms · NOERROR TTL 60"; Network event "channel 1: 50 B sent (DNS ID 0x4242)" |
| the fake's TCP channel reached nginx | plaintext "GET / HTTP/1.0" on the TLS port → nginx's 400 came back: "237 B delivered, 170 B left" then "170 B delivered, 0 B left", "closed by the peer — Channel status 05 queued"; Proxy tab TLS & HTTP: one connection `127.0.0.1:36178 → nginx · conn 1 · 1*` |
| APDU exchanges tab | 37 rows, first `TERMINAL PROFILE 8010000021… → 9110`; a FETCH row unfolds into the CTLV table (Command Details, Device Identities, Event List with every byte); *Session overview*: TERMINAL PROFILE 33 bytes, LOCATION INFO MCC 001 MNC 01, LOCATION STATUS Normal service, OPEN CHANNEL Internal DNS 127.0.0.1, UDP 127.0.0.1:53, TCP 127.0.0.1:443 Established |
| *Release the eUICC* | panel back to "Connect the eUICC…", emulator idle, reader released |
| offline | `POST /session/new` → *Load session…* → "Session 20261018-211147 · 0 exchange(s) · 1 DNS query(ies) · 37 APDU(s)", 37 APDU rows, 38 events, *Clear* and *Connect the eUICC…* disabled |

## To run on the PC (no card needed)

1. `node --test local-bridge\*.test.mjs`; `npm run typecheck && npm run lint && npm run build`.
2. `local-bridge\start-cat-bridge.bat` → "helper ready (windows)" and the reader list (the `Add-Type` compile of `pcsc-helper.cs` under Windows PowerShell 5.1 / 7).
3. Without a reader: `set PCSC_HELPER=tools\fake-euicc.mjs` (and `FAKE_EUICC_TCP=127.0.0.1:443`, `FAKE_EUICC_DNS_IP=<bind_ip>`) before the launcher → the same run as above against the PC's lab.

## Waits for the card (§7 M3a acceptance, §8 step 6)

- TERMINAL PROFILE answered `90 00` or `91 xx` by the eUICC in exclusive mode; comXplorer's `pcsc-bridge.mjs` on the same reader gets `SCARD_E_SHARING_VIOLATION` while our FETCH loop stays unbroken.
- SET UP EVENT LIST and PLI answered; Location status sent; "Registered on 001-01" in the Session overview.
- The qualifier-09 OPEN CHANNEL answered with `40 05 21 C0 A8 01 0A`; the next UDP channel targets `192.168.1.10:53` (not 8.8.8.8) and its query shows in the DNS tab; the TCP channel targets `192.168.1.10:443`, the TLS parser says "handshake completed", the first eUICC-sourced GetEimPackageRequest/Response pair appears in the ESipa tab (flagged `rewritten` under `force-nginx`); `_Table.txt` loads in comXplorer with the same overview.
- If the eUICC never sends qualifier 09: the amber banner after 3 STATUS, the buttons after 10, `force-nginx` / `answer-in-emulator` as the path.

## Next step — M3b

Qualifier-09 handling with the `40 05 21` TLV is in place; M3b adds `follow` / `resolver` observation of the real card, the DNS-ID correlation (`utils/dnsCorrelation.ts`: the 16-bit ID of the SEND DATA against the responder's `dns.jsonl`, the "BIP channel 2 · SEND DATA #31" chip and the four amber banners of §4.4), and `rPLMN` in GetEimPackageRequest against `network.ini`'s PLMN.
