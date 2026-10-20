# nginx-mitm-proxy — esipaXplorer

Local inspection proxy, on a Windows 11 PC, for the ESipa traffic between an
eUICC sitting in a PC/SC reader (the IPAe inside the eUICC) and its eIM reached
over Wi-Fi. nginx in front terminates the eUICC's TLS with an eIM certificate
issued under your own SGP.26-style test chain; mitmproxy sits behind it on the
plaintext loopback hop and re-encrypts toward the real eIM; every request and
response is recorded byte for byte and streamed to
**esipaXplorer**, a web page in the style of comXplorer
([card-trace](https://github.com/GaelNap/card-trace)) where the ESipa messages
are decoded against the SGP.32 ASN.1 schema, next to the eUICC's DNS queries
and the APDUs of the CAT/BIP terminal emulator that plays the mobile equipment.

The proxy observes and relays, nothing else: it holds no eIM key, signs
nothing, emulates no eIM, and never sees a profile (the Bound Profile Package
stays SCP03t-encrypted for the eUICC).

- [`PLAN.md`](PLAN.md) — the plan: decisions, architecture, one section per
  component, repository layout and code sharing with card-trace, configuration
  files, milestones with acceptance tests, risks, reference configurations.
- [`docs/`](docs/) — the discussion transcript the plan is based on and
  [`docs/baseline/`](docs/baseline/README.md), the reference values the lab's
  defaults are derived from.

**Where the project stands (18 October 2026).** M0 (reference capture and
first live decode), M1 (proxy bridge and the page), M2 (process control, DNS
responder, TLS & HTTP view, Wireshark profile), M3a (the CAT bridge and the
terminal emulator, checked against a scripted fake card), the card-free part
of M3b (the DNS-ID correlation) and M4 (hardening) are built and checked in a
Linux container; what needs the Windows PC or the eUICC in its reader is
listed in `docs/M*-checklist.md`. The acceptance with the real eUICC (M3a/M3b)
waits for the card.

```
npm install
npm run dev        # development server (http://localhost:5173)
npm run build      # production build in dist/
npm run typecheck  # tsc (application and vite.config.ts)
npm run lint       # eslint
npm test           # node --test local-bridge/*.test.mjs (both bridges, the emulator, the codecs, the renderers)
npm run vendor:check -- ../card-trace   # the files copied from card-trace against VENDORED.md
npm run render     # node local-bridge/lab-conf.mjs: nginx/conf/lab.conf from local-bridge/lab.ini
```

Built with Vite 8 and Tailwind CSS 4 like comXplorer (Chrome or Edge 111+;
Chrome / Edge for writing exports into a folder). The pure utilities, the
ASN.1 decoder, the payload view and the reader picker are copies of
card-trace's files, listed with their SHA-256 and the few recorded edits in
[`VENDORED.md`](VENDORED.md).

## What runs where

| Process | Address | Role |
|---|---|---|
| `nginx.exe` | `<Wi-Fi IP>:443` and `127.0.0.1:443` | the TLS front the eUICC talks to: TLS 1.2, the two SGP.32 ECDHE-ECDSA suites, P-256, the MITM leaf; plain HTTP/1.1 toward mitmdump; JSON access log |
| `mitmdump.exe` | `127.0.0.1:8080` | reverse proxy toward the real eIM (SNI = eimFqdn, verified against the test CI); the `esipa_tap.py` addon records every message in the session folder's `flows.jsonl` and `flows.mitm`, the TLS key log of the eIM leg in `sslkeys.log` |
| DNS responder (in the proxy bridge) | `<Wi-Fi IP>:53` | answers the eUICC's own queries for eimFqdn with the Wi-Fi IP (TTL 60), AAAA with NODATA, forwards the rest to the adapter's DNS, records the shadow answer |
| `proxy-bridge.mjs` / `cat-bridge.mjs` | `127.0.0.1:8734` / `8735` | the two local bridges the web page talks to: the proxy bridge receives the addon's records, tails nginx's logs, owns the session folder and streams SSE; the CAT bridge owns the eUICC in its PC/SC reader (exclusive), runs the terminal emulator and streams every APDU ([details](local-bridge/README.md)) |
| sessions | `C:\esipa-lab\sessions\YYYYMMDD-HHMMSS\` | one folder per run: `flows.jsonl`, `dns.jsonl`, `apdus.jsonl`, `cat.jsonl`, `flows.mitm`, `sslkeys.log`, `mitmdump.log`, the nginx logs of the session |

## Install on the lab PC

Everything lives under `C:\esipa-lab\` by default (`local-bridge/lab.ini
[paths]` moves any of it):

| What | Version | How |
|---|---|---|
| this repository | — | `git clone … C:\esipa-lab\nginx-mitm-proxy` |
| Node.js | **22.12+ — 26 LTS or 24 LTS recommended** | nodejs.org installer; `node -v` |
| nginx | **1.31.7** mainline, the Windows zip (OpenSSL 3.5.9, 32-bit) | unpack `nginx-1.31.7.zip` from nginx.org/en/download.html so that `C:\esipa-lab\nginx\nginx.exe` exists (`[paths] nginx_prefix`); its `conf\nginx.conf` is not used, the repository's is |
| mitmproxy | **12.2.3** | `winget install -e --id mitmproxy.mitmproxy`, or `mitmproxy-12.2.3-windows-x86_64-installer.exe` from mitmproxy.org; `mitmdump` lands on `PATH` with its own Python — **reopen the console** afterwards |
| OpenSSL | **3.5.9 LTS** (3.4+ needed: `-not_before`) | FireDaemon's download page (ZIP or EXE; the winget package `FireDaemon.OpenSSL` has no 3.5.9 manifest) or Shining Light's `Win64OpenSSL_Light-3_5_9.exe`; put `openssl.exe` on `PATH` or pass `-OpenSsl` to the scripts |
| Wireshark | **4.6.x** (SGP.32 dissector since 4.6.0) with Npcap | wireshark.org installer; leave Npcap's "Legacy loopback support" **unticked** — loopback traffic is captured on "Adapter for loopback traffic capture" without any adapter |
| curl | the `curl.exe` Windows ships | nothing to install |

No administrator rights are needed: on Windows TCP 443 and UDP 53 are not
privileged ports and PC/SC is a user API. The first time `nginx.exe` listens on
the Wi-Fi address, Windows Defender Firewall asks once — allow it for Private
networks (or pre-create the two rules of PLAN.md A.8).

## Run the lab

The walkthrough a reviewer follows from the README alone (PLAN.md M3b); each
step names what the page must show.

1. **Test PKI** — `pki\make-test-pki.bat` ([details](pki/README.md)): the
   test CI, a sub-CA, the eIM TLS leaf nginx serves (issued by the CI and by
   the sub-CA), the stand-in eIM's leaf. It prints the CI's
   SubjectKeyIdentifier and the leaf's public point, the values to provision
   in the eUICC (`trustedCertificateTls` or `trustedEimPkTls`). A re-run keeps
   the keys; `-ReuseKey` signs over the key the card already pins.
2. **lab.ini** — `local-bridge\lab.ini`: `[eim] fqdn` (the eimFqdn of the
   card's eIM configuration), `[eim] upstream` (the real eIM by FQDN, or
   `https://<LAN IP>:443`), `[front] bind_ip` (`auto` = the adapter holding
   the default route). `[front] chain = leaf+subca` serves leaf + sub-CA,
   `leaf` the bare leaf.
3. **Ports** — `tools\check-ports.bat`: who holds TCP 443 / 8080 / 8734 / 8735
   and UDP 53 (HTTP.sys, SharedAccess…), the Windows excluded port ranges, the
   adapter of the default route.
4. **Start** — `local-bridge\start-proxy-bridge.bat` (the bridge; it stays
   up across runs), open the page and press *Start the proxy*: the bridge
   renders `nginx\conf\lab.conf` from `lab.ini`, runs `nginx -t`, opens a
   session folder, starts mitmdump (records POSTed to the bridge) then nginx
   as its own children. `local-bridge\start-proxy.bat` / `stop-proxy.bat`
   remain the manual path without the page.
5. **Check the front** (PLAN.md A.7, printed by the launcher):

   ```
   openssl s_client -connect 127.0.0.1:443 -servername eim.test.example -verify_hostname eim.test.example -CAfile pki\ci-root.pem -tls1_2 -cipher ECDHE-ECDSA-AES128-GCM-SHA256 -curves prime256v1 -verify_return_error
   ```

   expects `Verification: OK`, `Protocol: TLSv1.2`,
   `Cipher: ECDHE-ECDSA-AES128-GCM-SHA256`, `Verify return code: 0 (ok)`.
6. **First exchange** — against the stand-in eIM first
   (`node tools\eim-stub.mjs`, with `[eim] upstream = https://127.0.0.1:8443`
   in `lab.ini`), then against the real eIM:

   ```
   curl.exe -v --resolve eim.test.example:443:127.0.0.1 --cacert pki\ci-root.pem --tlsv1.2 --tls-max 1.2 -H "Content-Type: application/x-gsma-rsp-asn1" -H "X-Admin-Protocol: gsma/rsp/v1.3.0" -H "User-Agent: gsma-rsp-ipae" --data-binary @getEimPackageRequest.der https://eim.test.example/gsma/rsp2/asn1 --output response.der
   ```

   (`getEimPackageRequest.der` is the `BF 4F …` payload of
   `public/asn1-workflow.ini`; `tools\capture-baseline.bat` writes it.) The
   session's `flows.jsonl` then holds a `request` and a `response` record;
   `bodyB64` of the response, pasted as hex into comXplorer's *ASN.1 parser*
   with the root type `EsipaMessageFromEimToIpa`, is the first live ESipa
   decode. Wireshark on "Adapter for loopback traffic capture" with
   `tcp.port == 8080` shows the same bytes with the SGP.32 tree.
7. **Synthetic client** — `node tools\fake-ipae.mjs` does what the eUICC
   does without the card: the DNS query to the responder, TLS 1.2 with the
   one suite and SNI, the `asn1-workflow.ini` payloads, a notification
   expecting 204; run it before the card is involved and after every change.
8. **Baseline of the real eIM** — `tools\capture-baseline.bat <eIM FQDN>
   [<eIM IP>]` writes `docs\baseline\eim-s_client.txt` and
   `eim-curl-headers.txt` (see [`docs/baseline/README.md`](docs/baseline/README.md)).
9. **CAT bridge and the eUICC** — `local-bridge\start-cat-bridge.bat` (it
   compiles `pcsc-helper.cs` with PowerShell at start and lists the readers),
   then *Connect the eUICC…* in the panel: pick the reader holding the eUICC;
   the bridge connects it in exclusive mode and the emulator sends TERMINAL
   PROFILE by itself. The status box must read "<reader> · Registered on
   001-01 · N APDU(s)" within a few seconds; the *Network* tab shows the
   profile accepted (`91 xx` or `90 00`), SET UP EVENT LIST, PLI, the Location
   status envelope, then the proactive commands of the IPAe. Without a reader,
   `set PCSC_HELPER=tools\fake-euicc.mjs` before the launcher runs the same
   path against the scripted fake card.
10. **What to look at** — *DNS*: the eUICC's query for eimFqdn answered with
    the Wi-Fi IP, its chip "BIP channel n · SEND DATA #k", no amber banner;
    *Proxy* → TLS & HTTP: the eUICC's connection with `TLSv1.2 ·
    ECDHE-ECDSA-AES128-GCM-SHA256 · prime256v1 · SNI eim.test.example` and both
    chains; *ESipa exchanges*: the GetEimPackageRequest/Response pair with
    `rPLMN 001-01` green; *APDU exchanges*: every APDU with its CTLV table.
    An amber banner in the DNS tab names the case when the eUICC ignored the
    DNS it was given, and the Network tab's selects (`destination`, `dns`)
    are the way around it, flagged `not faithful`.
11. **Exports** — the chips of the panel write next to the session folder
    (or where the save dialog points): `_Flows.jsonl`, `_ESipa.txt`,
    `_Table.txt` (loads in comXplorer), `_APDU.pcapng`, `_TLS_DNS.pcapng`,
    `_overview.png`. *Load session…* replays any session folder offline.

## ESipa exchanges

comXplorer's IPAd compact list fed live by the proxy
  bridge: one line per exchange (server pill, function → answer, sizes,
  begin, end, round trip, result pill and flags), unfolded into the Facts
  chips (Host, Path, times, HTTP, Content-Type, X-Admin-Protocol, User-Agent,
  TLS on both legs, BIP channel, origin) and the two payloads decoded against
  the SGP.32 schema — *Sent to the eIM* / *Received from the eIM*; the search
  field, *Detailed | Compact*, the function and server chips, *errors*, *204*,
  *pending*, *Expand all* / *Collapse all*, *Clear*, and the expected
  workflow (*Indirect | Direct*) with "N of M step(s) seen in order". A 204
  reads "HTTP 204 · notification acknowledged"; a 502 is blamed on nginx
  (mitmdump unreachable) or on mitmproxy (eIM unreachable) by the bridge.

## Proxy

the nginx card (*Test config*, *Start / Stop nginx*, *Reload*,
  *Debug handshake*, *Show effective config*, the port hints, the served
  chain checked by tone pills: "SAN matches eim.test.example", "EKU
  serverAuth", "no certificatePolicies", "notBefore in the past", "chains to
  Test CI"), the mitmproxy card (*Start / Stop mitmdump*, restarts, the exit
  reason), the DNS responder card, the consistency lines, the **Wireshark**
  card (the three filters of `wireshark/esipa-lab-profile/` with the lab's
  addresses and the session's `sslkeys.log` path, each with a copy button),
  the **TLS & HTTP** list — one card per TCP connection to nginx: leg A from
  the access log (protocol, cipher, curve, sigalg, SNI, offered suites and
  curves, session reused, bytes, keep-alive), leg B from the addon (peer,
  SNI sent, protocol, cipher, ALPN), the MITM chain and the real eIM chain
  decoded side by side (PKIX tree on demand), the headers of every message
  with `client → server` / `server → client` badges, and a red `TLS` flag
  quoting nginx's error line when a handshake failed — and the log viewer
  (NGINX, MITM, DNS, BRIDGE badges) tailing nginx's access and error logs
  and mitmdump's console live. A loaded session shows the same list from the
  `nginx-access.json.log` and `nginx-error.log` copied into its folder.

## DNS

every query the lab responder answered: type, name → answer,
  time, source (`local` for the eimFqdn, `forwarded` for the rest), round
  trip, rcode and TTL, with the shadow answer the network would have given;
  unfolded: the client, the 16-bit ID, the flags, the upstream, the query and
  answer bytes; with the CAT bridge (or a session with `apdus.jsonl`) the
  chip "BIP channel 2 · SEND DATA #31" names the APDU that carried the query,
  and the four amber banners say when the eUICC ignored the DNS it was given
  (foreign resolver, answer not used, no DNS at all, no connection after the
  answer), each naming the BIP channel and the DNS row.

The **Technitium fallback** (`lab.ini [dns] mode = technitium`, PLAN §4.6)
replaces the in-bridge responder when UDP 53 cannot be bound: install
Technitium DNS Server (Windows service, console on `http://localhost:5380`),
bind it to the Wi-Fi IP in its settings, install the "Query Logs (Sqlite)" DNS
app from the console's App Store, and put the console login in `lab.ini`
(`technitium_user`, `technitium_pass` — or `TECHNITIUM_PASS` in the
environment of `start-proxy-bridge.bat`). *Start the proxy* then logs in,
creates the Primary zone `eim.test.example` with its apex A record
(`proxy_ip`, TTL 60) when missing, and polls the query log once a second into
the same DNS tab rows (source `local` / `forwarded`, no 16-bit ID and no
bytes, so the BIP chip stays empty). UDP 53 held by SharedAccess blocks
Technitium exactly as it blocks the responder; `[dns] port = 5300` with
`[policy] dns = redirect` is the way out in both modes.

## Network and terminal emulator

the emulator state line ("Registered on 001-01 · channel 1
  UDP 192.168.1.10:53"), the TERMINAL PROFILE in force with its highlight
  chips and the *Authored | Reference (SIMple)* toggle (applied by *Apply and
  reset the card*), the `network.ini` facts (PLMN, TAC, cell, access
  technology, location status, IMEI, DNS handed out, addresses, buffer,
  channels, poll interval, events) with the two policies and `force_polling`
  as selects — each flagged `not faithful` while not default —, the channel
  table (id, transport, destination and what the card asked, local port,
  bytes, state, `rewritten`), the timers, the STATUS counter, the amber
  "no proactive command" lines with their buttons, and the emulator event
  list (state, proactive, envelope, channel, data, timer, refresh, error).

The emulator is the mobile equipment and the network for the eUICC (PLAN
§4.7): TERMINAL PROFILE (33 bytes, byte 33 b1 = DNS server address request),
STATUS at the poll interval, the FETCH loop, PLI and the Location status
envelope from `network.ini`, up to eight timers with `D7` envelopes, OPEN
CHANNEL with real sockets (the qualifier-09 open answered with the DNS
address, UDP and TCP channels, SEND / RECEIVE DATA in 237-byte pieces, Data
available and Channel status envelopes, the `93 00` retry rule), REFRESH by
mode, and the policies — `destination = follow | force-nginx | map:a=b`,
`dns = resolver | redirect | answer-in-emulator | none` — every non-default
value flagged `not faithful` and every rewritten channel flagged `rewritten`.

## APDU exchanges

comXplorer's PC/SC grid (ETSI Instruction · Timestamp
  · Duration · APDU Command · APDU Response, teal commands, amber responses,
  status words coloured, AUTO for the `61xx` / `6Cxx` follow-ups); a row
  unfolds into the byte-by-byte COMPREHENSION-TLV table of the proactive
  command, terminal response or envelope; *Session overview* shows
  comXplorer's analysis of the same APDUs (open channels, location, STATUS
  runs, terminal profile).

## Lab setup



## The panel

*Start the proxy* / *Stop the proxy* (the bridge renders
  `lab.conf`, runs `nginx -t`, opens a session folder, starts mitmdump then
  nginx; a failure shows the `nginx -t` output or the port holder in a card),
  *Connect the eUICC…* (the PC/SC reader picker, then an exclusive connect
  and TERMINAL PROFILE by the CAT bridge; the status box reads "Reader ·
  Registered on 001-01 · channel 1 UDP … · N APDU(s)"; *Release the eUICC*
  stops the loop and frees the reader), *Load session…* (the bridge's session
  folders, or a folder / a `.jsonl` picked by hand, replayed offline with a
  strip under the tab bar), the export chips `_Flows.jsonl`, `_ESipa.txt`
  (value notation), `_Table.txt`, `_APDU.pcapng` (GSMTAP frames, as
  comXplorer writes them), `_TLS_DNS.pcapng` (the BIP channels as TCP and
  UDP frames with the real endpoints: the emulator's local ports, nginx, the
  lab responder), `_overview.png`. An ESipa exchange whose channel the
  emulator rewrote carries the amber `rewritten` pill and names its BIP
  channel; a GetEimPackageRequest shows its `rPLMN`, green when it equals
  `network.ini`'s PLMN.

## Schema

The ESipa payloads decode against `src/assets/sgp32-ipae-configuration.asn`
(card-trace's SGP.32 v1.2-based module) with the vendor additions split out
into `src/assets/sgp32-vendor-overlay.asn` (the Custom IPA Service types, the
IPA configuration request and result, the IPAe install parameters,
`ReasonForPollingType` / `TrigPayload` under their OIDs, and the vendor
fields of `GetEimPackageRequest`, `GetEimPackageResponse` and
`EimPackageResult`); the overlay comes first in the registry, so it wins.
The SGP.32 **v1.3 Annex C** text could not be fetched from GSMA's site in the
build environment (the resource library answers 403 without an account), so
it is not redistributed here: download it with your account, save it as
`src/assets/SGP32Definitions-v1.3.asn`, point the import in
`src/utils/esipaRegistry.ts` at it and set the label — the overlay stays as
it is. `npm run vendor:check` keeps the copied files honest.

## Configuration files next to the application

All INI files use card-trace's syntax: `key = value`, `;` or `#` comments,
`[sections]`; each file is commented line by line.

- `local-bridge/lab.ini` — where things are and how the lab is wired: paths,
  the eIM (FQDN, upstream, trust file, `X-Admin-Protocol`), the front (bind
  address, port, TLS 1.3 toggle, chain, curve, keep-alive, error level),
  mitmproxy (listen address, key log, mitmweb, restart, tcp_timeout), DNS
  (mode, port, upstream, shadow, TCP, Technitium fallback). Read by
  `lab-conf.mjs` today and by the proxy bridge from M1.
- `local-bridge/network.ini` — everything the eUICC will ever know about "the
  network": PLMN, TAC, cell, access technology, the 33-byte TERMINAL PROFILE,
  IMEI, poll interval, channels, buffer size, the bearer addresses (local IP,
  DNS, proxy IP — rewritten from `bind_ip = auto` at every start), the two
  policies (`destination`, `dns`). Read by both bridges from M2/M3.
- `nginx/conf/nginx.conf` — hand-maintained; `nginx/conf/lab.conf` is rendered
  from `lab.ini` (gitignored) and pulled in with `include lab.conf;`.

## Troubleshooting

One line per row of PLAN.md's error catalogue (A.9), as the page says it:
what it means and what to do.

- **"The eUICC closed the TLS channel after the server Certificate — alert
  unknown_ca (48)"** (or 42 / 46 / 45 / 40, Proxy tab, red `TLS` row) means
  the served chain does not reach the anchor provisioned in the eUICC, or the
  SAN / EKU / validity / curve is wrong: check `[front] chain` and the served
  chain pills on the nginx card, run the s_client line of *Lab setup → Check
  the front*; `tools\check-tls13.bat` only for TLS 1.3.
- **"The eUICC queried 8.8.8.8 — it kept its cached DNS address"** (DNS tab
  banner) means the lab responder sees nothing and TCP goes to the real eIM:
  check TERMINAL PROFILE byte 33 b1 and the `40 05 21 …` TLV of the
  qualifier-09 terminal response, or set `[policy] dns = redirect`.
- **"The eUICC resolved eim.test.example to 192.168.1.10 but opened TCP to
  15.188.250.192"** / **"opened TCP … without resolving anything"** means the
  card used a cached eIM address and bypasses nginx: set `[policy] destination
  = map:15.188.250.192=192.168.1.10` or `force-nginx` (rows flagged
  `rewritten`).
- **"… was resolved at 10:15:00.580 but no TCP channel followed"** means the
  IPAe waits for its timer or the next STATUS: see the Network tab timers,
  *Fire the timers*.
- **"Registered on 001-01 · N STATUS, no proactive command yet"** then **"No
  proactive command after 10 STATUS"** means no session: *Send Location status
  again*, *Fire the timers*, *Use the reference profile*, *Force polling*
  (with `force_polling = on`), or the IPAe is deactivated (`BF42`), the eIM
  not configured (`BF55`), the profile without IPAe polling.
- **"The card rejected TERMINAL PROFILE (SW 6D 00)"** means CAT is not
  available on this logical channel or protocol: check T=0/T=1 in the reader
  picker and that no other LPA holds the reader.
- **"The card was pulled from <reader> (or the reader unplugged)"** means the
  proactive session is lost: put it back and *Connect the eUICC…* again.
- **"The reader is held by another program (SCARD_E_SHARING_VIOLATION)"**
  means no APDU can go out: close comXplorer's PC/SC view or the LPA and
  connect again.
- **"mitmdump exited (code n)"** / **"HTTP 502 from nginx — mitmdump not
  reachable on 127.0.0.1:8080"** means nginx answers 502 to the eUICC: the
  bridge restarts mitmdump up to three times; else `[mitm] listen`, the port
  check (`tools\check-ports.bat`), *Start mitmdump*.
- **"nginx master N is gone"** (nginx card red) means nginx was killed or
  crashed: *Start nginx*, or *Start the proxy* again; the error log is in the
  Proxy tab.
- **"Certificate verify failed: IP address mismatch"** means mitmproxy
  verified the eIM against an IP: the addon's `esipa_sni` is empty — the
  bridge sets it from `[eim] fqdn`, restart mitmdump. **"unable to get local
  issuer certificate"** means `[eim] trusted_ca` does not reach the eIM's
  chain (the stand-in chains to `ci-root.pem`, the real eIM to its own CI —
  copy that certificate into `pki/` and name it). **"Connection refused by
  …:443"** means the eIM is stopped, the Wi-Fi down, or the stand-in not
  running.
- **"mitmdump is running but its addon has not reported"** means the live
  view is stale: the `esipa_bridge` option and the bridge's port disagree, or
  no request went through yet (the bridge also tails `flows.jsonl` directly).
- **"Restart the proxy bridge / CAT bridge (older than this page)"** and
  **"Restart mitmdump (addon older than this bridge)"** mean a version pair
  disagrees: close the bridge window and start it again.
- **"192.168.1.10 is not an address of this PC"** / **"The Wi-Fi address
  changed"** means nothing listens where the eUICC goes: `[front] bind_ip =
  auto`, *Stop* / *Start the proxy*, reset the card so it asks for DNS again.
- **"TCP 443 is held by PID 4 (HTTP.sys)"**, **"UDP 0.0.0.0:53 is held by
  svchost (SharedAccess)"**, **"TCP 8080 is inside an excluded port range"**
  mean a bind fails: stop the service (`Stop-Service SharedAccess`), change
  the port (`[dns] port = 5300` + `[policy] dns = redirect`), or reserve it
  with the `netsh` line the hint prints.
- **"closed by nginx after 600 s idle"** (TLS & HTTP) means the IPAe saw a
  FIN and will open a new channel with a new handshake: `[front] keepalive_s`.
- **"REFRESH mode 04 / 09"** (Network events) means the proactive session
  ended: the emulator resets and/or re-sends TERMINAL PROFILE by itself.
- **"ENVELOPE … not accepted after 20 retries — the card stayed busy"** means
  an event was lost: *Apply and reset the card*.
- **"HTTP 404 / 503"** with a JSON body means the path or the binding is
  wrong for this eIM: the JSON binding pane shows the body, the function is
  named from the path.
- **"182 700 B — fetching…"** means a body larger than 256 kB is read back
  from the session folder on demand (`GET /body`).
- **"UDP channel to port 5684"** means ESipa over CoAP/DTLS, out of scope:
  re-provision `eimSupportedProtocol`.
- At start: **`nginx -t` "key values mismatch"** (sub-CA before the leaf —
  `make-test-pki.bat` writes `eim-mitm-chain.pem` leaf first); **`nginx -t`
  cannot open `conf/lab.conf`** (a relative `include` resolves against the
  directory of `nginx.conf`); **`make-test-pki.bat`: "OpenSSL 3.0.x found;
  3.4 or later is needed"** (install 3.5.9 or pass `-OpenSsl <path>`).

## What this tool is not

No signing (`euiccSignature` and `eimSignature` are displayed, never
produced), no eIM emulation, no profile contents (the BPP stays encrypted for
the eUICC), no ESipa over CoAP/DTLS (nginx on Windows has no UDP), no IPAd
(with an IPAd on the PC, `SSLKEYLOGFILE` on the client is enough).
