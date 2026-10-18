# nginx-mitm-proxy — esipaXplorer

Local inspection proxy, on a Windows 11 PC, for the ESipa traffic between an
eUICC sitting in a PC/SC reader (the IPAe inside the eUICC) and its eIM reached
over Wi-Fi. nginx in front terminates the eUICC's TLS with an eIM certificate
issued under your own SGP.26-style test chain; mitmproxy sits behind it on the
plaintext loopback hop and re-encrypts toward the real eIM; every request and
response is recorded byte for byte and, in the coming milestones, streamed to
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

**Milestone M0 is done** (reference capture and first live decode, without
the eUICC and without UI code): the test PKI, the nginx front, the mitmproxy
addon, an eIM stand-in, the manual launcher and the port check. **M1 is done**:
the [proxy bridge](local-bridge/README.md) and the esipaXplorer page with its
*ESipa exchanges*, *Proxy* (logs) and *ASN.1 parser* tabs, *Load session…* and
the exports. M2 brings process control from the page, the DNS responder and
the TLS & HTTP view.

```
npm install
npm run dev        # development server (http://localhost:5173)
npm run build      # production build in dist/
npm run typecheck  # tsc (application and vite.config.ts)
npm run lint       # eslint
npm test           # node --test local-bridge/*.test.mjs (proxy bridge, lab.conf renderer, INI writer)
npm run vendor:check -- ../card-trace   # the files copied from card-trace against VENDORED.md
npm run render     # node local-bridge/lab-conf.mjs: nginx/conf/lab.conf from local-bridge/lab.ini
```

Built with Vite 8 and Tailwind CSS 4 like comXplorer (Chrome or Edge 111+;
Chrome / Edge for writing exports into a folder). The pure utilities, the
ASN.1 decoder, the payload view and the reader picker are copies of
card-trace's files, listed with their SHA-256 and the few recorded edits in
[`VENDORED.md`](VENDORED.md).

## The page

- **ESipa exchanges** — comXplorer's IPAd compact list fed live by the proxy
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
- **Proxy** — the nginx card (*Test config*, *Start / Stop nginx*, *Reload*,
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
- **ASN.1 parser** — card-trace's tab against the same registry.
- **DNS** — every query the lab responder answered: type, name → answer,
  time, source (`local` for the eimFqdn, `forwarded` for the rest), round
  trip, rcode and TTL, with the shadow answer the network would have given;
  unfolded: the client, the 16-bit ID, the flags, the upstream, the query and
  answer bytes; with the CAT bridge (or a session with `apdus.jsonl`) the
  chip "BIP channel 2 · SEND DATA #31" names the APDU that carried the query,
  and the four amber banners say when the eUICC ignored the DNS it was given
  (foreign resolver, answer not used, no DNS at all, no connection after the
  answer), each naming the BIP channel and the DNS row.
- **Lab setup** (the `Info` chip at the bottom of the panel) — *Install*
  (versions and where they come from), *Ports* (the bridge's live port check
  and the `Get-NetTCPConnection` / `netsh` / `Resolve-DnsName` lines),
  *Start* (the launchers and the `node` commands), *Check the front* (the
  s_client and curl one-liners of PLAN A.7 rendered with this lab's
  addresses and paths) and *Wireshark* (the three filters), every command
  with a copy button.
- The panel: *Start the proxy* / *Stop the proxy* (the bridge renders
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
- **Network** — the emulator state line ("Registered on 001-01 · channel 1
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
- **APDU exchanges** — comXplorer's PC/SC grid (ETSI Instruction · Timestamp
  · Duration · APDU Command · APDU Response, teal commands, amber responses,
  status words coloured, AUTO for the `61xx` / `6Cxx` follow-ups); a row
  unfolds into the byte-by-byte COMPREHENSION-TLV table of the proactive
  command, terminal response or envelope; *Session overview* shows
  comXplorer's analysis of the same APDUs (open channels, location, STATUS
  runs, terminal profile).
- `tools/fixtures/session-20261018-m1/` drives the tabs without hardware.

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

## What runs where

| Process | Address | Role |
|---|---|---|
| `nginx.exe` | `<Wi-Fi IP>:443` and `127.0.0.1:443` | the TLS front the eUICC talks to: TLS 1.2, the two SGP.32 ECDHE-ECDSA suites, P-256, the MITM leaf; plain HTTP/1.1 toward mitmdump; JSON access log |
| `mitmdump.exe` | `127.0.0.1:8080` | reverse proxy toward the real eIM (SNI = eimFqdn, verified against the test CI); the `esipa_tap.py` addon records every message in the session folder's `flows.jsonl` and `flows.mitm`, the TLS key log of the eIM leg in `sslkeys.log` |
| DNS responder (in the proxy bridge) | `<Wi-Fi IP>:53` | answers the eUICC's own queries for eimFqdn with the Wi-Fi IP (TTL 60), AAAA with NODATA, forwards the rest to the adapter's DNS, records the shadow answer |
| `proxy-bridge.mjs` / `cat-bridge.mjs` | `127.0.0.1:8734` / `8735` | the two local bridges the web page talks to: the proxy bridge receives the addon's records, tails nginx's logs, owns the session folder and streams SSE; the CAT bridge owns the eUICC in its PC/SC reader (exclusive), runs the terminal emulator and streams every APDU ([details](local-bridge/README.md)) |
| sessions | `C:\esipa-lab\sessions\YYYYMMDD-HHMMSS\` | one folder per run: `flows.jsonl`, `dns.jsonl`, `apdus.jsonl`, `cat.jsonl`, `flows.mitm`, `sslkeys.log`, `mitmdump.log`, the nginx logs of the session |

## First run (M0, by hand)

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

## Troubleshooting (M0)

- **`nginx -t` says "key values mismatch"** — the certificate file lists the
  sub-CA before the leaf; `make-test-pki.bat` writes `eim-mitm-chain.pem` in
  the right order (leaf first).
- **`nginx -t` cannot open `conf/lab.conf`** — a relative `include` resolves
  against the directory of `nginx.conf`, not the prefix; the committed file
  says `include lab.conf;`.
- **nginx did not start, TCP 443 is held by PID 4** — HTTP.sys (IIS, World
  Wide Web Publishing Service): stop it or change `[front] https_port`.
- **mitmdump: "Address already in use" on 8080** — another mitmdump or a dev
  server; `tools\check-ports.bat` names it. A port inside a Windows excluded
  range (Hyper-V / WSL 2) fails with error 10013 while nothing listens; the
  same script lists the ranges and the `netsh` line that reserves the port.
- **502 "Certificate verify failed: IP address mismatch"** — `[eim] upstream`
  is an IP and the addon's SNI override is off (`esipa_sni` empty); the
  launcher always sets it from `[eim] fqdn`.
- **502 "unable to get local issuer certificate"** — `[eim] trusted_ca` does
  not reach the eIM's chain (the stand-in chains to `ci-root.pem`; the real
  eIM chains to its own CI — put that certificate in `pki/` and name it).
- **mitmdump: "bridge unreachable at http://127.0.0.1:8734/ingest"** — normal
  in M0 (no bridge yet): `flows.jsonl` is still written; the warning repeats
  once a minute at most.
- **`make-test-pki.bat`: "OpenSSL 3.0.x found; 3.4 or later is needed"** —
  install 3.5.9 (see the install table) or pass `-OpenSsl <path>`.
- **The eUICC closes the TLS channel right after the server Certificate** —
  the chain against the card's anchor; see the alert table of PLAN.md §4.1.

## What this tool is not

No signing (`euiccSignature` and `eimSignature` are displayed, never
produced), no eIM emulation, no profile contents (the BPP stays encrypted for
the eUICC), no ESipa over CoAP/DTLS (nginx on Windows has no UDP), no IPAd
(with an IPAd on the PC, `SSLKEYLOGFILE` on the client is enough).
