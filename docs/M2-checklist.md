# M2 — acceptance checklist (PLAN.md §7)

Status on 18 October 2026. Everything ran in the Linux development container
(nginx 1.31.7 built against OpenSSL 3.5.9, mitmproxy 12.2.3, Node 22.22,
headless Chromium through Playwright, fakes for `node --test`); "PC" marks
what the Windows PC must confirm. Nothing in M2 needs the eUICC.

## Deliverables

| Deliverable (§7 M2) | File(s) | Status |
|---|---|---|
| `/nginx/*`, `/mitm/*`, `/start`, `/stop`, `lab.conf` rendering | `local-bridge/nginx-runner.mjs`, `mitm-runner.mjs`, `ports.mjs`, `proxy-bridge.mjs`, `fakes/`, `runners.test.mjs` | committed (`54f721e`) |
| `/dns/*`, the DNS responder with shadow mode, DNS tab | `local-bridge/dns-responder.mjs`, `dns-responder.test.mjs`, `src/components/DnsTab.tsx` | committed (`1fb7043`) |
| consistency check | `consistency()` in `proxy-bridge.mjs`, the lines on the Proxy tab and in the status box | committed (M1, extended in M2) |
| `wireshark/esipa-lab-profile/` (filters and colouring rules of §4.9) | `dfilters`, `colorfilters`, `preferences`, `README.md` | committed; **PC**: import into Wireshark 4.6.x and confirm the SGP.32 tree |
| `LabSetupDialog.tsx` (A.7 one-liners) | `src/components/LabSetupDialog.tsx`, `src/utils/labSetup.ts`, the `Info` chip of `ActionPanel.tsx` | committed |
| TLS & HTTP list with both chains | `src/components/TlsHttpList.tsx`, `src/utils/connectionModel.ts`, `src/utils/x509Summary.ts`, `lab` block of `GET /state` | committed |
| Wireshark card | in `src/components/ProxyTab.tsx`, `src/utils/wiresharkFilters.ts` | committed |
| `tools/fake-ipae.mjs` | `tools/fake-ipae.mjs` | committed (`1fb7043`) |

## Acceptance tests

| Test (§7 M2) | Result |
|---|---|
| *Start the proxy* brings nginx, mitmdump and the responder up and shows `nginx -t` output on failure | **Passed**: `POST /start` → `{"ok":true,"nginx":{"ok":true,"pid":7921},"mitm":{"ok":true,…"reverse proxy to https://127.0.0.1:8443 listening at 127.0.0.1:8080"},"dns":{…}}`, `GET /state` → `running running running`; a broken `lab.ini` or a held port → `409 NGINX_TEST` with the `nginx -t` text in the panel's result card (runners.test.mjs, and live in the M2 process-control run) |
| `Resolve-DnsName` tests of §4.6 pass and appear as rows | **Passed (Linux equivalent)**: `dns-responder.test.mjs` — A → `192.168.1.10` TTL 60 through Node's resolver, AAAA → NOERROR/NODATA, another name forwarded, silent upstream → SERVFAIL, TCP listener; live, the fake IPAe's AAAA and A appear in the DNS tab with their shadow answer. **PC**: the three PowerShell lines of A.7 against `bind_ip:53` |
| the fake IPAe (DNS query → TCP → TLS 1.2 single suite + SNI → POST → HandleNotification 204) yields paired rows | **Passed**: `node tools/fake-ipae.mjs --dns 127.0.0.1:53` → `{"kind":"tls","protocol":"TLSv1.2","cipher":"ECDHE-ECDSA-AES128-GCM-SHA256","authorized":true,…}`, seven exchanges 200, two 204, `{"kind":"done","round":0,"ok":true,"ms":477}`; eight paired rows in the ESipa tab; one TLS & HTTP card "127.0.0.1:40298 → nginx · conn 1 · mitmproxy → 127.0.0.1:8443 (SNI eim.test.example) · TLSv1.2 · prime256v1 · 8 · HTTP 204 · notification acknowledged" |
| the bridge-side consistency mismatch shows as `ko` | **Passed**: `runners.test.mjs` "POST /start refuses with 409 CONSISTENCY" (`network.ini [bearer] dns` ≠ `bind_ip`); the line is red on the Proxy tab and in the status box |
| `node --test` passes | **Passed**: `node --test local-bridge/*.test.mjs` → `# tests 33 · # pass 33 · # fail 0` |
| `npm run typecheck && npm run lint && npm run build` | **Passed**: no error, no warning; `dist/assets/index-*.js 420 kB` |

### TLS & HTTP list and Wireshark card (§4.4, §4.1, §4.9), verified in headless Chromium

| Check | Result |
|---|---|
| leg A from the access log | `Protocol TLSv1.2 · Cipher ECDHE-ECDSA-AES128-GCM-SHA256 · Curve prime256v1 · Sigalg ecdsa_secp256r1_sha256 · SNI eim.test.example · Session new · Offered suites ECDHE-ECDSA-AES128-GCM-SHA256 · Offered curves prime256v1 · Requests 8 · 1 537 B in · 1 519 B out · Keep-alive idle 25 s · keep-alive 600 s` |
| leg B from the addon | `Peer 127.0.0.1:8443 · SNI sent eim.test.example · Protocol TLSv1.3 · Cipher TLS_AES_256_GCM_SHA384 · ALPN (none) · Chain 1 certificate(s)` (the stub speaks TLS 1.3 to mitmproxy; the real eIM's values come on the PC) |
| both chains side by side, PKIX-decoded | served: LEAF `C=DE, CN=eim.test.example` issued by `Test eIM Sub-CA` + CA 1 `Test eIM Sub-CA` issued by `Test CI`, pills `SAN matches eim.test.example · EKU serverAuth · KU digitalSignature · no certificatePolicies · no CRL distribution points · notBefore in the past · valid until 2027-11-20 · registeredID 2.999.20 · key P-256 · issued by Test eIM Sub-CA`; eIM (stub): `no registeredID in the SAN` amber; *Tree* opens the registry's `Certificate` decode with the byte view |
| served-chain pills on the nginx card | `served chain · 2 certificate(s) · eim-mitm-chain.pem` + the pills above + `chains to Test CI` |
| headers per message with direction badges | 8 × `client → server`, 8 × `server → client`, the lifted `x-tls-*` / `x-client-*` headers listed under the request |
| red `TLS` flag on a failed handshake | an `ECDHE-RSA-AES128-GCM-SHA256`-only ClientHello → row `127.0.0.1 → nginx · conn 11 · TLS`, card "The handshake failed — no shared cipher: ssl_ciphers, ssl_ecdh_curve ([front] curve) against what the eUICC offered" quoting `SSL_do_handshake() failed (SSL: error:0A0000C1:SSL routines::no shared cipher) while SSL handshaking · client 127.0.0.1 · server 127.0.0.1:443` |
| offline: the same list from a loaded session | `POST /session/new` copies only the session's lines (8 access, 16 error lines); *Load session…* → 2 connections (the fake IPAe's and the failed handshake), no keep-alive chip offline |
| Wireshark card | `tcp.port == 8080` · `udp.port == 53 && ip.addr == 127.0.0.1` · `tcp.port == 443 && ip.addr == 127.0.0.1` · `<session>/sslkeys.log`, each with a copy button |
| Lab setup dialog | five sections render; *Check the front* shows the A.7 lines with the scratch lab's `pki_dir`, `nginx_prefix` and `nginx.conf` paths; Escape closes it |

## To run on the PC

1. `node --test local-bridge/*.test.mjs` (the fakes), then `npm run typecheck && npm run lint && npm run build`.
2. `local-bridge\start-proxy-bridge.bat`, `npm run dev`, *Start the proxy* → three green dots; *Test config* / *Show effective config* / *Debug handshake*.
3. The §4.6 lines from the Lab setup dialog's *Ports* section: `Resolve-DnsName eim.test.example -Server <bind_ip>` → `<bind_ip>`, TTL 60; `-Type AAAA` → no record; `nslookup example.com <bind_ip>` → forwarded; three rows in the DNS tab. If `UDP 53` is held by SharedAccess, the card's sentence names it (`[dns] port = 5300` is the way out).
4. `node tools\fake-ipae.mjs` → eight paired rows, one TLS & HTTP card with leg A/B and both chains; with `[eim] upstream` pointing at the real eIM, leg B shows its real chain and the `trustedCa` verification.
5. Wireshark 4.6.x: import `wireshark\esipa-lab-profile\`, capture on "Adapter for loopback traffic capture" with `tcp.port == 8080` → the SGP.32 tree; set the key log from the Wireshark card and decrypt the Wi-Fi capture; run `Resolve-DnsName eim.test.example -Server <bind_ip>` with `udp.port == 53 && ip.addr == <bind_ip>` on the loopback interface and note in `wireshark/esipa-lab-profile/README.md` whether the datagrams appear there or only on the Wi-Fi adapter (PLAN §4.6, "to verify").
6. A failed handshake on purpose: `openssl s_client -connect 127.0.0.1:443 -servername eim.test.example -tls1_2 -cipher ECDHE-RSA-AES128-GCM-SHA256` → a red `TLS` row with "no shared cipher".

## Blocked / hardware-dependent

- The eUICC's own handshake, alerts and CLOSE CHANNEL correlation (APDU plane) — M3.
- The real eIM's leg B chain and `X-Admin-Protocol` — needs the PC on the eIM's network.
- Whether host-local DNS datagrams show on Npcap's loopback interface — PC, step 5 above.

## Next milestone — M3a, first step

`local-bridge/cat-bridge.mjs` skeleton on 8735 with the same `bridge-common.mjs` (OriginGuard, SSE), `ctlv-codec.mjs` and `tools/fake-euicc.mjs` with the TERMINAL PROFILE / STATUS / FETCH loop scripted, `cat-*.test.mjs` green against the fake card before any PC/SC call; then `pcsc-helper.cs` and the exclusive-mode connect on the PC.
