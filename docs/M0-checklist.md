# M0 — acceptance checklist (PLAN.md §7)

Status on 18 October 2026. "Passed (Linux)" means run in the development
container on nginx 1.31.7 built from source against OpenSSL 3.5.9, mitmproxy
12.2.3 from PyPI, OpenSSL 3.5.9, PowerShell 7.5.4, Node 22.22 — the same
versions as the Windows PC, not the Windows binaries. "PC" means it must be run
on the Windows 11 lab PC; "hardware" means it needs the eUICC (and the modem).

## Deliverables

| Deliverable (§7 M0) | File(s) | Status |
|---|---|---|
| `docs/baseline/` with the s_client transcript of the real eIM and its curl headers | `docs/baseline/README.md` (LE910-derived answers, consequences of the given answers), `tools/capture-baseline.bat` + `.ps1` writes `eim-s_client.txt`, `eim-curl-headers.txt` | README committed; the two files: **PC** (`tools\capture-baseline.bat <eIM FQDN> [<IP>]`), script exercised against the stub |
| one comXplorer PC/SC or USB capture of a direct eUICC boot | — | **hardware** (modem + comXplorer on the PC; §7 precondition applied: LE910 defaults assumed, see the README) |
| `lab.ini` / `network.ini` defaults derived from them | `local-bridge/lab.ini`, `local-bridge/network.ini` | committed |
| `pki/make-test-pki.bat` | `pki/make-test-pki.bat`, `.ps1`, `ci-root.cnf`, `eim-subca.cnf`, `eim-tls.cnf`, `README.md` | committed, run for real (pwsh + OpenSSL 3.5.9) |
| `nginx/conf/nginx.conf` | `nginx/conf/nginx.conf` + `local-bridge/lab-conf.mjs`, `ini.mjs`, `lab-conf.test.mjs` | committed, `nginx -t` passed on 1.31.7 |
| `local-bridge/esipa_tap.py` | `local-bridge/esipa_tap.py` | committed, run under mitmdump 12.2.3 |
| `local-bridge/start-proxy.bat` | `local-bridge/start-proxy.bat`, `stop-proxy.bat` | committed; **PC** to execute (batch cannot run here) |
| `tools/eim-stub.mjs` | `tools/eim-stub.mjs` | committed, run |
| `tools/check-ports.bat` | `tools/check-ports.bat`, `check-ports.ps1` | committed, parsed; **PC** to execute (NetTCPIP cmdlets) |
| install notes | `README.md` | committed |
| `docs/` with the discussion `.docx` | `docs/eUICC_eIM_nginx_proxy_discussion.docx` | committed |

## Acceptance tests

| Test (§7 M0) | Result |
|---|---|
| `nginx -t` passes | **Passed (Linux)**: `nginx -t -p /opt/nginx-1.31.7-ossl359 -c …/nginx/conf/nginx.conf` → "syntax is ok / test is successful" with `lab.conf` rendered from `lab.ini` (`bind_ip = 127.0.0.1`, `chain = leaf+subca`) |
| the s_client line returns `Verify return code: 0` | **Passed (Linux)**: `Verification: OK`, `Protocol: TLSv1.2`, `Cipher: ECDHE-ECDSA-AES128-GCM-SHA256`, `Verify return code: 0 (ok)`, chain depth 2 → 1 → 0 (CI → sub-CA → leaf); also with `-CAfile eim-subca.pem -partial_chain`; same leaf with `-servername other.example` and with `-noservername`; no `TLS session ticket` line; `-tls1_3` refused with alert 70 while `tls13 = off`; `-maxfraglen 512` accepted (server extension id=1 returned) |
| negative: leaf and sub-CA swapped → `nginx -t` "key values mismatch" | **Passed (Linux)**: `SSL_CTX_use_PrivateKey(…) failed (SSL: error:05800074:x509 certificate routines::key values mismatch)`; `include conf/lab.conf;` fails with `open() ".../conf/conf/lab.conf"` as §4.1 says |
| the curl line posts the `BF 4F …` GetEimPackageRequest to the stub, `flows.jsonl` holds two records | **Passed (Linux)**: HTTP 200, `Content-Type: application/x-gsma-rsp-asn1`, `Content-Length: 6`, body `BF 4F 03 02 01 01`; the stub logged `Host: eim.test.example`, SNI `eim.test.example`, no `X-TLS-*` / `X-Client-*` / `X-Request-ID` header, no `Accept-Encoding`, Content-Length framing; `flows.jsonl`: `request` record with the `front` facts (TLSv1.2, ECDHE-ECDSA-AES128-GCM-SHA256, prime256v1, SNI, client port) and empty leg-B facts, `response` record with peer, SNI, `TLSv1.3`, cipher and one certificate; a HandleNotification gives a `204` record with an empty body; SHA-256 of every body equal in `flows.jsonl` and `flows.mitm`; `sslkeys.log` written |
| … and to the real eIM | **PC** (needs the Wi-Fi path): `lab.ini [eim] upstream = https://<eimFqdn>:443`, `trusted_ca` = the eIM's CI certificate in `pki/`, then the same curl line |
| the response `bodyB64` pasted into comXplorer's ASN.1 parser decodes as `EsipaMessageFromEimToIpa` | **Passed (Linux)** with card-trace's own `asn1Decoder.ts` run in Node (unchanged copies, `node --experimental-transform-types`): request → `EsipaMessageFromIpaToEim` `getEimPackageRequest : { eidValue '8903…'H, … vendorSpecificData ReasonForPollingType : { pollingAtPowerOn TRUE … } }`, 0 errors; response → `EsipaMessageFromEimToIpa` `getEimPackageResponse : eimPackageError : noEimPackageAvailable`, 0 errors. **PC**: paste the same hex into comXplorer's tab for the visual check |
| Wireshark on the loopback interface shows the SGP.32 tree | **PC** (Wireshark 4.6 + Npcap; the container has no tshark 4.6): capture `\Device\NPF_Loopback`, `tcp.port == 8080`, during step 6 of the README |
| `esipa_sni` emptied → 502 "IP address mismatch" | **Passed (Linux)**: nginx answered mitmproxy's `502 Bad Gateway` page with `Certificate verify failed: IP address mismatch`; `flows.jsonl` holds the `request` record and an `error` record with that message; a wrong `trusted_ca` (`eim-subca.pem`) gives `unable to get local issuer certificate`; a second mitmdump on 8080 exits at startup |
| the eUICC boot capture answers the four questions | **hardware**; the LE910-derived answers are in `docs/baseline/README.md` (qualifier 09: yes, 4× per power cycle; DNS: the first address of the terminal response; TLS 1.2, `C0 2B`, secp256r1, `max_fragment_length` 512; SNI: eimFqdn) |
| `npm test` (lab.conf renderer, INI writer) | **Passed (Linux)**: 9 tests, 0 failures |

## To run on the PC, in this order

1. Install per the README table; `git clone` under `C:\esipa-lab\`; `node -v`, `nginx -V` (note whether `--with-control-api` appears), `mitmdump --version`, `openssl version`.
2. `tools\check-ports.bat` — note the holders of 443 / 8080 / 53 and the excluded ranges (PLAN §4.3, open question 13).
3. `pki\make-test-pki.bat` — with `-ReuseKey` if the card already pins a key you hold; provision the card with the printed values when it does not.
4. Edit `local-bridge\lab.ini`: `[eim] fqdn`, `[eim] upstream`, `[eim] trusted_ca` (the real eIM's CI, copied into `pki\`), `[front] bind_ip` if `auto` picks the wrong adapter.
5. `node tools\eim-stub.mjs` in one window, `[eim] upstream = https://127.0.0.1:8443` temporarily, `local-bridge\start-proxy.bat`, the s_client and curl lines the launcher prints, then `local-bridge\stop-proxy.bat`.
6. `[eim] upstream` back to the real eIM, `start-proxy.bat`, the curl line again, Wireshark on the loopback adapter with `tcp.port == 8080`; paste the response hex into comXplorer's ASN.1 parser.
7. `tools\capture-baseline.bat <eIM FQDN> [<IP>] [-CaFile pki\<eIM CI>.pem]`; review and commit `docs\baseline\eim-s_client.txt` and `eim-curl-headers.txt`; fill `Content-Type` / `X-Admin-Protocol` / TLS version into PLAN.md open question 3.
8. With the modem and comXplorer: one direct eUICC boot capture; record the four answers in `docs\baseline\README.md` (not the capture itself).

## Blocked / not done here

- Nothing is blocked in the code. What is missing is only what the container cannot do: execute `.bat` files, the Windows binaries' own behaviour, Wireshark 4.6, the Wi-Fi path to the real eIM, the eUICC.
- The branch is `claude/exciting-bardeen-ywq6yy` (the session's designated branch), not `claude/euicc-nginx-proxy-plan-sqqlxe`; both started from the same commit `d3e8f65`.

## Next milestone — M1, first step

`local-bridge/proxy-bridge.mjs` with `POST /ingest` (schema 1, pairing by `flowId`, `409 SCHEMA_MISMATCH`), `GET /events` SSE with `id:` and `Last-Event-ID` replay, `GET /state`, the log tailer and the session folder — reusing `ini.mjs` / `lab-conf.mjs` — fed by the `esipa_bridge` option `start-proxy.bat` already passes through `ESIPA_BRIDGE`; then the Vite app skeleton copied from card-trace (`VENDORED.md`, `tools/sync-from-card-trace.mjs`, the ESipa exchanges tab).
