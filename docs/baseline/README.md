# docs/baseline — reference capture for M0

This folder holds what the lab was derived from, so that every default in
`local-bridge/lab.ini` and `local-bridge/network.ini` can be traced to an
observation. PLAN.md §7 (M0) asks for three things here; the first two need the
lab PC and the real eIM, the third needs the eUICC and a terminal that drives
it. What is already here comes from card-trace's LE910 trace (commit
`8b7781c`, `src/assets/le910q1_directDownload_withNewGSMACi_NOK_01.xti` and
`3-Indirect_Download_2nd Download after Interruption_Ok.txt`), read in this
milestone; the file names below are the ones to fill in on the PC.

| File | Content | Status |
|---|---|---|
| `eim-s_client.txt` | `openssl s_client` transcript of the **real** eIM: chain, chosen suite, record sizes (`tools/capture-baseline.bat` writes it) | to record on the PC |
| `eim-curl-headers.txt` | the response headers of a `curl.exe -v` POST to the real eIM: `Content-Type`, `X-Admin-Protocol`, HTTP version, framing (same script) | to record on the PC |
| `euicc-boot-*.txt` / `*.pcapng` | one comXplorer PC/SC or USB capture of a direct eUICC boot (not committed: it carries the EID; only this README's answers are) | hardware-dependent (PC/SC reader + modem announced; the modem drives the card, comXplorer captures) |

Nothing with an EID, a key log or a session folder is committed
(`.gitignore`: `docs/baseline/*.pcapng`, `*.jsonl`, `*.mitm`, `sslkeys*.log`).

## The four questions M0 must answer, and what the LE910 trace says

The questions of PLAN.md §7: *qualifier 09 sent? which DNS IP? TLS 1.2 or 1.3?
SNI?* Until the lab eUICC is captured, the defaults are those of the LE910
trace (a Telit LE910 modem driving a Thales test eUICC, 3 September 2026):

| Question | LE910 trace (assumed for the lab eUICC until its own capture) | Where it lands |
|---|---|---|
| OPEN CHANNEL with command qualifier `09` (immediate link + DNS server address requested)? | **Yes, four times in one power cycle**: `D0 12 81 03 01 40 09 82 02 81 82 05 00 35 01 03 39 02 05 78` (bearer `03` default bearer, buffer 1400, no transport level, no destination) | `network.ini [terminal] profile` byte 33 = `03`; the emulator answers bit 4 whatever the bearer type (PLAN §4.7) |
| Which DNS IP does the eUICC then use? | The terminal response handed out **two** servers with the CR bit clear, `40 05 21 D4 1E C8 C7 40 05 21 D4 1E C8 C8` (212.30.200.199, 212.30.200.200), and the next UDP channel went to **212.30.200.199:53** — the first address returned: `D0 1E 81 03 01 40 03 82 02 81 82 05 00 35 01 03 39 02 05 78 3C 03 01 00 35 3E 05 21 D4 1E C8 C7`. The other trace (a Thales test tool) went straight to `8.8.8.8:53` with no qualifier-09 open: that is the "cached DNS address" case of PLAN §4.4 | `network.ini [bearer] dns` = one address (the PC's Wi-Fi IP); the answer to open question 4 is "every session" (given by the user, consistent with this trace) |
| TLS 1.2 or 1.3? | **TLS 1.2** only: ClientHello `03 03`, five suites offered `00 AE C0 2C C0 2B 00 8C 00 8B` (TLS_PSK_WITH_AES_128_CBC_SHA256, ECDHE-ECDSA-AES256-GCM-SHA384, ECDHE-ECDSA-AES128-GCM-SHA256, TLS_PSK_WITH_AES_128_CBC_SHA, TLS_PSK_WITH_3DES_EDE_CBC_SHA), no `supported_versions` extension, session id length 0; the eIM chose **`C0 2B` ECDHE-ECDSA-AES128-GCM-SHA256**; groups `secp256r1` only; signature algorithm `04 03` (ecdsa_secp256r1_sha256) only; ec_point_formats uncompressed | `lab.ini [front] tls13 = off`, `curve = prime256v1`; `nginx.conf` `ssl_ciphers` keeps the two ECDHE-ECDSA suites, `SignatureAlgorithms ECDSA+SHA256` |
| SNI? | **Yes**, `server_name` = the eimFqdn (`eim-demo-lab.eu.tac.thalescloud.io` in that lab); the ServerHello echoed an empty `server_name` extension | `lab.ini [eim] fqdn` is the SNI, the Host header, the DNS name and the leaf's SAN |

Two more facts of the same ClientHello matter for the front and are not in
the plan's §2 table:

- **`max_fragment_length` = `01` (2^9 = 512 bytes)**, RFC 6066, offered by the
  eUICC and **accepted by the real eIM** (the ServerHello carries
  `00 01 00 01 01`). OpenSSL negotiates this extension on the server side by
  itself since 1.1.1, so nginx's records toward the eUICC are at most 512
  bytes whatever `ssl_buffer_size` says; `ssl_buffer_size 4k` stays as the
  upper bound. The s_client check of PLAN A.7 can add `-maxfraglen 512` to
  reproduce the eUICC's record size (verified on the Linux nginx 1.31.7 /
  OpenSSL 3.5.9 build in M0: with `-maxfraglen 512 -tlsextdebug` s_client
  prints `TLS server extension "max fragment length" (id=1), len=1`, i.e.
  nginx accepted the 512-byte limit).
- **No `session_ticket`, no `extended_master_secret`, no `renegotiation_info`**
  extension is offered, so `ssl_session_tickets off` and `ssl_session_cache
  off` change nothing on the wire for this client; they stay for the TLS 1.3
  case and for other eUICCs.

The TCP channels of the LE910 trace went to `13.38.212.83:443` (the eIM) and
`34.8.202.126:443` (the SM-DP+, DIRECT mode); the ESipa messages inside them
are TLS-encrypted in the APDU plane, so `Content-Type` and `X-Admin-Protocol`
(open question 3) stay **unknown** until the real eIM is probed from the PC —
that is what `eim-curl-headers.txt` is for.

## Answers given with the task (18 October 2026)

| Open question (PLAN.md top) | Answer | Consequence in M0 |
|---|---|---|
| 1 trust anchor | `trustedEimPkTls` (pinned eIM key) | **The MITM only works if the leaf nginx serves carries the key provisioned in the card.** `pki/make-test-pki.ps1 -ReuseKey <file>` signs the leaf over an existing P-256 key; with the real eIM's private key out of reach the card must be re-provisioned with `pki/eim-tls.pem`'s public key (the script prints it as `eim-tls.pub.pem` and as the raw 65-byte point for `trustedEimPkTls`). PLAN §9 names this risk. |
| 2 CERT.EIM.TLS issuer | a sub-CA | `make-test-pki.ps1` also creates `eim-subca.pem` and signs `eim-tls-subca.pem` under it; `lab.ini [front] chain = leaf+subca` serves leaf + sub-CA (the card pins the key, so the chain is only cosmetic — the real eIM's chain shape is mirrored for the s_client comparison) |
| 3 Content-Type / X-Admin-Protocol / TLS version of the real pair | unknown | `[eim] admin_protocol = gsma/rsp/v1.3.0` by default; the real values go into `eim-curl-headers.txt` |
| 4 qualifier-09 behaviour | every session | matches the LE910 trace (four per power cycle) |
| 6 SGP.32 v1.3 Annex C text | may be committed | M4 |
| 7 eIM reachable | FQDN only | `[eim] upstream = https://eim.test.example:443`, resolved by Windows; the addon's `esipa_sni` stays set so both modes behave identically (PLAN §4.2) |
| 8 eimSupportedProtocol | HTTPS | in scope |
| 9 TCP connection | one per procedure | `[front] keepalive_s = 600` ≥ the poll interval, the TLS & HTTP view groups by `$connection` |
| 10 curve | NIST P-256 | `[front] curve = prime256v1`, `ec_paramgen_curve:P-256` in the PKI script |
| 11 terminal for the boot capture | PC/SC reader and a modem | the eUICC boot capture is possible (comXplorer on the modem's USB or the reader) but needs the PC: hardware-dependent in this milestone |
| 12 fixed Wi-Fi IPv4 | unknown | `[front] bind_ip = auto` |
| 13 Windows features, display language | unknown | `tools/check-ports.bat` reports the holders of 443 / 8080 / 53 and the excluded port ranges; `[dns] upstream = auto` resolves by interface index, never by alias |
| reader model, eUICC model | unknown | the emulator handles both TPDU- and APDU-level readers (M3) |
| eimFqdn / eimId | `eimFqdn` (the eimId is the FQDN) | `[eim] eim_id = eim.test.example` = `fqdn`; CN of the leaf = the FQDN |

The example FQDN `eim.test.example` and the example addresses of PLAN §1 stay
in the committed INI files; the real eimFqdn of the lab eUICC replaces them on
the PC (one key in `lab.ini`, the SAN of the leaf follows at the next
`make-test-pki.bat` run).

## How to record the two PC-side files

From the repository root on the lab PC, with OpenSSL and curl on `PATH`:

```
tools\capture-baseline.bat <eIM FQDN> [<eIM IP>]
```

writes `docs\baseline\eim-s_client.txt` (chain, suite, "Maximum Fragment
Length" when `-maxfraglen 512` is accepted) and `docs\baseline\eim-curl-headers.txt`
(the response headers of a POST of the `BF 4F …` GetEimPackageRequest of
`public/asn1-workflow.ini`; the eIM may answer an eimPackageError since the EID
is not its own — the headers are what matters). Both files are text and safe
to commit; review them for addresses you do not want in git.
