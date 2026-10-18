# Wireshark profile `esipa-lab` (PLAN.md §4.9)

The independent second opinion on the same bytes. Wireshark **4.6.x** with Npcap; leave the installer's
"Legacy loopback support" unticked — loopback traffic is captured on the interface Wireshark lists as
**Adapter for loopback traffic capture** (`\Device\NPF_Loopback`, DLT_NULL framing) without any adapter.
Since 4.6.0 Wireshark ships the `sgp32` dissector, bound to `application/x-gsma-rsp-asn1` and
`/gsma/rsp2/asn1`: requests decode as `EsipaMessageFromIpaToEim`, responses as `EsipaMessageFromEimToIpa`.

## Install

Copy this folder to `%APPDATA%\Wireshark\profiles\esipa-lab\` (Edit → Configuration Profiles → Import → from
directory also works), then pick the profile in the status bar's bottom-right corner. The files:

| File | Holds |
|---|---|
| `dfilters` | the display-filter bookmarks (filter toolbar → bookmark icon) |
| `colorfilters` | the colouring rules (View → Coloring Rules) |
| `preferences` | the columns (time of day, ports, SNI, HTTP), TLS and HTTP reassembly, and the commented `tls.keylog_file` line |

The addresses in `dfilters` are the defaults (`bind_ip 192.168.1.10`); the **Wireshark card of the Proxy tab**
renders the same filters with the live `bind_ip`, the eIM's address and the session's key-log path, each with a
copy button.

## The three captures per session

| Capture point | Filter | What it shows |
|---|---|---|
| Adapter for loopback traffic capture | `tcp.port == 8080` | hop 2, plaintext HTTP between nginx and mitmdump; the SGP.32 tree because nginx and mitmproxy pass `Content-Type` through |
| Adapter for loopback traffic capture — **or the Wi-Fi adapter, see below** | `udp.port == 53 && ip.addr == 192.168.1.10` | the eUICC's DNS queries to the lab responder and its answers (host-local when the emulator runs on this PC) |
| Wi-Fi adapter | `tcp.port == 443 && ip.addr == <eIM>` | leg B, mitmproxy ↔ the real eIM; decrypts with the session's `sslkeys.log` |

**Key log.** mitmdump writes `sessions/<stamp>/sslkeys.log` (`MITMPROXY_SSLKEYLOGFILE`, set by the proxy bridge for
every session). Edit → Preferences → Protocols → TLS → *(Pre)-Master-Secret log filename*, or uncomment the
`tls.keylog_file` line of `preferences`. Only leg B decrypts: leg A (eUICC → nginx) is ECDHE and nginx logs no
keys — its content is the loopback capture, its handshake is visible in the APDU plane (M3).

**Where the host-local DNS datagrams appear (to verify on the PC, PLAN §4.6).** Neither the Npcap guide nor the
Wireshark wiki states whether datagrams from the host to its own Wi-Fi address show on the loopback interface.
With the responder bound to `192.168.1.10:53`, run `Resolve-DnsName eim.test.example -Server 192.168.1.10` and
look for the two datagrams on the loopback interface; if they are absent, capture on the Wi-Fi adapter with the
same filter and note the answer here.

## Acceptance (PLAN §4.9)

The loopback capture shows the SGP.32 tree for the M0 exchange; the SHA-256 of one body is the same in the
pcap (Follow → HTTP stream, export body), in `flows.jsonl` (`bodyB64`) and in the ASN.1 tab; the Wi-Fi capture
decrypts with `sslkeys.log`; no `NewSessionTicket` appears while `[front] tls13 = off` (the amber colouring rule
would show it).
