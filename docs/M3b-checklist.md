# M3b — acceptance checklist (PLAN.md §7)

Status on 18 October 2026. The card-free part of M3b is built and checked in
the Linux container with the fake card's session and card-trace's LE910
trace; the acceptance with the real eUICC (§4.7, §8 step 6) waits for the
card in the reader, as instructed.

## Deliverables

| Deliverable (§7 M3b) | File(s) | Status |
|---|---|---|
| qualifier-09 handling with the `40 05 21` TLV | `cat-emulator.mjs` (M3a) | committed, tested (`ctlv-codec.test.mjs`, `cat-emulator.test.mjs`) |
| `follow` and `resolver` | the default policies of `network.ini`; the emulator routes as the card asks and names the case when it leaves the lab | committed (M3a) |
| DNS-ID correlation | `src/utils/dnsCorrelation.ts`; the chip and the four banners in `DnsTab.tsx`; the `rewritten` pill, the BIP channel fact and the `rPLMN` flag in `EsipaExchanges.tsx`; the bypass note of the ESipa empty state | committed (`56ac28e`) |
| `_TLS_DNS.pcapng` with the real endpoints | `src/utils/tlsDnsExport.ts`, the panel chip | committed (`56ac28e`) |

## Checks without the card

| Check | Result |
|---|---|
| chip on the fake-card session (`apdus.jsonl` + `dns.jsonl` of 20261018-211147) | **Passed**: query `eim.test.example` id 0x4242 on channel 1, SEND DATA #19 → the responder's row carries "BIP channel 1 · SEND DATA #19"; no banner (DNS handed out = the responder, TCP to proxy_ip) |
| banner 1, foreign resolver | **Passed** on the LE910 trace against the lab's DNS: "The eUICC queried 212.30.200.199 — it kept its cached DNS address; …" (8 queries found on the trace's UDP channels) |
| banner 2, answer not used | **Passed**: a responder row with the trace's first query ID and `proxy_ip = 192.168.1.10` → "The eUICC resolved eim-demo-lab.eu.tac.thalescloud.io to 192.168.1.10 but opened TCP to 13.38.212.83 — it used a cached eIM address; set [policy] destination = map:13.38.212.83=192.168.1.10 or force-nginx." |
| no banner when the trace agrees with its own DNS and eIM | **Passed** (LE910 trace with its own addresses as the lab's) |
| the page offline | **Passed** (headless Chromium): DNS row "… NOERROR TTL 60 · BIP channel 1 · SEND DATA #19", the chip in the unfolded card, `_TLS_DNS.pcapng` enabled |
| `npm run typecheck && npm run lint && npm run build` | **Passed** |

## Waits for the card (§4.7 acceptance, §8 step 6)

- With `follow` / `resolver`: the qualifier-09 OPEN CHANNEL answered with `40 05 21 C0 A8 01 0A`; the next UDP channel targets `192.168.1.10:53` (not 8.8.8.8) and its query appears in the DNS tab with the same 16-bit ID as the BIP chunk (the chip); the TCP channel targets `192.168.1.10:443`; the TLS parser says "handshake completed"; a GetEimPackageRequest/Response pair appears in the ESipa tab with `rPLMN` equal to `network.ini`'s PLMN (green flag); `_Table.txt` loads in comXplorer with the same overview.
- If the eUICC never sends qualifier 09: the amber banner (foreign resolver or no DNS at all) names it, and `force-nginx` / `answer-in-emulator` remain the path (`rewritten` pills on the rows).
- Negative tests of §8 step 6: `location_status = limited` and a wrong SAN produce the catalogue sentences.

## Next — M4

Hardening (§7 M4): the SGP.32 v1.3 Annex C schema with the vendor overlay and the registry label, TLS 1.3 after the ticket test, the JSON binding pane, SM-DP+ DIRECT-mode roots through the same proxy, the Technitium fallback documented, the error catalogue wired everywhere, the README in comXplorer tone.
