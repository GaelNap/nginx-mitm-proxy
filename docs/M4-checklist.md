# M4 — acceptance checklist (PLAN.md §7)

Status on 18 October 2026, Linux container; "PC" marks what the Windows PC
must confirm, "card" what needs the eUICC.

## Deliverables

| Deliverable (§7 M4) | File(s) | Status |
|---|---|---|
| SGP.32 v1.3 Annex C schema with the vendor overlay file and the registry label | `src/assets/sgp32-vendor-overlay.asn`, `src/assets/sgp32-ipae-configuration.asn` (GSMA part), `src/utils/esipaRegistry.ts` | overlay split and committed (`2b6870a`); **v1.3 text not obtainable** (GSMA site 403 without an account, public pages list v1.0.1) — the v1.2-based module stays, the README's *Schema* section says how to drop v1.3 in |
| TLS 1.3 after the ticket test | `tools/check-tls13.ps1`, `.bat`; the renderer's `NumTickets 0` (M0) | reproduced on Linux: 0 tickets with `NumTickets 0`, 2 without; `tls13` stays off by default; **PC**: run `tools\check-tls13.bat` once |
| JSON binding pane | `EsipaExchanges.tsx` (`PayloadBlock`, `jsonFunctionOf`) | committed (`aff2311`) |
| SM-DP+ DIRECT-mode roots through the same proxy | `esipaRegistry.ts` (M1), README *Schema* / *Run the lab* | decoding in place; routing = `[eim] upstream` pointed at the SM-DP+ (deviation (4) in PLAN §9) |
| Technitium fallback documented | `local-bridge/technitium.mjs`, `technitium.test.mjs`, the `[dns] mode = technitium` wiring, README *DNS* | committed (`c846741`), fake-API test; **PC**: against a real Technitium 15.x |
| error catalogue wired everywhere | `flowModel.ts` `explainMitmError`, `cat-bridge.mjs` `cardGone`, the existing sentences of M2/M3, README *Troubleshooting* | committed |
| README in comXplorer tone | `README.md` on the §5 outline | committed |

## Acceptance tests

| Test (§7 M4) | Result |
|---|---|
| pulling the reader produces the catalogued sentence | **Built**: the helper's card-gone codes and the reader poll stop the emulator and set "The card was pulled from <reader> (or the reader unplugged) — the proactive session is lost: put it back and Connect the eUICC… again"; shown in the panel's status box and the Network events. **PC + card**: pull the reader during a run |
| killing nginx produces the catalogued sentence | **Passed (M2, Linux)**: the master pid vanishing turns the nginx card red with "nginx master N is gone", the status box `ko`; **PC**: `taskkill /IM nginx.exe /F` during a run |
| a wrong SAN produces the catalogued sentence | **Passed (M2, Linux)**: `eim-tls-norid.pem` / `-Fqdn other.example` → the served-chain pill "SAN other.example ≠ eim.test.example" and, on the handshake, the red `TLS` row "bad certificate" reading |
| a bad trust file produces the catalogued sentence | **Passed (M0 + M4, Linux)**: a wrong `[eim] trusted_ca` → mitmproxy's error record; the row now reads "… — lab.ini [eim] trusted_ca does not reach the eIM's chain: against the stand-in it is ci-root.pem, against the real eIM the eIM's CI certificate copied into pki/." |
| a reviewer reproduces M3b from the README alone | **Written**: README *Run the lab* steps 1–11 (PKI, lab.ini, ports, bridges, *Start the proxy*, the s_client / curl checks, the fake IPAe, the baseline, the CAT bridge and *Connect the eUICC…*, what each tab must show, the exports); **PC + card** to walk it |
| the schema regression | **Passed**: 88 payloads × 3 roots = 264 decodes identical before and after the split; 237 registry types in both; `npm run vendor:check -- ../card-trace` → 43 files match with the recorded edit |
| `node --test local-bridge/*.test.mjs` | **Passed**: 46 pass, 0 fail (the Technitium test added) |
| `npm run typecheck && npm run lint && npm run build` | **Passed** |

## To run on the PC

1. `tools\check-tls13.bat` — expects "NewSessionTicket with NumTickets 0: 0" then "without it: 2"; only then set `[front] tls13 = on` if a TLS 1.3 eUICC ever shows up.
2. With Technitium installed and `[dns] mode = technitium`: *Start the proxy* → the DNS card reads "Technitium fallback: zone kept, query log polled"; `Resolve-DnsName eim.test.example -Server <bind_ip>` appears as a row (source `local`, no BIP chip).
3. The four acceptance tests above with the card in the reader.

## Open

- The SGP.32 v1.3 Annex C text: download with a GSMA account, save as `src/assets/SGP32Definitions-v1.3.asn`, point the import in `esipaRegistry.ts` at it, set the label; the overlay stays. The §4.5 check (`grep -c -E '^\s*[A-Z][A-Za-z0-9-]* ::=' SGP32Definitions-v1.3.asn` = 129) is still to run on the downloaded file.
