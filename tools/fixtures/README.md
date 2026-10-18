# tools/fixtures — session folders that drive the page without hardware

`session-20261018-m1/` is a session folder as `local-bridge/proxy-bridge.mjs`
writes it, recorded on 18 October 2026 against `tools/eim-stub.mjs` through
nginx 1.31.7 and mitmdump 12.2.3 (PLAN.md §4.4, M1): `flows.jsonl` holds the
addon's records of four exchanges — three `GetEimPackageRequest` answered
`eimPackageError: noEimPackageAvailable (1)` and one `HandleNotificationEsipa`
answered HTTP 204 — with the leg-A facts nginx added (`front`) and the leg-B
facts of the stub (`server`, on the response records). The client and peer
addresses were replaced by the plan's example addresses (`192.168.1.10`,
`192.168.1.20`); nothing else was edited.

Load it with *Load session…* → *Open a folder or a .jsonl…* (or copy the folder
under `lab.ini [paths] sessions_dir` and pick it from the bridge's list). The
`HandleNotificationEsipa` body is a 6-byte test payload, not a real
notification: its `ASN.1` flag is expected.
