# nginx-mitm-proxy

Local inspection proxy, on a Windows PC, for the ESipa traffic between an eUICC
sitting in a PC/SC reader (IPAe inside the eUICC) and its eIM reached over
Wi-Fi: nginx in front terminates the eUICC's TLS with an eIM certificate issued
under the user's SGP.26-style test chain, mitmproxy sits behind it on the
plaintext loopback hop and re-encrypts toward the real eIM, a zero-dependency
Node bridge streams every request and response to a web UI in the style of
comXplorer ([card-trace](https://github.com/GaelNap/card-trace)) where the
ESipa messages are decoded against the SGP.32 ASN.1 schema, a local DNS
responder answers the eUICC's own queries, and a CAT/BIP terminal emulator
plays the mobile equipment and the network (PLMN, APN, local IP, DNS server
address handed out in the OPEN CHANNEL terminal response).

- [`PLAN.md`](PLAN.md) — the detailed plan: decisions versus the discussion,
  target architecture, one section per component, repository layout and code
  sharing with card-trace, configuration files, milestones with acceptance
  tests, test plan, risks and open questions, reference configurations.
- `eUICC_eIM_nginx_proxy_discussion.docx` — the discussion transcript the plan
  is based on.

Nothing is implemented yet: milestone M0 of the plan is the first step.
