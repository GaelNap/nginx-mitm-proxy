"""
esipa_tap.py — mitmproxy addon for the eUICC ↔ eIM inspection proxy (PLAN.md §4.2, Appendix A.3).

Runs inside mitmdump 12.2.3 behind nginx (reverse mode, plain HTTP in from 127.0.0.1:8080, TLS out to the eIM):

  mitmdump --mode reverse:https://<eIM>:443@127.0.0.1:8080 --set keep_host_header=true
           --set esipa_sni=eim.test.example --set esipa_dir=<session folder> --set esipa_bridge=http://127.0.0.1:8734/ingest
           --set ssl_verify_upstream_trusted_ca=<pki>/ci-root.pem --set upstream_cert=false --set http2=false
           --set connection_strategy=lazy --set body_size_limit=8m --set tcp_timeout=600
           -s esipa_tap.py -w +<session folder>/flows.mitm --set flow_detail=1

What it does, and nothing more (observe and relay):
  * server_connect   sets the SNI to esipa_sni, so an eIM targeted by IP still receives the FQDN and is verified against it;
  * requestheaders   lifts nginx's X-Request-ID / X-TLS-* / X-Client-* headers (leg A facts) into flow.metadata["front"]
                     and removes them, so the eIM receives the request as the eUICC sent it;
  * request / response / error   write one JSON record each — schema 1, see _rec() — to <esipa_dir>/flows.jsonl
                     (the record of truth, written before anything else) and POST it to the proxy bridge from a
                     bounded queue drained by a background task, so the eUICC's path never waits for the bridge.

Standard library plus mitmproxy's own `cryptography` dependency only: the frozen Windows installer has no pip.
"""
import asyncio
import base64
import json
import logging
import os
import time
import urllib.request

from mitmproxy import ctx
from cryptography.hazmat.primitives import serialization  # hard dependency of mitmproxy: present in the frozen installer too

FRONT = ("x-request-id", "x-tls-protocol", "x-tls-cipher", "x-tls-curve", "x-tls-sni", "x-client-addr", "x-client-port")
SCHEMA = 1            # record shape; the bridge answers 409 SCHEMA_MISMATCH to a value it does not know
QUEUE_MAX = 1000      # pending POSTs; beyond that the oldest is dropped (its record is already in flows.jsonl)
WARN_EVERY_S = 60.0   # one "bridge unreachable" warning per minute, not per record


class EsipaTap:
    def __init__(self):
        self.path = None
        self.n = 0
        self.dropped = 0
        self.warned_at = 0.0
        self.q = None
        self.task = None

    # ---- options -------------------------------------------------------------------------------------------------
    def load(self, loader):
        loader.add_option("esipa_sni", str, "", "FQDN sent as SNI to the eIM and verified against its certificate (empty: mitmproxy's default)")
        loader.add_option("esipa_dir", str, "C:/esipa-lab/sessions/current", "session folder for flows.jsonl")
        loader.add_option("esipa_bridge", str, "http://127.0.0.1:8734/ingest", "proxy bridge ingest URL (empty: write flows.jsonl only)")

    def running(self):
        os.makedirs(ctx.options.esipa_dir, exist_ok=True)
        self.path = os.path.join(ctx.options.esipa_dir, "flows.jsonl")
        self.q = asyncio.Queue(maxsize=QUEUE_MAX)
        self.task = asyncio.get_running_loop().create_task(self._pump())
        logging.info("esipa_tap: schema %d, records to %s, bridge %s, sni %r",
                     SCHEMA, self.path, ctx.options.esipa_bridge or "(none)", ctx.options.esipa_sni)

    # ---- records -------------------------------------------------------------------------------------------------
    def _put(self, rec):
        self.n += 1
        rec.update(schema=SCHEMA, n=self.n, dropped=self.dropped)
        self.dropped = 0
        data = json.dumps(rec, separators=(",", ":")).encode()
        with open(self.path, "ab") as f:          # the record of truth, written before any POST, bridge or no bridge
            f.write(data + b"\n")
        if not ctx.options.esipa_bridge or self.q is None:
            return
        if self.q.full():                          # bounded POST queue: drop the oldest pending POST, count it in the next record
            self.q.get_nowait()
            self.dropped += 1
        self.q.put_nowait(data)

    async def _pump(self):
        loop = asyncio.get_running_loop()
        while True:
            data = await self.q.get()
            try:
                await loop.run_in_executor(None, self._post, data)
            except Exception as e:                 # the eUICC path never waits for the bridge
                if time.time() - self.warned_at > WARN_EVERY_S:
                    self.warned_at = time.time()
                    logging.warning("bridge unreachable at %s — %d record(s) waiting (%s)",
                                    ctx.options.esipa_bridge, self.q.qsize() + 1, e)

    def _post(self, data):
        req = urllib.request.Request(ctx.options.esipa_bridge, data, {"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=2).read()

    # ---- hooks ---------------------------------------------------------------------------------------------------
    def server_connect(self, data):
        if ctx.options.esipa_sni:
            data.server.sni = ctx.options.esipa_sni   # SNI sent, FQDN verified (otherwise, by IP: "IP address mismatch")

    def requestheaders(self, flow):                   # eUICC-leg facts: keep, then hide from the eIM
        flow.metadata["front"] = {k: flow.request.headers.get(k) for k in FRONT}
        for k in FRONT:
            flow.request.headers.pop(k, None)

    def request(self, flow):
        self._put(self._rec(flow, "request"))

    def response(self, flow):
        self._put(self._rec(flow, "response"))

    def error(self, flow):
        self._put({**self._rec(flow, "error"), "error": flow.error.msg if flow.error else None})

    def _rec(self, f, phase):
        m = f.response if phase == "response" and f.response else f.request
        sc = f.server_conn
        return {
            "flowId": f.id, "phase": phase, "ts": time.time(), "front": f.metadata.get("front"),
            "method": f.request.method, "path": f.request.path, "host": f.request.host_header,
            "status": f.response.status_code if f.response else None,
            "reason": f.response.reason if f.response else None,
            "httpVersion": m.http_version,
            "headers": list(m.headers.items(multi=True)), "contentType": m.headers.get("content-type"),
            "tStart": m.timestamp_start, "tEnd": m.timestamp_end,
            "size": len(m.raw_content or b""),
            "bodyB64": base64.b64encode(m.raw_content or b"").decode(),   # byte-exact; "" for 204
            "client": list(f.client_conn.peername or []),
            "server": {                                                     # null/empty on the request record (connection_strategy=lazy)
                "peer": list(sc.peername or []), "sni": sc.sni, "tls": sc.tls_version, "cipher": sc.cipher,
                "alpn": (sc.alpn or b"").decode(errors="replace"), "tlsSetup": sc.timestamp_tls_setup,
                "certChainB64": [
                    base64.b64encode(c.to_cryptography().public_bytes(serialization.Encoding.DER)).decode()
                    for c in (sc.certificate_list or [])
                ],   # mitmproxy.certs.Cert has to_pem()/to_pyopenssl()/to_cryptography(), no to_der()
            },
        }


addons = [EsipaTap()]
