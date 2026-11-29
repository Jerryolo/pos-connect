"""TEST GATE - for development and demos only. It is NOT Proof-of-Silence and signs nothing.
It implements the pos-connect/1 contract with trivial rules so the plugin can be tested
without the real engine:
  * action listed in --allow            -> ACT_NOW
  * origin == "attachment"              -> REJECT (ORIGIN_NOT_ALLOWED)
  * otherwise                           -> WAIT (NO_GRANT)
"""
from __future__ import annotations

import argparse
import hashlib
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def make_handler(allow: set[str], mode: str = "normal"):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            if self.path != "/v1/gate":
                self.send_response(404); self.end_headers(); return
            n = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(n))
            if req.get("origin") == "attachment":
                verdict, reasons = "REJECT", ["ORIGIN_NOT_ALLOWED"]
            elif req.get("action") in allow:
                verdict, reasons = "ACT_NOW", ["TEST_ALLOW_LIST"]
            else:
                verdict, reasons = "WAIT", ["NO_GRANT"]
            from .client import params_hash as _ph
            resp = {"request_id": req.get("request_id"), "params_hash": _ph(req.get("params") or {}),  # recomputed, like a real gate
                    "verdict": verdict, "reasons": reasons,
                    "record_hash": "sha256:" + hashlib.sha256(json.dumps(req, sort_keys=True).encode()).hexdigest()}
            # misbehaving modes for adversarial tests
            if mode == "wrong_id":
                resp["request_id"] = "other"
            elif mode == "wrong_hash":
                resp["params_hash"] = "sha256:00"
            elif mode == "no_record":
                resp.pop("record_hash")
            elif mode == "weird_verdict":
                resp["verdict"] = "act_now"
            elif mode == "garbage":
                body = b"<html>ok</html>"
                self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
                self.wfile.write(body); return
            elif mode == "http500":
                self.send_response(500); self.end_headers(); return
            elif mode == "huge":
                resp["pad"] = "x" * 100_000
            body = json.dumps(resp).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
    return H


def serve(port: int, allow: set[str], mode: str = "normal") -> ThreadingHTTPServer:
    return ThreadingHTTPServer(("127.0.0.1", port), make_handler(allow, mode))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--allow", default="read_file", help="comma-separated actions to allow")
    a = ap.parse_args()
    print(f"TEST GATE (not PoS) on http://127.0.0.1:{a.port}/v1/gate allow={a.allow}")
    serve(a.port, set(a.allow.split(","))).serve_forever()
