"""TEST ONLY - NOT A PROOF-OF-SILENCE GATE - NEVER USE IN PRODUCTION.

This is a local stub for development, tests and demos. It implements the
pos-connect/1 contract with trivial rules so the plugin can be exercised
without the real (private) Proof-of-Silence engine:

  * origin == "attachment"              -> REJECT (ORIGIN_NOT_ALLOWED)
  * action listed in --allow            -> ACT_NOW (TEST_ALLOW_LIST)
  * otherwise                           -> REJECT (PERMISSION:NO_GRANT, as the real engine 1.1.2)

What it is NOT:
  * no human approval, no grants, no policy - the allow list is the whole "decision"
  * NO REPLAY PROTECTION - it does not remember request_ids or nonces; the same
    request gets the same verdict every time
  * its "test_proof" is an HMAC with TEST_KEY, a PUBLIC constant printed in this
    source file. Anyone can forge it. It expires after TEST_PROOF_TTL_SECONDS (60 s)
    and exists only so tests can see a proof-shaped field. The client does not
    verify it.
  * every answer carries "test_only": true. GateClient REJECTS such answers
    (GATE_IS_TEST_ONLY) unless POS_CONNECT_ALLOW_TESTGATE=1 or allow_test_gate=True.

Start guard: serve(), make_handler() and the command line refuse to start unless the
environment variable POS_CONNECT_ALLOW_TESTGATE is exactly "1"; a running handler answers
503 if the flag is removed. When it starts it emits a
RuntimeWarning and prints a warning to stderr. It listens on 127.0.0.1 only.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
import time
import warnings
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .client import CONTRACT, params_hash as _ph

ENV_FLAG = "POS_CONNECT_ALLOW_TESTGATE"
# PUBLIC test-only key. Not a secret, gives no security, never reuse it anywhere.
TEST_KEY = b"pos-connect-testgate-PUBLIC-TEST-KEY-not-a-secret"
TEST_KEY_ID = "testgate-public-test-key"
TEST_PROOF_TTL_SECONDS = 60
WARNING_TEXT = ("pos_connect.testgate is TEST ONLY: not Proof-of-Silence, public test key, "
                f"{TEST_PROOF_TTL_SECONDS}s proof TTL, no replay protection. Never use in production.")


class TestGateRefused(RuntimeError):
    """Raised when the test gate is started without POS_CONNECT_ALLOW_TESTGATE=1."""


def _check_allowed() -> None:
    if os.environ.get(ENV_FLAG, "") != "1":   # exactly "1" (H01-R R05)
        raise TestGateRefused(
            f"pos_connect.testgate refused to start: set {ENV_FLAG}=1 to confirm this is a "
            "TEST environment. It is not Proof-of-Silence and must never guard real actions.")


def make_handler(allow: set[str], mode: str = "normal"):
    """TEST ONLY request handler. Refuses (TestGateRefused) unless POS_CONNECT_ALLOW_TESTGATE=1,
    and answers 503 to every request if the flag is not set at request time (H01-R R05)."""
    _check_allowed()

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            if os.environ.get(ENV_FLAG, "") != "1":
                self.send_response(503); self.send_header("Content-Length", "0"); self.end_headers(); return
            if self.path != "/v1/gate":
                self.send_response(404); self.end_headers(); return
            n = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(n))
            if req.get("origin") == "attachment":
                verdict, reasons = "REJECT", ["ORIGIN_NOT_ALLOWED"]
            elif req.get("action") in allow:
                verdict, reasons = "ACT_NOW", ["TEST_ALLOW_LIST"]
            else:
                verdict, reasons = "REJECT", ["PERMISSION:NO_GRANT"]
            now = int(time.time())
            record = json.dumps(req, sort_keys=True).encode()
            resp = {"contract": CONTRACT, "test_only": True,
                    "request_id": req.get("request_id"),
                    "params_hash": _ph(req.get("params") or {}),  # recomputed, like a real gate
                    "verdict": verdict, "reasons": reasons,
                    "record_hash": "sha256:" + hashlib.sha256(record).hexdigest(),
                    "test_proof": {
                        "alg": "HMAC-SHA256", "key_id": TEST_KEY_ID,
                        "issued_at": now, "expires_at": now + TEST_PROOF_TTL_SECONDS,
                        "mac": hmac.new(TEST_KEY, record, hashlib.sha256).hexdigest(),
                        "note": "TEST ONLY - public key, forgeable, no replay protection"}}
            # misbehaving modes for adversarial tests
            if mode == "wrong_id":
                resp["request_id"] = "other"
            elif mode == "wrong_hash":
                resp["params_hash"] = "sha256:00"
            elif mode == "no_record":
                resp.pop("record_hash")
            elif mode == "weird_verdict":
                resp["verdict"] = "act_now"
            elif mode == "silence":
                resp["verdict"], resp["reasons"] = "SILENCE", ["TEST_SILENCE"]
            elif mode == "redirect":
                self.send_response(302); self.send_header("Location", getattr(self.server, "redirect_to", "http://127.0.0.1:1/v1/gate"))
                self.send_header("Content-Length", "0"); self.end_headers(); return
            elif mode == "bad_contract":
                resp["contract"] = "pos-connect/2"
            elif mode == "contract_not_string":
                resp["contract"] = 1
            elif mode == "no_contract":
                resp.pop("contract")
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
    """Create the TEST-ONLY gate on 127.0.0.1. Requires POS_CONNECT_ALLOW_TESTGATE=1."""
    _check_allowed()
    warnings.warn(WARNING_TEXT, RuntimeWarning, stacklevel=2)
    print("WARNING: " + WARNING_TEXT, file=sys.stderr, flush=True)
    return ThreadingHTTPServer(("127.0.0.1", port), make_handler(allow, mode))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m pos_connect.testgate",
                                 description="TEST ONLY stub gate. Requires POS_CONNECT_ALLOW_TESTGATE=1.")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--allow", default="read_file", help="comma-separated actions to allow")
    a = ap.parse_args(argv)
    try:
        srv = serve(a.port, set(a.allow.split(",")))
    except TestGateRefused as e:
        print(str(e), file=sys.stderr)
        return 2
    print(f"TEST GATE (NOT Proof-of-Silence) on http://127.0.0.1:{srv.server_address[1]}/v1/gate allow={a.allow}",
          flush=True)
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
