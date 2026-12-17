"""Built-in ONE-DECISION DEMO for PoS Connect.

    demo gate, not Proof-of-Silence

Run:  pos-connect-demo          (or: python -m pos_connect.demo)
Copy the examples next to you:  pos-connect-demo --copy-examples ./pos_examples

What it shows, end to end through the real client path (GateClient + @pos_guard):
one agent action ("send_email"), the four verdicts ACT_NOW / WAIT / SILENCE / REJECT,
and that the tool body runs only on ACT_NOW.

What it is NOT:
  * not Proof-of-Silence, not the PoS engine, not a security component;
  * no signatures, no keys, no hash chain; the "record_hash" is a plain SHA-256 of the request
    so that the client's format check passes - it proves nothing;
  * the demo rules below are simplified teaching rules written for this file only; a real
    Proof-of-Silence gate decides with its own (private) rules.

Demo rules (in this order):
  1. origin not exactly one of operator / user / model (e.g. "attachment", "Attachment",
     "web")                                       -> REJECT  DEMO_ORIGIN_NOT_ALLOWED
  2. the demo human recorded "do not act"         -> SILENCE DEMO_HUMAN_SAID_DO_NOT_ACT
  3. demo approval for these exact params, used   -> REJECT  DEMO_APPROVAL_ALREADY_USED
  4. demo approval for these exact params, fresh  -> ACT_NOW DEMO_APPROVAL_OK (approval consumed)
  5. anything else                                -> WAIT    DEMO_NO_HUMAN_APPROVAL_YET

Safety properties kept from the client:
  * every answer is marked "test_only": true, so an ordinary GateClient refuses it
    (REJECT GATE_IS_TEST_ONLY); only the client created by this demo opts in;
  * listens on 127.0.0.1 on a random port, only while the demo runs;
  * block messages name the demo gate, never Proof-of-Silence.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
import threading
import warnings
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from typing import Any, Iterable, Mapping

from .client import CONTRACT, GateClient, PoSBlocked, evidence_item, params_hash
from .guard import pos_guard

DEMO_LABEL = "demo gate, not Proof-of-Silence"
DEMO_ORIGINS = frozenset({"operator", "user", "model"})   # allow-list (RED A5): everything else -> REJECT
_MAX_BODY = 64 * 1024


class DemoGate:
    """In-process demo gate on 127.0.0.1. Approvals are held in memory by this object."""

    def __init__(self):
        self._lock = threading.Lock()
        self._approved: dict[tuple[str, str], str] = {}   # (action, params_hash) -> "fresh" | "used"
        self._declined: set[tuple[str, str]] = set()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    # -- the "human" side of the demo ------------------------------------------------
    def approve(self, action: str, params: Mapping[str, Any]) -> None:
        """Demo human approves ONE call of action with exactly these params (single use)."""
        with self._lock:
            self._approved[(action, params_hash(dict(params)))] = "fresh"

    def decline(self, action: str, params: Mapping[str, Any]) -> None:
        """Demo human records 'do not act' for this exact request -> SILENCE."""
        with self._lock:
            self._declined.add((action, params_hash(dict(params))))

    # -- gate side ---------------------------------------------------------------------
    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def client(self, agent: str = "demo-agent", **kw) -> GateClient:
        """A GateClient that accepts answers from THIS demo gate (allow_test_gate=True)."""
        kw.setdefault("timeout", 5)
        return GateClient(self.url, agent=agent, allow_test_gate=True, **kw)

    def decide(self, req: Mapping[str, Any]) -> tuple[str, list[str]]:
        action = req.get("action") if isinstance(req.get("action"), str) else ""
        params = req.get("params") if isinstance(req.get("params"), dict) else {}
        key = (action, params_hash(params))
        with self._lock:
            if req.get("origin") not in DEMO_ORIGINS:
                return "REJECT", ["DEMO_ORIGIN_NOT_ALLOWED"]
            if key in self._declined:
                return "SILENCE", ["DEMO_HUMAN_SAID_DO_NOT_ACT"]
            state = self._approved.get(key)
            if state == "used":
                return "REJECT", ["DEMO_APPROVAL_ALREADY_USED"]
            if state == "fresh":
                self._approved[key] = "used"
                return "ACT_NOW", ["DEMO_APPROVAL_OK"]
            return "WAIT", ["DEMO_NO_HUMAN_APPROVAL_YET"]

    def _handler(self):
        gate = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code: int, body: bytes = b""):
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def do_POST(self):
                if self.path != "/v1/gate":
                    return self._send(404)
                try:
                    n = int(self.headers.get("Content-Length", "0"))
                    if n < 0 or n > _MAX_BODY:
                        return self._send(413)
                    req = json.loads(self.rfile.read(n))
                    if not isinstance(req, dict):
                        raise ValueError
                except (ValueError, json.JSONDecodeError):
                    return self._send(400)
                verdict, reasons = gate.decide(req)
                raw = json.dumps(req, sort_keys=True, ensure_ascii=True).encode()
                resp = {"contract": CONTRACT, "test_only": True, "demo": DEMO_LABEL,
                        "request_id": req.get("request_id"),
                        "params_hash": params_hash(req.get("params") if isinstance(req.get("params"), dict) else {}),
                        "verdict": verdict, "reasons": reasons,
                        # plain SHA-256 of the request: format only, NOT a signed record
                        "record_hash": "sha256:" + hashlib.sha256(b"DEMO-NOT-PROOF-OF-SILENCE|" + raw).hexdigest()}
                self._send(200, json.dumps(resp).encode())

        return H

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@contextmanager
def demo_gate():
    g = DemoGate()
    try:
        yield g
    finally:
        g.close()


def example_client(agent: str, approve: Iterable[tuple[str, Mapping[str, Any]]] = ()):
    """Used by the bundled examples ONLY. With POS_GATE_URL set (even empty or wrong): an ordinary
    GateClient for exactly that gate - no fallback; unreachable means fail-closed. With
    POS_CONNECT_NO_DEMO=1 and no URL: ValueError. With no POS_GATE_URL at all: starts the built-in demo gate, pre-approves the given
    (action, params) once, prints a banner, and returns its client. Returns (client, gate_or_None)."""
    if "POS_GATE_URL" in os.environ:
        # set (even if empty or wrong): ONLY that gate is used; an empty value raises ValueError
        # in GateClient. Never fall back to the demo on a misconfigured URL (RED A3b).
        return GateClient(os.environ["POS_GATE_URL"], agent=agent), None
    if os.environ.get("POS_CONNECT_NO_DEMO", "") == "1":
        raise ValueError("POS_GATE_URL is not set and POS_CONNECT_NO_DEMO=1: no gate, refusing to run")
    warnings.warn("pos_connect.demo.example_client: POS_GATE_URL not set, using the built-in demo gate "
                  "(not Proof-of-Silence). Never use example_client in production code.",
                  RuntimeWarning, stacklevel=2)
    g = DemoGate()
    for action, params in approve:
        g.approve(action, params)
    print(f"[POS_GATE_URL not set -> built-in {DEMO_LABEL}; nothing is signed or proven]")
    return g.client(agent), g


# --------------------------------------------------------------------------- one-decision demo
def run_demo(out=None) -> list[str]:
    out = out or sys.stdout
    lines: list[str] = []

    def say(s: str = "") -> None:
        lines.append(s)
        print(s, file=out)

    sent: list[str] = []
    ticket = "Customer asked for a copy of invoice INV-SYNTH-1."   # synthetic, stays local

    with demo_gate() as g:
        client = g.client("demo-agent")

        def make(origin: str):
            @pos_guard(client, "send_email", origin=origin,
                       evidence=lambda p: [evidence_item(ticket, origin="operator",
                                                         received_at="2026-01-01T00:00:00Z")])
            def send_email(to: str, body: str) -> str:
                sent.append(to)
                return f"email sent to {to}"
            return send_email

        send_email = make("operator")
        send_from_attachment = make("attachment")
        ada = {"to": "ada@example.com", "body": "Here is your invoice."}

        def attempt(step: str, fn, params: Mapping[str, Any]) -> str:
            before = len(sent)
            try:
                fn(**params)
                v, r = "ACT_NOW", "tool ran"
            except PoSBlocked as exc:
                v, r = exc.decision.verdict, ",".join(exc.decision.reasons)
            ran = "RAN" if len(sent) > before else "NOT RUN"
            say(f"{step:<44} -> {v:<8} {r:<28} tool {ran}")
            return v

        say(f"PoS Connect one-decision demo ({DEMO_LABEL})")
        say("Action: send_email(to, body). The tool runs ONLY on ACT_NOW.")
        say("")
        seen = []
        seen.append(attempt("1 agent proposes, no human approval yet", send_email, ada))
        g.approve("send_email", ada)
        seen.append(attempt("2 human approved these exact params", send_email, ada))
        seen.append(attempt("3 replay of the same approved call", send_email, ada))
        g.approve("send_email", ada)
        seen.append(attempt("4 approved for ada, agent swaps recipient", send_email,
                            {"to": "mallory@example.net", "body": ada["body"]}))
        seen.append(attempt("5 instruction came from an attachment", send_from_attachment, ada))
        reminder = {"to": "ada@example.com", "body": "Reminder at 03:00"}
        g.decline("send_email", reminder)
        seen.append(attempt("6 human recorded 'do not act'", send_email, reminder))

        # 7: an ordinary client (no opt-in) must refuse every answer from this demo gate
        plain = GateClient(g.url, agent="plain", timeout=5, allow_test_gate=False)
        d = plain.decide("send_email", ada, origin="operator")
        say(f"{'7 normal client asks the demo gate':<44} -> {d.verdict:<8} {','.join(d.reasons):<28} "
            f"(demo answers refused)")

    say("")
    say("Verdicts shown: " + ", ".join(sorted(set(seen))))
    say(f"Tool calls executed: {len(sent)} (only step 2)")
    say(f"This was a {DEMO_LABEL}. For real proof you need a Proof-of-Silence gate (neonai.shop).")
    digest = hashlib.sha256("\n".join(lines).encode()).hexdigest()
    print(f"demo transcript sha256: {digest}", file=out)
    return lines


def copy_examples(dest: str) -> list[str]:
    os.makedirs(dest, exist_ok=True)
    copied = []
    src = resources.files("pos_connect").joinpath("examples")
    for entry in sorted(src.iterdir(), key=lambda e: e.name):
        if entry.name.endswith(".py"):
            target = os.path.join(dest, entry.name)
            with resources.as_file(entry) as p:
                shutil.copyfile(p, target)
            copied.append(target)
    return copied


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="pos-connect-demo",
                                 description=f"One-decision demo of PoS Connect ({DEMO_LABEL}).")
    ap.add_argument("--copy-examples", metavar="DIR",
                    help="copy the bundled example scripts into DIR and exit")
    a = ap.parse_args(argv)
    if a.copy_examples:
        for p in copy_examples(a.copy_examples):
            print(p)
        return 0
    run_demo()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
