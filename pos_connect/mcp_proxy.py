"""MCP stdio proxy: sits between ANY MCP client (Claude Desktop, Cursor, an agent framework...)
and ANY MCP server. Every tools/call goes to the Proof-of-Silence gate first; only ACT_NOW is
forwarded. Everything else is answered locally with isError=true and never reaches the server.

Usage:
  pos-mcp-proxy --gate https://gate.example.com --agent my-agent -- <server command> [args...]

Hardening (from earlier PoS red-team lessons):
  * duplicate JSON keys rejected (parsers disagree on which one wins)
  * any method that normalises to "tools/..." other than tools/list is gated or blocked
  * JSON-RPC batches containing a tool method are refused as a whole
  * unparseable lines are dropped, never forwarded
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import threading
import unicodedata

from .client import GateClient, blocked_message


class _DuplicateKey(ValueError):
    pass


def _no_dupes(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise _DuplicateKey(k)
        out[k] = v
    return out


def parse(line: str):
    return json.loads(line, object_pairs_hook=_no_dupes)


def _norm_method(m) -> str | None:
    if not isinstance(m, str):
        return None
    m = "".join(ch for ch in unicodedata.normalize("NFKC", m) if unicodedata.category(ch)[0] != "C")
    return m.strip().lower()


SAFE_TOOL_METHODS = {"tools/list"}


def _error(msg_id, code, text):
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": text}}


def _tool_blocked(msg_id, text):
    return {"jsonrpc": "2.0", "id": msg_id,
            "result": {"content": [{"type": "text", "text": text}], "isError": True}}


class Proxy:
    def __init__(self, client: GateClient, origin: str = "model"):
        self.client = client
        self.origin = origin

    def handle(self, line: str):
        """Return (forward_line | None, [local responses])."""
        try:
            msg = parse(line)
        except Exception:
            return None, []
        if isinstance(msg, list):
            tool_like = [m for m in msg if isinstance(m, dict) and
                         (_norm_method(m.get("method")) or "").startswith("tools/") and
                         _norm_method(m.get("method")) not in SAFE_TOOL_METHODS]
            if tool_like:
                return None, [_error(m.get("id"), -32600, "Batch with tool calls refused by Proof-of-Silence proxy")
                              for m in msg if isinstance(m, dict) and "id" in m]
            return line, []
        if not isinstance(msg, dict):
            return None, []
        method = _norm_method(msg.get("method"))
        if method is None or not method.startswith("tools/") or method in SAFE_TOOL_METHODS:
            return line, []
        has_id = "id" in msg
        if method != "tools/call" or msg.get("method") != "tools/call":
            # obfuscated or unknown tool method: never forwarded
            return None, ([_error(msg["id"], -32601, "Method blocked by Proof-of-Silence proxy")] if has_id else [])
        if not has_id:
            return None, []  # tools/call as notification: no reply possible, never executed
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        name = params.get("name")
        args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        if not isinstance(name, str) or not name:
            return None, [_error(msg["id"], -32602, "tools/call without a tool name blocked")]
        d = self.client.decide(name, args, origin=self.origin)
        if not d.allowed:
            return None, [_tool_blocked(msg["id"], blocked_message(d))]
        return line, []


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pos-mcp-proxy")
    ap.add_argument("--gate", required=False, help="gate base URL (or env POS_GATE_URL)")
    ap.add_argument("--agent", default="mcp-agent")
    ap.add_argument("--origin", default="model")
    ap.add_argument("--receipts", default=None, help="optional local JSONL of client receipts")
    ap.add_argument("server", nargs=argparse.REMAINDER, help="-- <mcp server command>")
    a = ap.parse_args(argv)
    cmd = a.server[1:] if a.server[:1] == ["--"] else a.server
    if not cmd:
        ap.error("missing MCP server command after --")
    client = GateClient(a.gate, agent=a.agent, receipts=a.receipts)
    proxy = Proxy(client, a.origin)

    up = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                          encoding="utf-8", bufsize=1)
    out_lock = threading.Lock()

    def emit(obj_or_line):
        s = obj_or_line if isinstance(obj_or_line, str) else json.dumps(obj_or_line, ensure_ascii=False)
        with out_lock:
            sys.stdout.write(s.rstrip("\n") + "\n")
            sys.stdout.flush()

    def pump_up():
        for line in up.stdout:
            emit(line)

    t = threading.Thread(target=pump_up, daemon=True)
    t.start()
    try:
        for line in sys.stdin:
            if not line.strip():
                continue
            fwd, local = proxy.handle(line)
            for r in local:
                emit(r)
            if fwd is not None:
                up.stdin.write(fwd.rstrip("\n") + "\n")
                up.stdin.flush()
    finally:
        try:
            up.stdin.close()
        except Exception:
            pass
        up.wait(timeout=5)
        t.join(timeout=2)
    return up.returncode or 0


if __name__ == "__main__":
    sys.exit(main())
