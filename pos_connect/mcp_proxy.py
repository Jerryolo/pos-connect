"""MCP stdio proxy: sits between ANY MCP client (Claude Desktop, Cursor, an agent framework...)
and ANY MCP server. Every tools/call goes to the Proof-of-Silence gate first; only ACT_NOW is
forwarded. Everything else is answered locally with isError=true and never reaches the server.

Usage:
  pos-connect --gate https://gate.example.com --agent my-agent -- <server command> [args...]
  pos-mcp-proxy is a DEPRECATED alias of the same command: kept in 0.1.x, planned
  removal in 0.2.0. It prints a one-line notice to stderr (never to stdout).

Hardening (from earlier PoS red-team lessons and the 0.1.5 QA):
  * duplicate JSON keys rejected (parsers disagree on which one wins)
  * NaN / Infinity literals rejected (not JSON; parsers disagree)
  * lines over --max-message-bytes (default 1 MiB) and invalid UTF-8 -> JSON-RPC error, never forwarded
  * tools/call id must be a string or number (not null/bool/object/array)
  * tools/call arguments validated like the gate request (exact JSON types, NFC, no key
    collisions, no lone surrogates) and forwarded in that normalised form
  * any internal error -> JSON-RPC error (fail-closed); the proxy keeps running
  * any method that normalises to "tools/..." other than tools/list is gated or blocked
  * JSON-RPC batches containing a tool method, a nested array, any non-object element,
    or nothing at all are refused as a whole (0.1.6, fix F3)
  * tools/call whose params or arguments are not a JSON object is refused (0.1.6, fix F3)
  * an allowed tools/call is forwarded re-serialised from exactly the object the gate
    evaluated, never as the raw input line (0.1.6)
  * unparseable lines are dropped, never forwarded
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import threading
import unicodedata

from . import __version__
from .client import GateClient, ParamsNotAllowed, blocked_message, parse_json_strict, strict_copy


DEFAULT_MAX_MESSAGE_BYTES = 1024 * 1024   # 1 MiB per JSON-RPC line (H01-R R06)


META_KEY = "_mcp_meta"   # reserved key under which params._meta is shown to (and hashed by) the gate


def parse(line):
    return parse_json_strict(line)


def _norm_method(m) -> str | None:
    if not isinstance(m, str):
        return None
    m = "".join(ch for ch in unicodedata.normalize("NFKC", m) if unicodedata.category(ch)[0] != "C")
    return m.strip().lower()


SAFE_TOOL_METHODS = {"tools/list"}


def _error(msg_id, code, text):
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": text}}


def _valid_id(i) -> bool:
    """JSON-RPC 2.0 request id: string or number (bool excluded). null is refused for tools/call."""
    t = type(i)
    return t is str or t is int or (t is float and i == i and i not in (float("inf"), float("-inf")))


def _safe_id(i):
    return i if _valid_id(i) else None


def _tool_blocked(msg_id, text):
    return {"jsonrpc": "2.0", "id": msg_id,
            "result": {"content": [{"type": "text", "text": text}], "isError": True}}


class Proxy:
    def __init__(self, client: GateClient, origin: str = "model",
                 max_message_bytes: int = DEFAULT_MAX_MESSAGE_BYTES, evidence=None):
        """evidence (0.1.7rc3): OPTIONAL caller-supplied evidence - a list of evidence dicts or a
        callable (tool_name, arguments) -> list. The proxy never creates evidence itself; every item
        is sent with label 'caller-supplied' (prefixing any label it had)."""
        if evidence is not None and not callable(evidence) and not isinstance(evidence, list):
            raise ValueError("evidence must be a list or a callable")
        self.evidence = evidence
        self.client = client
        self.origin = origin
        self.max_message_bytes = int(max_message_bytes)

    def handle_bytes(self, data: bytes):
        """Like handle(), for one raw input line. Never raises: oversize lines, invalid UTF-8 and
        any internal error give a JSON-RPC error (id null) and nothing is forwarded."""
        try:
            body = data.rstrip(b"\r\n")
            if len(body) > self.max_message_bytes:
                return None, [_error(None, -32600, "Message too large; refused by Proof-of-Silence proxy")]
            try:
                text = body.decode("utf-8")
            except UnicodeDecodeError:
                return None, [_error(None, -32700, "Invalid UTF-8; refused by Proof-of-Silence proxy")]
            return self.handle(text)
        except Exception:
            return None, [_error(None, -32603, "Internal proxy error; request refused (fail-closed)")]

    def _evidence(self, name, args):
        if self.evidence is None:
            return None
        items = self.evidence(name, json.loads(json.dumps(args))) if callable(self.evidence) else self.evidence
        if not isinstance(items, list):
            raise ValueError("evidence")
        out = []
        for it in items:
            if not isinstance(it, dict):
                raise ValueError("evidence item")
            it = dict(it)
            lab = it.get("label")
            it["label"] = "caller-supplied" + (f":{lab}" if lab else "")
            out.append(it)
        return out

    def handle(self, line: str):
        """Return (forward_line | None, [local responses]). Never raises (0.1.7rc2, H02-R06):
        any internal or client error gives JSON-RPC -32603 and nothing is forwarded."""
        try:
            return self._handle(line)
        except Exception:
            mid = None
            try:
                m = parse(line)
                if isinstance(m, dict) and _valid_id(m.get("id")):
                    mid = m["id"]
            except Exception:
                pass
            return None, [_error(mid, -32603, "Internal proxy error; request refused (fail-closed)")]

    def _handle(self, line: str):
        # 0.1.7rc2 (H02-R06): the limit counts UTF-8 bytes of the message WITHOUT its line ending
        # (a trailing "\n" or "\r\n"), exactly like handle_bytes().
        if not isinstance(line, str):
            return None, [_error(None, -32600, "Invalid message; refused by Proof-of-Silence proxy")]
        body = line[:-2] if line.endswith("\r\n") else line[:-1] if line.endswith("\n") else line
        try:
            size = len(body.encode("utf-8"))
        except UnicodeEncodeError:
            return None, [_error(None, -32700, "Invalid text (lone surrogate); refused by Proof-of-Silence proxy")]
        if size > self.max_message_bytes:
            return None, [_error(None, -32600, "Message too large; refused by Proof-of-Silence proxy")]
        try:
            msg = parse(body)
        except Exception:
            # invalid JSON, duplicate keys, NaN/Infinity: JSON-RPC parse error, never forwarded
            return None, [_error(None, -32700, "Parse error (invalid JSON, duplicate key or NaN/Infinity); refused by Proof-of-Silence proxy")]
        if isinstance(msg, list):
            ids = [_safe_id(m.get("id")) for m in msg if isinstance(m, dict) and "id" in m]
            bad_shape = (not msg) or any(not isinstance(m, dict) for m in msg)
            tool_like = [m for m in msg if isinstance(m, dict) and
                         (_norm_method(m.get("method")) or "").startswith("tools/") and
                         _norm_method(m.get("method")) not in SAFE_TOOL_METHODS]
            if bad_shape:
                # nested batches ([[...]]), scalars or an empty batch: never forwarded (F3)
                return None, ([_error(i, -32600, "Malformed batch refused by Proof-of-Silence proxy") for i in ids]
                              or [_error(None, -32600, "Malformed batch refused by Proof-of-Silence proxy")])
            if tool_like:
                return None, [_error(i, -32600, "Batch with tool calls refused by Proof-of-Silence proxy")
                              for i in ids]
            return line, []
        if not isinstance(msg, dict):
            return None, [_error(None, -32600, "Invalid request (not an object); refused by Proof-of-Silence proxy")]
        method = _norm_method(msg.get("method"))
        if method is None or not method.startswith("tools/") or method in SAFE_TOOL_METHODS:
            return line, []
        has_id = "id" in msg
        if method != "tools/call" or msg.get("method") != "tools/call":
            # obfuscated or unknown tool method: never forwarded
            return None, ([_error(_safe_id(msg["id"]), -32601, "Method blocked by Proof-of-Silence proxy")] if has_id else [])
        if not has_id:
            return None, []  # tools/call as notification: no reply possible, never executed
        if not _valid_id(msg["id"]):
            return None, [_error(None, -32600, "Invalid id (must be a string or number); tools/call blocked")]
        if msg.get("jsonrpc") != "2.0" or type(msg.get("jsonrpc")) is not str:
            # 0.1.7rc3 (H03-R): checked BEFORE the gate, so a bad version is refused even when
            # the gate would say ACT_NOW
            return None, [_error(msg["id"], -32600, "Invalid JSON-RPC version (must be \"2.0\"); tools/call blocked")]
        params = msg.get("params")
        if not isinstance(params, dict):
            return None, [_error(msg["id"], -32602, "tools/call params must be an object; blocked")]
        name = params.get("name")
        if "arguments" in params and not isinstance(params["arguments"], dict):
            return None, [_error(msg["id"], -32602, "tools/call arguments must be an object; blocked")]
        args = params.get("arguments", {})
        if not isinstance(name, str) or not name:
            return None, [_error(msg["id"], -32602, "tools/call without a tool name blocked")]
        has_meta = "_meta" in params
        if has_meta and not isinstance(params["_meta"], dict):
            return None, [_error(msg["id"], -32602, "tools/call _meta must be an object; blocked")]
        if META_KEY in args:
            # 0.1.7rc3 (H03-R): reserved ALWAYS - otherwise arguments._mcp_meta and params._meta
            # would give the same gate params (same hash) but different forwarded messages
            return None, [_error(msg["id"], -32602, f"tools/call arguments must not contain the reserved key {META_KEY!r}; blocked")]
        try:
            name = strict_copy(name)
            args = strict_copy(args)           # same validation + NFC as the gate request (R01/R02/R06)
            meta = strict_copy(params["_meta"]) if has_meta else None
        except ParamsNotAllowed as e:
            return None, [_error(msg["id"], -32602, f"tools/call arguments not allowed ({e.code}); blocked")]
        # 0.1.7rc2 (H02-R05): params._meta can change how a server runs a tool, so it is bound:
        # the gate sees it under the reserved key META_KEY and it is forwarded exactly as the gate
        # saw it. Any other params key (not name/arguments/_meta) is dropped, never forwarded.
        gate_args = dict(args, **{META_KEY: meta}) if has_meta else args
        try:
            ev = self._evidence(name, args)
        except Exception:
            return None, [_error(msg["id"], -32602, "caller-supplied evidence invalid; blocked")]
        d = self.client.decide(name, gate_args, origin=self.origin, evidence=ev)
        if not d.allowed:
            return None, [_tool_blocked(msg["id"], blocked_message(d))]
        # forward exactly the object the gate evaluated (not the raw line); top level only
        # jsonrpc/id/method/params
        out = {k: msg[k] for k in ("jsonrpc", "id", "method") if k in msg}
        fp = {"name": name}
        if "arguments" in params:
            fp["arguments"] = args
        if has_meta:
            fp["_meta"] = meta
        out["params"] = fp
        try:
            fwd = json.dumps(out, ensure_ascii=False, allow_nan=False)
            fwd.encode("utf-8")                # e.g. a lone surrogate elsewhere in the message
            return fwd, []
        except (TypeError, ValueError, UnicodeEncodeError):  # e.g. 1e400 parsed as inf
            return None, [_error(msg["id"], -32602, "tools/call not representable as JSON; blocked")]


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pos-connect", description="MCP stdio proxy (deprecated alias: pos-mcp-proxy, removal planned in 0.2.0)")
    ap.add_argument("--version", action="version", version=f"pos-connect {__version__}")
    ap.add_argument("--gate", required=False, help="gate base URL (or env POS_GATE_URL)")
    ap.add_argument("--agent", default="mcp-agent")
    ap.add_argument("--origin", default="model")
    ap.add_argument("--receipts", default=None, help="optional local JSONL of client receipts")
    ap.add_argument("--max-message-bytes", type=int, default=DEFAULT_MAX_MESSAGE_BYTES,
                    help="largest accepted input line in bytes (default 1 MiB); larger -> JSON-RPC error")
    ap.add_argument("--evidence-file", default=None,
                    help="OPTIONAL caller-supplied evidence: JSON list of {content_hash, origin, received_at}; "
                         "sent with every tools/call, labelled 'caller-supplied'. The proxy never creates evidence.")
    ap.add_argument("server", nargs=argparse.REMAINDER, help="-- <mcp server command>")
    a = ap.parse_args(argv)
    import os
    if os.path.basename(sys.argv[0] or "").lower().startswith("pos-mcp-proxy"):
        print("pos-connect: 'pos-mcp-proxy' is a deprecated alias (kept in 0.1.x, planned removal "
              "in 0.2.0); use 'pos-connect'.", file=sys.stderr, flush=True)
    cmd = a.server[1:] if a.server[:1] == ["--"] else a.server
    if not cmd:
        ap.error("missing MCP server command after --")
    client = GateClient(a.gate, agent=a.agent, receipts=a.receipts)
    ev = None
    if a.evidence_file:
        with open(a.evidence_file, encoding="utf-8") as f:
            ev = json.load(f)
    proxy = Proxy(client, a.origin, a.max_message_bytes, evidence=ev)

    up = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
    out_lock = threading.Lock()
    stdout = sys.stdout.buffer

    def emit_bytes(b: bytes):
        with out_lock:
            stdout.write(b.rstrip(b"\r\n") + b"\n")
            stdout.flush()

    def emit(obj):
        emit_bytes(json.dumps(obj, ensure_ascii=True).encode("ascii"))

    def pump_up():
        for line in up.stdout:          # server output passed through byte for byte
            emit_bytes(line)

    t = threading.Thread(target=pump_up, daemon=True)
    t.start()
    inp = sys.stdin.buffer
    limit = proxy.max_message_bytes
    try:
        while True:
            line = inp.readline(limit + 3)
            if not line:
                break
            if not line.endswith(b"\n") and len(line) > limit:
                while True:            # drain the rest of an oversize line without buffering it
                    chunk = inp.readline(65536)
                    if not chunk or chunk.endswith(b"\n"):
                        break
                line = b"x" * (limit + 1)
            if not line.strip():
                continue
            fwd, local = proxy.handle_bytes(line)
            for r in local:
                emit(r)
            if fwd is not None:
                try:
                    up.stdin.write(fwd.rstrip("\n").encode("utf-8") + b"\n")
                    up.stdin.flush()
                except (BrokenPipeError, UnicodeEncodeError, ValueError):
                    emit(_error(None, -32603, "Upstream write failed; request not forwarded"))
    finally:
        try:
            up.stdin.close()
        except Exception:
            pass
        try:
            up.wait(timeout=5)
        except Exception:
            up.kill()
        t.join(timeout=2)
    return up.returncode or 0


if __name__ == "__main__":
    sys.exit(main())
