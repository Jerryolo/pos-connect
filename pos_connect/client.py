"""PoS Connect - gate client.

Talks to a Proof-of-Silence gate ONLY over HTTP (contract "pos-connect/1",
see CONTRACT.md). It contains no engine logic: the gate decides, this
client enforces the decision and fails closed on anything unexpected.

Rule: the wrapped action runs only when the gate returned ACT_NOW for
exactly this request (same request_id, same params_hash). Everything
else - WAIT, SILENCE, REJECT, unknown verdict, timeout, HTTP error,
malformed JSON, mismatched echo - blocks the action.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
import unicodedata
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass, field
from typing import Any, Mapping
from urllib.parse import urlparse

CONTRACT = "pos-connect/1"
ALLOW = "ACT_NOW"
KNOWN_VERDICTS = {"ACT_NOW", "WAIT", "SILENCE", "REJECT"}

# Keys whose values never leave the process (redacted at every depth).
SECRET_MARKERS = (
    "password", "passwd", "secret", "token", "api_key", "apikey",
    "authorization", "private_key", "cookie", "session", "credential",
)
REDACTED = "[REDACTED]"
MAX_RESPONSE_BYTES = 64 * 1024


class PoSBlocked(Exception):
    """Raised when the gate did not allow the action. The action did NOT run."""

    def __init__(self, decision: "Decision"):
        self.decision = decision
        super().__init__(
            f"Proof-of-Silence blocked '{decision.action}': "
            f"{decision.verdict} {list(decision.reasons)}"
        )


@dataclass(frozen=True)
class Decision:
    request_id: str
    action: str
    verdict: str
    reasons: tuple = ()
    record_hash: str | None = None
    local: bool = False  # True = decided by this client (gate not reached / invalid answer), NOT a signed gate record
    raw: Mapping[str, Any] = field(default_factory=dict)

    @property
    def allowed(self) -> bool:
        return self.verdict == ALLOW and not self.local


def _is_secret_key(key: str) -> bool:
    k = key.lower().replace("-", "_")
    return any(m in k for m in SECRET_MARKERS)


def redact(value: Any) -> Any:
    """Recursively redact secret-looking keys (nested dicts and lists too)."""
    if isinstance(value, Mapping):
        return {
            str(k): (REDACTED if _is_secret_key(str(k)) else redact(v))
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    return value


def canonical_json(value: Any) -> bytes:
    """Sorted keys, compact separators, NFC-normalised strings, UTF-8."""
    def norm(v):
        if isinstance(v, str):
            return unicodedata.normalize("NFC", v)
        if isinstance(v, Mapping):
            return {norm(str(k)): norm(x) for k, x in v.items()}
        if isinstance(v, (list, tuple)):
            return [norm(x) for x in v]
        return v
    return json.dumps(norm(value), sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, default=str).encode("utf-8")


def params_hash(params: Mapping[str, Any]) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(params)).hexdigest()


def _evidence_list(items) -> list[dict]:
    """Evidence = references by hash. A string is a content_hash; a dict may add
    origin, received_at (ISO-8601 with offset) and label. The content never leaves you."""
    out = []
    for it in items or []:
        if isinstance(it, str):
            it = {"content_hash": it}
        if not isinstance(it, Mapping) or not isinstance(it.get("content_hash"), str):
            continue
        out.append({k: str(it[k]) for k in ("content_hash", "origin", "received_at", "label") if k in it})
    return out


def evidence_hash(content: bytes | str) -> str:
    """sha256:<hex> of a piece of evidence (e.g. the ticket text) - send this, not the content."""
    if isinstance(content, str):
        content = content.encode("utf-8")
    return "sha256:" + hashlib.sha256(content).hexdigest()


def _clean(text: Any, limit: int = 200) -> str:
    """Strip control / zero-width characters before echoing anything back to a model."""
    s = str(text)
    s = "".join(ch for ch in s if unicodedata.category(ch)[0] != "C")
    return s[:limit]


class GateClient:
    """HTTP client for a Proof-of-Silence gate.

    gate_url   base URL of the gate, e.g. https://gate.example.com  (POST {gate_url}/v1/gate)
    token      bearer token; default env POS_GATE_TOKEN
    agent      agent identifier sent with every request
    receipts   optional path to a local JSONL file of client receipts (unsigned, for your own audit)
    """

    def __init__(self, gate_url: str | None = None, *, token: str | None = None,
                 agent: str = "agent", timeout: float = 10.0,
                 receipts: str | None = None, allow_insecure_http: bool = False):
        gate_url = (gate_url or os.environ.get("POS_GATE_URL", "")).rstrip("/")
        if not gate_url:
            raise ValueError("gate_url missing (argument or POS_GATE_URL)")
        u = urlparse(gate_url)
        local_host = u.hostname in ("localhost", "127.0.0.1", "::1")
        if u.scheme != "https" and not (u.scheme == "http" and (local_host or allow_insecure_http)):
            raise ValueError("gate_url must be https:// (plain http only for localhost)")
        self.endpoint = gate_url + "/v1/gate"
        self.token = token if token is not None else os.environ.get("POS_GATE_TOKEN")
        self.agent = agent
        self.timeout = timeout
        self.receipts = receipts
        self._lock = threading.Lock()

    # -- public -----------------------------------------------------------
    def decide(self, action: str, params: Mapping[str, Any] | None = None, *,
               origin: str = "model", evidence: list | None = None,
               context: Mapping[str, Any] | None = None) -> Decision:
        """Ask the gate. Never raises for gate problems - returns a blocking Decision instead."""
        params = dict(params or {})
        # redact, then round-trip through canonical JSON so what is sent == what is hashed
        safe_params = json.loads(canonical_json(redact(params)))
        req = {
            "contract": CONTRACT,
            "request_id": str(uuid.uuid4()),
            "agent": self.agent,
            "action": action,
            "origin": origin,
            "params": safe_params,
            "params_hash": params_hash(safe_params),
            "evidence": _evidence_list(evidence),
            "context": dict(context or {}),
            "client_ts": int(time.time()),
        }
        decision = self._call(req)
        self._write_receipt(req, decision)
        return decision

    def require(self, action: str, params: Mapping[str, Any] | None = None, **kw) -> Decision:
        """Like decide(), but raises PoSBlocked unless the action is allowed."""
        d = self.decide(action, params, **kw)
        if not d.allowed:
            raise PoSBlocked(d)
        return d

    # -- internals --------------------------------------------------------
    def _local(self, req, reason) -> Decision:
        return Decision(request_id=req["request_id"], action=req["action"],
                        verdict="REJECT", reasons=(reason,), local=True)

    def _call(self, req: dict) -> Decision:
        body = json.dumps(req, ensure_ascii=False).encode("utf-8")
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        http_req = urllib.request.Request(self.endpoint, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(http_req, timeout=self.timeout) as resp:
                if resp.status != 200:
                    return self._local(req, f"GATE_HTTP_{resp.status}")
                raw = resp.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as e:
            return self._local(req, f"GATE_HTTP_{e.code}")
        except Exception:
            return self._local(req, "GATE_UNREACHABLE")
        if len(raw) > MAX_RESPONSE_BYTES:
            return self._local(req, "GATE_RESPONSE_TOO_LARGE")
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception:
            return self._local(req, "GATE_RESPONSE_NOT_JSON")
        if not isinstance(data, dict):
            return self._local(req, "GATE_RESPONSE_NOT_OBJECT")
        if data.get("request_id") != req["request_id"]:
            return self._local(req, "GATE_REQUEST_ID_MISMATCH")
        if data.get("params_hash") != req["params_hash"]:
            return self._local(req, "GATE_PARAMS_HASH_MISMATCH")
        verdict = data.get("verdict")
        if not isinstance(verdict, str) or verdict not in KNOWN_VERDICTS:
            return self._local(req, "GATE_VERDICT_UNKNOWN")
        reasons = data.get("reasons") or []
        if not isinstance(reasons, list):
            reasons = [reasons]
        record_hash = data.get("record_hash")
        if verdict == ALLOW and not (isinstance(record_hash, str) and record_hash.startswith("sha256:")):
            # an allow without a gate record is not evidence of a decision
            return self._local(req, "GATE_ALLOW_WITHOUT_RECORD")
        return Decision(request_id=req["request_id"], action=req["action"], verdict=verdict,
                        reasons=tuple(_clean(r, 80) for r in reasons[:20]),
                        record_hash=record_hash if isinstance(record_hash, str) else None,
                        raw=data)

    def _write_receipt(self, req: dict, d: Decision) -> None:
        if not self.receipts:
            return
        line = {
            "receipt": "pos-connect/client-receipt-1 (unsigned)",
            "request_id": d.request_id, "action": d.action, "agent": req["agent"],
            "params_hash": req["params_hash"], "verdict": d.verdict,
            "reasons": list(d.reasons), "record_hash": d.record_hash,
            "local_decision": d.local, "ts": req["client_ts"],
        }
        try:
            with self._lock, open(self.receipts, "a", encoding="utf-8") as f:
                f.write(json.dumps(line, ensure_ascii=False) + "\n")
        except OSError:
            pass  # receipts are a convenience; the gate holds the signed record


def blocked_message(d: Decision) -> str:
    """Safe, short text for a model when an action was blocked."""
    src = "local (gate not confirmed)" if d.local else "gate"
    return (f"BLOCKED by Proof-of-Silence: action '{_clean(d.action, 80)}' was NOT executed. "
            f"Verdict {d.verdict} ({src}); reasons: {', '.join(d.reasons) or '-'}. "
            f"Do not retry the same request; a human must decide or provide evidence.")
