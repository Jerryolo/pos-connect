"""PoS Connect - gate client.

Talks to a Proof-of-Silence gate ONLY over HTTP (contract "pos-connect/1",
see CONTRACT.md). It contains no engine logic: the gate decides, this
client enforces the decision and fails closed on anything unexpected.

Rule: the wrapped action runs only when the gate returned ACT_NOW for
exactly this request (same request_id, same params_hash, same contract).
Everything else - WAIT, SILENCE, REJECT, unknown verdict, unknown or
incompatible contract version, timeout, HTTP error, malformed JSON,
mismatched echo, an answer from the test-only gate - blocks the action.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import threading
import time
import unicodedata
import urllib.error
import urllib.request
import uuid
import warnings
from dataclasses import dataclass, field
from typing import Any, Mapping
from urllib.parse import urlparse

CONTRACT = "pos-connect/1"
ALLOW = "ACT_NOW"
KNOWN_VERDICTS = {"ACT_NOW", "WAIT", "SILENCE", "REJECT"}

# Secret key names, matched as WHOLE segments (0.1.6, fix F1). A key is split into
# segments on "_", "-", ".", spaces and camelCase boundaries ("X-Api-Key" -> x, api, key).
# It is secret if a contiguous run of its segments equals one of these markers, or if a
# single segment equals the marker written without separators ("apikey").
# "max_tokens", "session_id", "cc_secretary" are therefore NOT secret.
SECRET_KEYS = (
    "password", "passwords", "passwd", "pass_word", "pwd", "passphrase", "secret", "secrets",
    "cookies", "token", "api_key", "apikey", "private_key", "authorization", "auth", "bearer",
    "cookie", "access_token", "refresh_token", "client_secret", "credential", "credentials",
)
# A trailing segment that names metadata about a secret, not the secret itself (0.1.7rc1:
# "url"/"uri"/"name" removed - a password_url can carry the secret).
NON_SECRET_SUFFIXES = {"id", "ids", "count", "type", "length", "ttl"}
# Small confusables map (Cyrillic/Greek letters that look Latin) applied to key names before
# matching, so "pаssword" with a Cyrillic "а" is still treated as secret. Heuristic, not complete.
_CONFUSABLES = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0443": "y",
    "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u0455": "s", "\u0501": "d", "\u04bb": "h",
    "\u043a": "k", "\u043d": "h", "\u0442": "t", "\u0432": "b", "\u043c": "m", "\u0410": "A",
    "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M", "\u041d": "H", "\u041e": "O",
    "\u0420": "P", "\u0421": "C", "\u0422": "T", "\u0425": "X", "\u03bf": "o", "\u03b1": "a",
    "\u03c1": "p", "\u03b5": "e", "\u03ba": "k", "\u03bd": "v", "\u03c4": "t", "\u039f": "O",
    "\u0391": "A", "\u03a1": "P", "\u0395": "E", "\u039a": "K", "\u03a4": "T",
})
SECRET_MARKERS = SECRET_KEYS  # backwards-compatible alias (0.1.5 name)

REDACTED = "[REDACTED]"              # mask mode (0.1.5 behaviour, value not bound)
REDACTION_DOMAIN = b"pos-connect/redacted-value/v1\x00"
REDACTION_MODES = ("hash", "hmac", "mask")
RECORD_HASH_RE = re.compile(r"sha256:[0-9a-f]{64}")
MAX_PARAM_DEPTH = 64
MAX_RESPONSE_BYTES = 64 * 1024

_SEG_SPLIT = re.compile(r"[^0-9a-z]+")
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_MARKER_SEGS = [tuple(m.split("_")) for m in SECRET_KEYS]
_MARKER_COMPACT = {m.replace("_", "") for m in SECRET_KEYS}


LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """0.1.6: never follow redirects. urllib would re-send the Authorization header to the
    redirect target (even https -> http). A redirect is a gate error -> blocked locally."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


# 0.1.7rc1: environment proxies (HTTP(S)_PROXY) are ignored by default - the bearer token and the
# request would otherwise go through whatever proxy the environment names. Opt in with
# GateClient(use_env_proxy=True) or POS_CONNECT_USE_ENV_PROXY=1.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


class _DupKey(ValueError):
    pass


def _resp_pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise _DupKey(k)
        out[k] = v
    return out


def _validate_url(raw: str) -> None:
    """0.1.7rc1: lowercase http(s) scheme, a host, no userinfo, no query/fragment, no whitespace
    or control characters, a valid port. Anything else -> ValueError (config error)."""
    if not isinstance(raw, str) or any(ch.isspace() or unicodedata.category(ch)[0] == "C" for ch in raw):
        raise ValueError("gate_url must not contain whitespace or control characters")
    if not (raw.startswith("https://") or raw.startswith("http://")):
        raise ValueError("gate_url must start with https:// (or http:// for localhost)")
    u = urlparse(raw)
    if not u.hostname or "@" in u.netloc or u.username is not None or u.password is not None:
        raise ValueError("gate_url needs a host and must not contain user info")
    if u.query or u.fragment or "?" in raw or "#" in raw:
        raise ValueError("gate_url must not contain a query or fragment")
    try:
        u.port
    except ValueError:
        raise ValueError("gate_url has an invalid port") from None
    try:
        u.hostname.encode("ascii")
    except UnicodeEncodeError:
        raise ValueError("gate_url host must be ASCII (use punycode)") from None


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "") == "1"   # exactly "1" (H01-R R05): no spaces, no newline


class PoSBlocked(Exception):
    """Raised when the gate did not allow the action. The action did NOT run."""

    def __init__(self, decision: "Decision"):
        self.decision = decision
        who = ("TEST/DEMO gate (not Proof-of-Silence)" if decision.from_test_gate
               else "Proof-of-Silence")
        super().__init__(
            f"{who} blocked '{decision.action}': "
            f"{decision.verdict} {list(decision.reasons)}"
        )


# 0.1.7rc3: keys the engine 1.1.2 canonical form drops at ANY depth (signature fields); an argument
# with such a name would be hashed differently by client and engine -> refused locally.
EXEC_STATES = ("authorized", "executed", "confirmed", "failed")
RESERVED_KEYS = frozenset({"signature", "record_hash", "cosignatures"})
ENGINE_PROFILES = (None, "pos-1.1.2")


@dataclass(frozen=True)
class ActionSpec:
    """0.1.7rc3 (H04-R): strict integration schema for one action, checked by THIS client before
    the gate is asked. `types` maps each argument name to a Python type, a tuple of types, a nested
    dict spec, or a one-element list [spec] for a list of items. Types are compared by identity
    (bool is never int, int is never float), at every depth; missing or unexpected keys are refused.
    critical=True forbids redaction='mask'. exact=(names...) requires the gate answer to echo the
    limits of the grant it used ("grant_limits") and each named argument to equal that limit exactly
    (exact-operation authorization instead of a limit/cap grant); without the echo -> REJECT."""
    types: Mapping[str, Any]
    critical: bool = False
    exact: tuple = ()


def _check_spec(spec: Any, value: Any, path: str = "$") -> None:
    if isinstance(spec, Mapping):
        if type(value) is not dict:
            raise ParamsNotAllowed("PARAMS_SPEC_TYPE", path)
        for k in sorted(set(spec) - set(value)):
            raise ParamsNotAllowed("PARAMS_SPEC_MISSING", f"{path}.{k}")
        for k in sorted(set(value) - set(spec)):
            raise ParamsNotAllowed("PARAMS_SPEC_UNEXPECTED", f"{path}.{k}")
        for k, sub in spec.items():
            _check_spec(sub, value[k], f"{path}.{k}")
        return
    if isinstance(spec, list):
        if len(spec) != 1 or type(value) is not list:
            raise ParamsNotAllowed("PARAMS_SPEC_TYPE", path)
        for i, item in enumerate(value):
            _check_spec(spec[0], item, f"{path}[{i}]")
        return
    allowed = spec if isinstance(spec, tuple) else (spec,)
    if not any(type(value) is t for t in allowed):   # identity: bool is not int
        raise ParamsNotAllowed("PARAMS_SPEC_TYPE", path)


def strict_equal(a: Any, b: Any) -> bool:
    """Equality where the JSON type must match at every depth (True != 1, 1 != 1.0)."""
    if type(a) is not type(b):
        return False
    if type(a) is dict:
        return a.keys() == b.keys() and all(strict_equal(a[k], b[k]) for k in a)
    if type(a) is list:
        return len(a) == len(b) and all(strict_equal(x, y) for x, y in zip(a, b))
    return a == b


def _finite_number(x: Any) -> bool:
    """int, or float that is not NaN/inf (bool is never a number here)."""
    return type(x) is int or (type(x) is float and math.isfinite(x))


def _limit_consistent(limit: Any, value: Any) -> bool:
    """Client-side cross-check of a value against an echoed grant limit (engine 1.1.2 semantics:
    number = cap (0..cap, checked by the client since 0.1.9), list = allowed set, anything
    else = equality), with strict types."""
    if type(limit) in (int, float):
        # 0.1.9: the client checks the cap itself (defence in depth against a gate that answers
        # ACT_NOW above its own limit). Same range as the documented grant semantics: 0..cap.
        if not _finite_number(limit) or limit < 0:
            return False                            # unusable cap -> fail closed
        if not _finite_number(value):
            return False                            # bool, str, NaN, inf -> fail closed
        return 0 <= value <= limit
    if type(limit) is list:
        return any(strict_equal(m, value) for m in limit)
    return strict_equal(limit, value)


def _cap_exceeded(limit: Any, value: Any) -> bool:
    """0.1.9: True when both are finite numbers, the cap is usable and the value is a finite
    number outside 0..cap (reported as GATE_GRANT_CAP_EXCEEDED instead of a type mismatch)."""
    return (type(limit) in (int, float) and _finite_number(limit) and limit >= 0
            and _finite_number(value) and not 0 <= value <= limit)


def _reserved_walk(value: Any, path: str = "$") -> None:
    if type(value) is dict:
        for k, v in value.items():
            if k in RESERVED_KEYS:
                raise ParamsNotAllowed("PARAMS_RESERVED_KEY", f"{path}.{k}")
            _reserved_walk(v, f"{path}.{k}")
    elif type(value) is list:
        for i, v in enumerate(value):
            _reserved_walk(v, f"{path}[{i}]")


def evidence_item(content: Any, *, origin: str = "operator", received_at: Any = None,
                  label: str | None = None) -> dict:
    """0.1.7rc3: one complete evidence entry {content_hash, origin, received_at[, label]}.
    content is hashed with evidence_hash(); received_at defaults to now (UTC, ISO-8601, seconds)."""
    import datetime as _dt
    if received_at is None:
        received_at = _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0)
    if isinstance(received_at, _dt.datetime):
        received_at = received_at.isoformat()
    item = {"content_hash": evidence_hash(content), "origin": origin, "received_at": str(received_at)}
    if label:
        item["label"] = label
    return item


@dataclass(frozen=True)
class Decision:
    request_id: str
    action: str
    verdict: str
    reasons: tuple = ()
    record_hash: str | None = None
    local: bool = False  # True = decided by this client (gate not reached / invalid answer), NOT a signed gate record
    raw: Mapping[str, Any] = field(default_factory=dict)
    params_hash: str | None = None  # the params_hash this client sent (0.1.6)

    @property
    def allowed(self) -> bool:
        return self.verdict == ALLOW and not self.local

    @property
    def from_test_gate(self) -> bool:
        """0.1.8: True when the answer came from a test/demo gate (test_only: true).
        Such a decision is never Proof-of-Silence and messages say so."""
        return isinstance(self.raw, Mapping) and self.raw.get("test_only") is True


class ParamsNotAllowed(ValueError):
    """Tool arguments cannot be represented exactly for the gate (0.1.6 strict mode, H01-R R01/R02).
    The action is blocked locally; the tool does not run."""

    def __init__(self, code: str, path: str = "$"):
        self.code, self.path = code, path
        super().__init__(f"{code} at {path}")


def _strict_str(s: str, path: str) -> str:
    try:
        s.encode("utf-8")              # rejects lone surrogates
    except UnicodeEncodeError:
        raise ParamsNotAllowed("PARAMS_INVALID_UNICODE", path) from None
    return unicodedata.normalize("NFC", s)


def strict_copy(value: Any, _path: str = "$", _depth: int = 0) -> Any:
    """Validated, NFC-normalised deep copy of tool arguments (strict mode, default since 0.1.6).

    Allowed (exact types, no subclasses): None, bool, int, finite float, str (valid Unicode),
    list, tuple, dict with str keys. Strings and keys are NFC-normalised; two keys that become
    equal after NFC are a collision. Anything else raises ParamsNotAllowed:
    PARAMS_TYPE_NOT_ALLOWED, PARAMS_KEY_TYPE_NOT_ALLOWED, PARAMS_KEY_COLLISION,
    PARAMS_NON_FINITE_FLOAT, PARAMS_INVALID_UNICODE, PARAMS_TOO_DEEP.
    The result is what the gate is asked about AND what the tool receives."""
    if _depth > MAX_PARAM_DEPTH:
        raise ParamsNotAllowed("PARAMS_TOO_DEEP", _path)
    t = type(value)
    if value is None or t is bool or t is int:
        return value
    if t is float:
        if not math.isfinite(value):
            raise ParamsNotAllowed("PARAMS_NON_FINITE_FLOAT", _path)
        return value
    if t is str:
        return _strict_str(value, _path)
    if t is list or t is tuple:
        items = [strict_copy(v, f"{_path}[{i}]", _depth + 1) for i, v in enumerate(value)]
        return items if t is list else tuple(items)
    if t is dict:
        out = {}
        for k, v in value.items():
            if type(k) is not str:
                raise ParamsNotAllowed("PARAMS_KEY_TYPE_NOT_ALLOWED", _path)
            nk = _strict_str(k, _path)
            if nk in out:
                raise ParamsNotAllowed("PARAMS_KEY_COLLISION", f"{_path}.{nk}")
            out[nk] = strict_copy(v, f"{_path}.{nk}", _depth + 1)
        return out
    raise ParamsNotAllowed("PARAMS_TYPE_NOT_ALLOWED", _path)


def _no_dupes(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key {k!r}")
        out[k] = v
    return out


def _no_constants(name):
    raise ValueError(f"non-JSON constant {name}")


def parse_json_strict(text: str | bytes):
    """json.loads that rejects duplicate keys and NaN/Infinity (parsers disagree on both)."""
    return json.loads(text, object_pairs_hook=_no_dupes, parse_constant=_no_constants)


def _segments(key: str) -> list[str]:
    k = unicodedata.normalize("NFKC", key).translate(_CONFUSABLES)
    k = _CAMEL.sub("_", k).lower()
    return [x for x in _SEG_SPLIT.split(k) if x]


def _is_secret_key(key: str) -> bool:
    """Whole-segment match against SECRET_KEYS (see module comment). 0.1.5 used substrings."""
    segs = _segments(str(key))
    if not segs:
        return False
    if segs[-1] in NON_SECRET_SUFFIXES and len(segs) > 1:
        return False
    if any(s in _MARKER_COMPACT for s in segs):
        return True
    n = len(segs)
    for m in _MARKER_SEGS:
        L = len(m)
        for i in range(n - L + 1):
            if tuple(segs[i:i + L]) == m:
                return True
    return False


def redacted_value(value: Any, *, mode: str = "hash", key: bytes | str | None = None) -> str:
    """Placeholder sent instead of a secret value.

    mode="hash" (default): "[REDACTED:sha256:<hex>]" = SHA-256 over a fixed domain prefix
      plus the canonical JSON of the value; with `key` it is "[REDACTED:hmac-sha256:<hex>]"
      (HMAC-SHA256 with your local key). The value never leaves the process, but the gate
      can bind a grant to it: a different secret gives a different placeholder.
    mode="mask": the bare "[REDACTED]" of 0.1.5 - the value is NOT bound.
    """
    if mode == "mask":
        return REDACTED
    if mode == "hmac" and not key:
        raise ValueError("redaction mode 'hmac' needs a key")
    if mode not in ("hash", "hmac"):
        raise ValueError("redaction mode must be 'hash', 'hmac' or 'mask'")
    try:
        data = REDACTION_DOMAIN + canonical_json(value)
    except (TypeError, ValueError):   # only reachable with strict_types=False (legacy)
        data = REDACTION_DOMAIN + canonical_json(value, legacy=True)
    if key:
        kb = key.encode("utf-8") if isinstance(key, str) else bytes(key)
        return "[REDACTED:hmac-sha256:" + hmac.new(kb, data, hashlib.sha256).hexdigest() + "]"
    return "[REDACTED:sha256:" + hashlib.sha256(data).hexdigest() + "]"


def _norm_name(x) -> str:
    """0.1.7rc2 (H02-R03): one normalisation for real keys AND declared secret names/paths:
    NFC, then casefold."""
    return unicodedata.normalize("NFC", str(x)).casefold()


def _path_match(path: tuple, patterns) -> bool:
    for pat in patterns:
        if len(pat) == len(path) and all(p == "*" or p == q for p, q in zip(pat, path)):
            return True
    return False


def redact(value: Any, *, mode: str = "hash", key: bytes | str | None = None,
           secret_keys=(), secret_paths=(), not_secret_keys=(), _path: tuple = ()) -> Any:
    """Recursively replace values of secret keys (nested dicts and lists too).

    secret_keys   extra key names that are always secret (case-insensitive, whole key, any depth)
    secret_paths  dotted paths from the params root that are secret, "*" = any key or list index,
                  e.g. "card.number", "items.*.pin" (H01-R R04)
    """
    extra = {_norm_name(x) for x in secret_keys}
    public = {_norm_name(x) for x in not_secret_keys}
    pats = [tuple(seg if seg == "*" else _norm_name(seg)
                  for seg in (p.split(".") if isinstance(p, str) else p)) for p in secret_paths]

    def walk(v, path):
        if isinstance(v, Mapping):
            out = {}
            for k, x in v.items():
                ks = str(k)
                kn = _norm_name(ks)
                kp = path + (kn,)
                if _path_match(kp, pats) or kn in extra or (_is_secret_key(ks) and kn not in public):
                    out[ks] = redacted_value(x, mode=mode, key=key)
                else:
                    out[ks] = walk(x, kp)
            return out
        if isinstance(v, (list, tuple)):
            return [walk(x, path + (str(i),)) for i, x in enumerate(v)]
        return v
    return walk(value, tuple(_path))


def canonical_json(value: Any, *, legacy: bool = False) -> bytes:
    """Sorted keys, compact separators, NFC-normalised strings, UTF-8, no NaN/Infinity.
    Non-JSON types raise TypeError (since 0.1.6). legacy=True restores the 0.1.5
    default=str behaviour (only used by GateClient(strict_types=False))."""
    def norm(v):
        if isinstance(v, str):
            return unicodedata.normalize("NFC", v)
        if isinstance(v, Mapping):
            return {norm(str(k)): norm(x) for k, x in v.items()}
        if isinstance(v, (list, tuple)):
            return [norm(x) for x in v]
        return v
    if legacy:
        return json.dumps(norm(value), sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False, default=str).encode("utf-8")
    # 0.1.7rc2 (H02-R04): the public function validates strictly first (exact JSON types, str
    # keys, no key collisions after NFC, finite floats) and raises ParamsNotAllowed otherwise.
    return _dump(strict_copy(value))


def _dump(validated: Any) -> bytes:
    """Canonical bytes of a value already returned by strict_copy()."""
    return json.dumps(validated, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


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
    not_secret_keys  key names the built-in heuristic must NOT treat as secret (e.g. "token_budget")
    use_env_proxy  use HTTP(S)_PROXY from the environment (default off; env POS_CONNECT_USE_ENV_PROXY=1)
    allow_insecure_http  ignored since 0.1.6 (kept for signature compatibility); plain http to a
               non-local host needs env POS_CONNECT_ALLOW_INSECURE_HTTP=1 (tests only)
    redaction  "hash" (default, secret values bound by hash) or "mask" (bare [REDACTED], 0.1.5)
    redact_key optional local key for HMAC placeholders; default env POS_CONNECT_REDACT_KEY
    strict_contract  if True, a gate answer without a "contract" field is rejected too;
               default env POS_CONNECT_STRICT_CONTRACT=1. A "contract" field with any value
               other than "pos-connect/1" is ALWAYS rejected.
    strict_types  True (default): tool arguments must be JSON-safe exact types (see strict_copy);
               anything else is blocked locally (PARAMS_*). False = 0.1.5 behaviour (default=str).
    secret_keys / secret_paths  explicit secret schema in addition to the built-in key list
    allow_test_gate  accept answers marked test_only (pos_connect.testgate); default env
               POS_CONNECT_ALLOW_TESTGATE=1. Never enable this in production.
    """

    def __init__(self, gate_url: str | None = None, *, token: str | None = None,
                 agent: str = "agent", timeout: float = 10.0,
                 receipts: str | None = None, allow_insecure_http: bool = False,
                 redaction: str = "hash", redact_key: bytes | str | None = None,
                 strict_contract: bool | None = None, allow_test_gate: bool | None = None,
                 strict_types: bool = True, secret_keys=(), secret_paths=(), not_secret_keys=(),
                 use_env_proxy: bool | None = None,
                 action_specs: Mapping[str, ActionSpec] | None = None,
                 engine_profile: str | None = None):
        gate_url = gate_url or os.environ.get("POS_GATE_URL", "")
        if not gate_url:
            raise ValueError("gate_url missing (argument or POS_GATE_URL)")
        _validate_url(gate_url)
        gate_url = gate_url.rstrip("/")
        u = urlparse(gate_url)
        local_host = u.hostname in LOCAL_HOSTS
        if u.scheme == "http" and not local_host:
            # 0.1.6: plain http to a non-local host needs BOTH the explicit argument (or none)
            # AND the environment flag POS_CONNECT_ALLOW_INSECURE_HTTP=1 (tests only).
            if not _env_flag("POS_CONNECT_ALLOW_INSECURE_HTTP"):
                raise ValueError("gate_url must be https:// for non-local hosts; plain http is only "
                                 "allowed for 127.0.0.1, ::1 and localhost "
                                 "(tests only: POS_CONNECT_ALLOW_INSECURE_HTTP=1)")
            warnings.warn("pos-connect: plain http to a non-local gate (POS_CONNECT_ALLOW_INSECURE_HTTP=1); "
                          "the bearer token travels unencrypted. Tests only.", RuntimeWarning, stacklevel=2)
        self.insecure_http = u.scheme == "http" and not local_host
        self.endpoint = gate_url + "/v1/gate"
        self.token = token if token is not None else os.environ.get("POS_GATE_TOKEN")
        self.agent = agent
        self.timeout = timeout
        self.receipts = receipts
        if redaction not in REDACTION_MODES:
            raise ValueError("redaction must be 'hash', 'hmac' or 'mask'")
        self.redaction = redaction
        self._redact_key = redact_key if redact_key is not None else (os.environ.get("POS_CONNECT_REDACT_KEY") or None)
        if redaction == "hmac" and not self._redact_key:
            raise ValueError("redaction='hmac' needs redact_key or POS_CONNECT_REDACT_KEY")
        self.strict_types = bool(strict_types)
        if not self.strict_types:
            warnings.warn("pos-connect: strict_types=False restores 0.1.5 canonicalisation (default=str); "
                          "arguments of other types are NOT bound exactly. Not for production.",
                          RuntimeWarning, stacklevel=2)
        self.secret_keys = tuple(secret_keys)
        self.not_secret_keys = tuple(not_secret_keys)
        self.use_env_proxy = _env_flag("POS_CONNECT_USE_ENV_PROXY") if use_env_proxy is None else bool(use_env_proxy)
        self.secret_paths = tuple(secret_paths)
        self._warned_plain_hash = False
        self.strict_contract = _env_flag("POS_CONNECT_STRICT_CONTRACT") if strict_contract is None else bool(strict_contract)
        self.allow_test_gate = _env_flag("POS_CONNECT_ALLOW_TESTGATE") if allow_test_gate is None else bool(allow_test_gate)
        self.action_specs = dict(action_specs or {})
        for name, spec in self.action_specs.items():
            if not isinstance(spec, ActionSpec):
                raise ValueError(f"action_specs[{name!r}] must be an ActionSpec")
            if spec.critical and self.redaction == "mask":
                # 0.1.7rc3 (H04-R / H03-R mask): mask binds distinct secrets to one hash
                raise ValueError(f"redaction='mask' is forbidden for critical action {name!r}")
        if engine_profile is None:
            engine_profile = os.environ.get("POS_CONNECT_ENGINE_PROFILE") or None
        if engine_profile not in ENGINE_PROFILES:
            raise ValueError("engine_profile must be None or 'pos-1.1.2'")
        self.engine_profile = engine_profile
        self._lock = threading.Lock()

    def __repr__(self) -> str:  # never show the token or the redaction key
        return f"GateClient(endpoint={self.endpoint!r}, agent={self.agent!r})"

    # -- public -----------------------------------------------------------
    def decide(self, action: str, params: Mapping[str, Any] | None = None, *,
               origin: str = "model", evidence: list | None = None,
               context: Mapping[str, Any] | None = None) -> Decision:
        """Ask the gate. Never raises for gate problems - returns a blocking Decision instead.
        Arguments that cannot be represented exactly (strict mode) are blocked locally without
        contacting the gate."""
        try:
            safe_params, p_hash = self.prepare_params(params, action=action)
        except Exception as e:  # ParamsNotAllowed, TypeError, ValueError, RecursionError ...
            code = e.code if isinstance(e, ParamsNotAllowed) else "PARAMS_NOT_CANONICAL"
            req = {"request_id": str(uuid.uuid4()), "action": action, "agent": self.agent,
                   "params_hash": None, "client_ts": int(time.time())}
            decision = self._local(req, code)
            self._write_receipt(req, decision)
            return decision
        req = {
            "contract": CONTRACT,
            "request_id": str(uuid.uuid4()),
            "agent": self.agent,
            "action": action,
            "origin": origin,
            "params": safe_params,
            "params_hash": p_hash,
            "evidence": _evidence_list(evidence),
            "context": dict(context or {}),
            "client_ts": int(time.time()),
        }
        decision = self._call(req)
        self._write_receipt(req, decision)
        return decision

    def prepare_params(self, params: Mapping[str, Any] | None, *, action: str | None = None) -> tuple[dict, str]:
        """(params exactly as sent to the gate, their params_hash). Deterministic.
        0.1.7rc3: with action=..., the ActionSpec (if any) and the engine profile are enforced."""
        if self.strict_types:
            # 0.1.7rc2 (H02-R04): validate BEFORE any conversion; the root must be a plain dict
            if params is None:
                params = {}
            if type(params) is not dict:
                raise ParamsNotAllowed("PARAMS_TYPE_NOT_ALLOWED", "$")
            params = strict_copy(params)
        else:
            params = dict(params or {})
        spec = self.action_specs.get(action) if action is not None else None
        if spec is not None:
            if spec.critical and self.redaction == "mask":
                raise ParamsNotAllowed("PARAMS_MASK_FORBIDDEN_CRITICAL", "$")
            _check_spec(spec.types, params)
        if self.engine_profile == "pos-1.1.2":
            # engine 1.1.2 treats a list in a grant limit as an allowed SET: a list-valued argument
            # can never be authorised -> refuse locally with a clear code instead of a gate REJECT
            for k, v in params.items():
                if type(v) in (list, tuple):
                    raise ParamsNotAllowed("PARAMS_LIST_UNSUPPORTED_BY_ENGINE", f"$.{k}")
        redacted = redact(params, mode=self.redaction, key=self._redact_key,
                          secret_keys=self.secret_keys, secret_paths=self.secret_paths,
                          not_secret_keys=self.not_secret_keys)
        # round-trip through canonical JSON so what is sent == what is hashed
        safe_params = json.loads(canonical_json(redacted, legacy=not self.strict_types))
        _reserved_walk(safe_params)
        if (not self._warned_plain_hash and self.redaction == "hash" and not self._redact_key
                and "[REDACTED:sha256:" in json.dumps(safe_params, ensure_ascii=False)):
            self._warned_plain_hash = True
            warnings.warn("pos-connect: secret values are sent as plain SHA-256 placeholders; set "
                          "POS_CONNECT_REDACT_KEY (HMAC-SHA-256) in production.", RuntimeWarning, stacklevel=3)
        return safe_params, params_hash(safe_params)

    def snapshot(self, value: Any) -> Any:
        """Copy of an argument as the tool will receive it (strict: validated + NFC; legacy: deepcopy)."""
        if self.strict_types:
            # 0.1.7rc1: the tool gets the value reconstructed from the canonical JSON that is
            # hashed (before redaction), so executed == authorised. A tuple arrives as a list.
            return json.loads(_dump(strict_copy(value)))
        import copy as _copy
        try:
            return _copy.deepcopy(value)
        except Exception:
            raise ParamsNotAllowed("PARAMS_NOT_COPYABLE") from None

    def require(self, action: str, params: Mapping[str, Any] | None = None, **kw) -> Decision:
        """Like decide(), but raises PoSBlocked unless the action is allowed."""
        d = self.decide(action, params, **kw)
        if not d.allowed:
            raise PoSBlocked(d)
        return d

    # -- internals --------------------------------------------------------
    def _local(self, req, reason) -> Decision:
        return Decision(request_id=req["request_id"], action=req["action"],
                        verdict="REJECT", reasons=(reason,), local=True,
                        params_hash=req.get("params_hash"))

    def _call(self, req: dict) -> Decision:
        body = json.dumps(req, ensure_ascii=False).encode("utf-8")
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        http_req = urllib.request.Request(self.endpoint, data=body, headers=headers, method="POST")
        try:
            # env proxies are read at call time, only when opted in
            opener = urllib.request.build_opener(_NoRedirect) if self.use_env_proxy else _OPENER
            with opener.open(http_req, timeout=self.timeout) as resp:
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
            data = json.loads(raw.decode("utf-8"), object_pairs_hook=_resp_pairs,
                              parse_constant=_no_constants)
        except _DupKey:
            return self._local(req, "GATE_RESPONSE_DUPLICATE_KEY")
        except Exception:
            return self._local(req, "GATE_RESPONSE_NOT_JSON")
        if not isinstance(data, dict):
            return self._local(req, "GATE_RESPONSE_NOT_OBJECT")
        # contract / protocol version (0.1.6): unknown or incompatible -> REJECT
        if "contract" in data:
            if data.get("contract") != CONTRACT:
                return self._local(req, "GATE_CONTRACT_MISMATCH")
        elif self.strict_contract:
            return self._local(req, "GATE_CONTRACT_MISSING")
        if "test_only" in data:
            if type(data["test_only"]) is not bool:   # 0.1.7rc1: strict bool, null/"false"/0 -> REJECT
                return self._local(req, "GATE_TEST_ONLY_INVALID")
            if data["test_only"] and not self.allow_test_gate:
                return self._local(req, "GATE_IS_TEST_ONLY")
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
        record_ok = isinstance(record_hash, str) and RECORD_HASH_RE.fullmatch(record_hash) is not None
        if verdict == ALLOW and not record_ok:
            # an allow without a gate record is not evidence of a decision
            return self._local(req, "GATE_ALLOW_WITHOUT_RECORD")
        if verdict == ALLOW:
            code = self._check_grant_echo(req, data.get("grant_limits"))
            if code is None and "grant" in data:
                code = self._check_grant_object(req, data["grant"])
            if code is None:
                code = self._check_request_echo(req, data)
            if code:
                return self._local(req, code)
        return Decision(request_id=req["request_id"], action=req["action"], verdict=verdict,
                        reasons=tuple(_clean(r, 80) for r in reasons[:20]),
                        record_hash=record_hash if record_ok else None,
                        raw=data, params_hash=req["params_hash"])

    def _check_grant_echo(self, req: dict, limits: Any) -> str | None:
        """0.1.7rc3 (H04-R01): strict cross-check of an ACT_NOW against the grant limits the gate
        echoed (optional field "grant_limits"); exact-operation actions REQUIRE the echo."""
        spec = self.action_specs.get(req["action"])
        params = req["params"]
        if limits is None:
            return "GATE_EXACT_BINDING_UNVERIFIABLE" if spec is not None and spec.exact else None
        if type(limits) is not dict:
            return "GATE_GRANT_LIMITS_INVALID"
        for k, lim in limits.items():
            if k in params and not _limit_consistent(lim, params[k]):
                if _cap_exceeded(lim, params[k]):
                    return "GATE_GRANT_CAP_EXCEEDED"
                return "GATE_GRANT_TYPE_MISMATCH"
        for k in (spec.exact if spec is not None else ()):
            if k not in limits or k not in params or not strict_equal(limits[k], params[k]):
                return "GATE_EXACT_BINDING_FAILED"
        return None

    def _check_grant_object(self, req: dict, grant: Any) -> str | None:
        """0.1.9: if an ACT_NOW carries a "grant" object, its "limits" (or the grant object itself
        when it has no "limits") are checked exactly like "grant_limits"."""
        if type(grant) is not dict:
            return "GATE_GRANT_LIMITS_INVALID"
        limits = grant["limits"] if "limits" in grant else grant
        if type(limits) is not dict:
            return "GATE_GRANT_LIMITS_INVALID"
        return self._check_grant_echo(req, limits)

    def _check_request_echo(self, req: dict, data: dict) -> str | None:
        """0.1.9: an ACT_NOW that echoes request fields ("action", "origin", "agent", "amount" or a
        "params" object) must echo exactly this request; any difference -> REJECT. Fields that are
        absent are not required (older gates do not send them)."""
        for k in ("action", "origin", "agent"):
            if k in data and not strict_equal(data[k], req[k]):
                return "GATE_ECHO_MISMATCH"
        params = req["params"]
        if "amount" in data and ("amount" not in params or not strict_equal(data["amount"], params["amount"])):
            return "GATE_ECHO_MISMATCH"
        if "params" in data:
            if type(data["params"]) is not dict or not strict_equal(data["params"], params):
                return "GATE_ECHO_MISMATCH"
        return None

    def record_event(self, d: "Decision", state: str, detail: str | None = None) -> None:
        """0.1.7rc3 (H04-R): execution state after a decision, appended to the receipts file:
        'authorized' (gate said ACT_NOW; consent consumed), 'executed' (tool started),
        'confirmed' (tool returned), 'failed' (tool raised - NOT retried, a new decision is needed)."""
        if not self.receipts or state not in EXEC_STATES:
            return
        line = {"receipt": "pos-connect/client-event-1 (unsigned)", "request_id": d.request_id,
                "action": d.action, "state": state, "record_hash": d.record_hash,
                "ts": int(time.time())}
        if detail:
            line["detail"] = _clean(detail, 80)
        try:
            with self._lock, open(self.receipts, "a", encoding="utf-8") as f:
                f.write(json.dumps(line, ensure_ascii=False) + "\n")
        except OSError:
            pass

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


# Agent-facing retry guidance per outcome (0.1.6).
_GUIDANCE = {
    "WAIT": "Retry only after the missing human approval or evidence has been supplied.",
    "SILENCE": "Take no action on this request: do not retry it and do not escalate it.",
    "REJECT": "Do not retry this request.",
}
_LOCAL_GUIDANCE = ("The gate did not confirm this action (unreachable or invalid answer). "
                   "Do not retry automatically; wait for a human.")
_DEFAULT_GUIDANCE = "Do not retry this request."
_PARAMS_GUIDANCE = ("The arguments cannot be checked exactly by the gate. "
                    "Do not retry with the same arguments; a human must decide.")


def blocked_message(d: Decision) -> str:
    """Safe, short text for a model when an action was blocked."""
    src = "local (gate not confirmed)" if d.local else "gate"
    if d.local and any(str(r).startswith("PARAMS_") for r in d.reasons):
        guidance = _PARAMS_GUIDANCE
    elif d.local:
        guidance = _LOCAL_GUIDANCE
    else:
        guidance = _GUIDANCE.get(d.verdict, _DEFAULT_GUIDANCE)
    who = ("PoS Connect - answer from a TEST/DEMO gate, not Proof-of-Silence" if d.from_test_gate
           else "Proof-of-Silence")
    return (f"BLOCKED by {who}: action '{_clean(d.action, 80)}' was NOT executed. "
            f"Verdict {d.verdict} ({src}); reasons: {', '.join(d.reasons) or '-'}. "
            f"{guidance}")
