"""0.1.7rc1 regression tests: extra scope (a)-(h) of the H01-R re-audit request.
Every negative test proves the protected function did NOT run (sentinel list stays empty).
Synthetic data only; no network beyond 127.0.0.1."""
import copy
import http.server
import json
import os
import subprocess
import sys
import threading
import time
import warnings

import pytest

from pos_connect import GateClient, PoSBlocked, params_hash, pos_guard, redact
from pos_connect import client as C
from pos_connect.client import canonical_json, strict_copy
from pos_connect.mcp_proxy import Proxy


def _guarded(client, ran, action="read_file"):
    @pos_guard(client, action, on_block="message")
    def tool(x):
        ran.append(x)
        return "RAN"
    return tool


class _Resp:
    status = 200

    def __init__(self, body):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass

    def read(self, n):
        return self.body


class _FakeOpener:
    """Synthetic gate: answers ACT_NOW echoing the request; `edit(d)` may change the dict,
    `raw(s)` may change the final text."""
    def __init__(self, edit=None, raw=None):
        self.edit, self.raw, self.requests = edit, raw, []

    def open(self, req, timeout):
        q = json.loads(req.data)
        self.requests.append(q)
        d = {"contract": C.CONTRACT, "request_id": q["request_id"], "params_hash": q["params_hash"],
             "record_hash": "sha256:" + "a" * 64, "verdict": "ACT_NOW"}
        if self.edit:
            self.edit(d)
        s = json.dumps(d)
        if self.raw:
            s = self.raw(s)
        return _Resp(s.encode())


@pytest.fixture
def fake(monkeypatch):
    def make(**kw):
        o = _FakeOpener(**kw)
        monkeypatch.setattr(C, "_OPENER", o)
        return o
    return make


@pytest.fixture
def local_client():
    for k in ("POS_CONNECT_STRICT_CONTRACT", "POS_CONNECT_ALLOW_INSECURE_HTTP"):
        os.environ.pop(k, None)
    return GateClient("http://127.0.0.1:9", timeout=2)


def test_fake_gate_baseline_runs(fake, local_client):
    fake()
    ran = []
    assert _guarded(local_client, ran)({"a": 1}) == "RAN" and ran == [{"a": 1}]


# ---------------- (a) lying objects; copy failure never falls back ----------------
class _Mutable:
    def __init__(self):
        self.value = "before"

    def __deepcopy__(self, memo):
        return self            # lies: "copy" is the same object

    def __str__(self):
        return "constant"      # lies: str does not show the state

    def __repr__(self):
        return "constant"

    def __eq__(self, other):
        return True

    __hash__ = object.__hash__


def test_a_lying_object_blocked_before_gate(fake, local_client):
    o = fake()
    m = _Mutable()
    ran = []

    @pos_guard(local_client, "read_file", on_block="message")
    def tool(x):
        ran.append(x.value)
        return "RAN"
    out = tool(m)
    assert ran == [] and o.requests == [] and "PARAMS_TYPE_NOT_ALLOWED" in out


class _NoCopy:
    def __deepcopy__(self, memo):
        raise TypeError("cannot copy")


def test_a_legacy_copy_failure_rejects_no_fallback(fake):
    o = fake()
    with pytest.warns(RuntimeWarning):
        legacy = GateClient("http://127.0.0.1:9", strict_types=False)
    ran = []
    out = _guarded(legacy, ran)(_NoCopy())
    assert ran == [] and o.requests == [] and "PARAMS_NOT_COPYABLE" in out


def test_a_snapshot_args_without_client_has_no_fallback():
    from pos_connect.client import ParamsNotAllowed
    from pos_connect.guard import snapshot_args
    with pytest.raises(ParamsNotAllowed):
        snapshot_args((_NoCopy(),), {})


# ---------------- (b) collisions; executed == authorised ----------------
@pytest.mark.parametrize("bad,code", [
    ({1: "first", "1": "second"}, "PARAMS_KEY_TYPE_NOT_ALLOWED"),
    ({"1": "second", 1: "first"}, "PARAMS_KEY_TYPE_NOT_ALLOWED"),
    ({"e\u0301": 1, "\u00e9": 2}, "PARAMS_KEY_COLLISION"),
    ({"x": {"\u00c5": 1, "A\u030a": 2}}, "PARAMS_KEY_COLLISION"),
])
def test_b_collisions_rejected(fake, local_client, bad, code):
    o = fake()
    ran = []
    out = _guarded(local_client, ran)(bad)
    assert ran == [] and o.requests == [] and code in out


def test_b_executed_equals_authorised(fake, local_client):
    o = fake()
    got = []

    @pos_guard(local_client, "read_file")
    def tool(a, b, c=None):
        got.append({"a": a, "b": b, "c": c})
        return "RAN"
    arg_a = {"z": 1, "e\u0301": (1, 2.5, None, True)}
    arg_b = ["x", {"k": "A\u030a"}]
    tool(arg_a, arg_b, c="pass")
    sent = o.requests[0]
    # the tool got exactly the canonical JSON the gate hashed, rebuilt
    assert got[0] == json.loads(canonical_json(sent["params"]))
    assert params_hash(got[0]) == sent["params_hash"]
    assert type(got[0]["a"]["\u00e9"]) is list   # tuple -> list (rebuilt from JSON)
    assert got[0]["b"][1]["k"] == "\u00c5"           # NFC
    # the caller's objects are untouched
    assert arg_a == {"z": 1, "e\u0301": (1, 2.5, None, True)}


def test_b_caller_mutation_during_gate_does_not_reach_tool(monkeypatch, local_client):
    state = {"x": "before"}

    class Hook(_FakeOpener):
        def open(self, req, timeout):
            state["x"] = "after"
            return super().open(req, timeout)
    monkeypatch.setattr(C, "_OPENER", Hook())
    got = []

    @pos_guard(local_client, "read_file")
    def tool(x):
        got.append(x["x"])
    tool(state)
    assert got == ["before"]


# ---------------- (c) gate response: duplicate keys, record_hash ----------------
@pytest.mark.parametrize("raw", [
    lambda s: s[:-1] + ', "verdict": "REJECT", "verdict": "ACT_NOW"}',
    lambda s: s[:-1] + ', "record_hash": "sha256:' + "b" * 64 + '"}',
    lambda s: s[:-1] + ', "params_hash": "x"}',
])
def test_c_duplicate_keys_in_response_reject(fake, local_client, raw):
    fake(raw=raw)
    ran = []
    out = _guarded(local_client, ran)("x")
    assert ran == [] and "GATE_RESPONSE_DUPLICATE_KEY" in out


@pytest.mark.parametrize("rh", ["sha256:", "sha256:" + "A" * 64, "sha256:" + "a" * 63, "sha256:" + "a" * 65,
                                "SHA256:" + "a" * 64, "a" * 64, "sha256: " + "a" * 63, "sha256:" + "g" * 64,
                                None, 1, ["sha256:" + "a" * 64], "sha256:" + "a" * 64 + "\n"])
def test_c_record_hash_strict(fake, local_client, rh):
    fake(edit=lambda d: d.__setitem__("record_hash", rh))
    ran = []
    _guarded(local_client, ran)("x")
    assert ran == []


def test_c_nan_in_response_rejected(fake, local_client):
    fake(raw=lambda s: s[:-1] + ', "x": NaN}')
    ran = []
    out = _guarded(local_client, ran)("x")
    assert ran == [] and "GATE_RESPONSE_NOT_JSON" in out


# ---------------- (d) redaction heuristic + explicit schema ----------------
@pytest.mark.parametrize("key", ["pwd", "pass_word", "bearer", "x-auth", "p\u0430ssword", "\u0440assword",
                                 "password_url", "password_name", "X-Auth-Token", "Bearer",
                                 "\uff50\uff41\uff53\uff53\uff57\uff4f\uff52\uff44", "userPwd"])
def test_d_now_redacted(key):
    assert redact({key: "SYNTHETIC-SECRET"})[key] != "SYNTHETIC-SECRET"


@pytest.mark.parametrize("key", ["max_tokens", "session_id", "cc_secretary", "authorization_id", "token_count",
                                 "author", "oauth_provider_name", "password_length", "bypass"])
def test_d_not_redacted(key):
    assert redact({key: "v"})[key] == "v"


def test_d_token_budget_overmatch_documented_and_overridable(fake):
    o = fake()
    c1 = GateClient("http://127.0.0.1:9", redact_key="k")
    c2 = GateClient("http://127.0.0.1:9", redact_key="k", not_secret_keys=["token_budget"])
    c3 = GateClient("http://127.0.0.1:9", redact_key="k", not_secret_keys=["token_budget"],
                    secret_keys=["token_budget"])
    assert c1.prepare_params({"token_budget": 5})[0]["token_budget"] != 5
    assert c2.prepare_params({"token_budget": 5})[0]["token_budget"] == 5
    assert c3.prepare_params({"token_budget": 5})[0]["token_budget"] != 5   # explicit wins


def test_d_secret_value_never_sent_tool_still_gets_it(fake):
    o = fake()
    c = GateClient("http://127.0.0.1:9", redact_key="k", secret_paths=["card.number"])
    got = []

    @pos_guard(c, "read_file")
    def pay(card, pwd):
        got.append((card, pwd))
    pay({"number": "4111-SYNTHETIC"}, "hunter2-SYNTHETIC")
    body = json.dumps(o.requests[0])
    assert "4111-SYNTHETIC" not in body and "hunter2-SYNTHETIC" not in body
    assert got == [({"number": "4111-SYNTHETIC"}, "hunter2-SYNTHETIC")]


# ---------------- (e) proxy ----------------
def _call(i, args, name="read_file"):
    return json.dumps({"jsonrpc": "2.0", "id": i, "method": "tools/call",
                       "params": {"name": name, "arguments": args}})


@pytest.mark.parametrize("idtxt", ['{}', '[]', 'true', 'false', 'null', '{"a":1}'])
def test_e_invalid_id_is_32600_and_gate_not_asked(fake, local_client, idtxt):
    o = fake()
    line = _call(0, {"p": 1}).replace('"id": 0', '"id": ' + idtxt)
    fwd, local = Proxy(local_client).handle(line)
    assert fwd is None and local[0]["error"]["code"] == -32600 and o.requests == []


def test_e_size_limit_also_for_text_handle(fake, local_client):
    o = fake()
    p = Proxy(local_client, max_message_bytes=1000)
    fwd, local = p.handle(_call(1, {"x": "a" * 2000}))
    assert fwd is None and local[0]["error"]["code"] == -32600 and o.requests == []


def test_e_lone_surrogate_in_text_no_exception(fake, local_client):
    o = fake()
    fwd, local = Proxy(local_client).handle(_call(1, {"x": "\ud800"}, ).replace("\\ud800", "\ud800"))
    assert fwd is None and local and o.requests == []
    fwd, local = Proxy(local_client).handle(_call(1, {"x": "\ud800"}))   # escaped form
    assert fwd is None and local and o.requests == []


def test_e_raw_vs_nfc_parity(fake, local_client):
    o = fake()
    fwd, local = Proxy(local_client).handle(_call(1, {"x": "e\u0301", "A\u030a": 1}))
    assert json.loads(fwd)["params"]["arguments"] == o.requests[0]["params"]
    assert params_hash(json.loads(fwd)["params"]["arguments"]) == o.requests[0]["params_hash"]


def test_e_cli_invalid_utf8_does_not_kill_process(tmp_path):
    up = tmp_path / "up.py"
    up.write_text("import sys\nfor line in sys.stdin.buffer:\n    sys.stdout.buffer.write(line); sys.stdout.flush()\n")
    env = {k: v for k, v in os.environ.items()}
    env["PYTHONIOENCODING"] = "utf-8:strict"
    import pos_connect
    pkg_root = os.path.dirname(os.path.dirname(os.path.abspath(pos_connect.__file__)))
    env["PYTHONPATH"] = os.pathsep.join([pkg_root] + ([env["PYTHONPATH"]] if env.get("PYTHONPATH") else []))
    inp = b"\xff\n" + b'{"jsonrpc":"2.0","id":5,"method":"ping","params":{"s":"\\ud800"}}\n' + b"\xc3\x28\n" + \
        b'{"jsonrpc":"2.0","id":6,"method":"tools/list"}\n'
    r = subprocess.run([sys.executable, "-m", "pos_connect.mcp_proxy", "--gate", "http://127.0.0.1:1", "--",
                        sys.executable, str(up)], input=inp, capture_output=True, timeout=30, env=env)
    assert r.returncode == 0, r.stderr[-500:]
    assert b"UnicodeDecodeError" not in r.stderr and b"Traceback" not in r.stderr
    out = r.stdout.decode()
    assert out.count("-32700") == 2 and '"id":6' in out.replace(" ", "")


# ---------------- (f) flags exact "1"; test_only strict bool ----------------
@pytest.mark.parametrize("val", [" 1", "1 ", " 1 ", "1\n", "\t1", "true", "01", "yes", ""])
def test_f_all_flags_exact_one(monkeypatch, val):
    for name in ("POS_CONNECT_ALLOW_TESTGATE", "POS_CONNECT_ALLOW_INSECURE_HTTP",
                 "POS_CONNECT_STRICT_CONTRACT", "POS_CONNECT_USE_ENV_PROXY"):
        monkeypatch.setenv(name, val)
        assert C._env_flag(name) is False
        monkeypatch.setenv(name, "1")
        assert C._env_flag(name) is True
    monkeypatch.setenv("POS_CONNECT_ALLOW_INSECURE_HTTP", val)
    with pytest.raises(ValueError):
        GateClient("http://gate.example.invalid")


def test_f_make_handler_and_serve_refuse_whitespace_flag(monkeypatch):
    from pos_connect.testgate import TestGateRefused, make_handler, serve
    for val in (" 1 ", "1 ", " 1", "true"):
        monkeypatch.setenv("POS_CONNECT_ALLOW_TESTGATE", val)
        with pytest.raises(TestGateRefused):
            make_handler({"x"})
        with pytest.raises(TestGateRefused):
            serve(0, {"x"})


@pytest.mark.parametrize("val", [None, "false", "true", 0, 1, [], {}])
def test_f_test_only_must_be_bool(fake, local_client, val):
    fake(edit=lambda d: d.__setitem__("test_only", val))
    ran = []
    out = _guarded(local_client, ran)("x")
    assert ran == [] and "GATE_TEST_ONLY_INVALID" in out


def test_f_test_only_false_ok_true_needs_flag(fake, monkeypatch):
    monkeypatch.delenv("POS_CONNECT_ALLOW_TESTGATE", raising=False)
    fake(edit=lambda d: d.__setitem__("test_only", False))
    ran = []
    assert _guarded(GateClient("http://127.0.0.1:9"), ran)("x") == "RAN"
    fake(edit=lambda d: d.__setitem__("test_only", True))
    ran = []
    out = _guarded(GateClient("http://127.0.0.1:9"), ran)("x")
    assert ran == [] and "GATE_IS_TEST_ONLY" in out


# ---------------- (h) URL validation, proxy policy, performance ----------------
@pytest.mark.parametrize("url", [
    "http://127.0.0.1@evil.invalid", "https://user:pass@gate.example", "https://user@gate.example",
    "http://localhost.evil.invalid", " http://localhost", "http://localhost ", "http://local host",
    "http://localhost\n", "HTTP://localhost", "Https://gate.example", "ftp://gate.example",
    "https://", "https:///path", "http://localhost?x=1", "http://localhost#x", "https://gate.example/?",
    "http://localhost:99999", "http://localhost:abc", "http://loc\u0430lhost", "https://g\u00e4te.example",
    "//gate.example", "gate.example", "file:///etc/passwd", "javascript:alert(1)",
])
def test_h_bad_urls_refused(monkeypatch, url):
    monkeypatch.delenv("POS_CONNECT_ALLOW_INSECURE_HTTP", raising=False)
    with pytest.raises(ValueError):
        GateClient(url)


@pytest.mark.parametrize("url", ["http://127.0.0.1", "http://localhost:8080", "http://[::1]:7", "https://gate.example",
                                 "https://gate.example:8443/base/", "https://xn--gte-qla.example"])
def test_h_good_urls_accepted(url):
    GateClient(url)


class _ProxyRecorder(http.server.BaseHTTPRequestHandler):
    hits = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        _ProxyRecorder.hits.append(self.path)
        self.send_response(502)
        self.end_headers()


def test_h_env_proxy_ignored_by_default_opt_in_works(monkeypatch):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ProxyRecorder)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        proxy = f"http://127.0.0.1:{srv.server_port}"
        for k in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"):
            monkeypatch.setenv(k, proxy)
        for k in ("NO_PROXY", "no_proxy"):
            monkeypatch.delenv(k, raising=False)
        monkeypatch.setenv("POS_CONNECT_ALLOW_INSECURE_HTTP", "1")
        _ProxyRecorder.hits.clear()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            c = GateClient("http://gate.example.invalid", timeout=3)
            opt = GateClient("http://gate.example.invalid", timeout=3, use_env_proxy=True)
        ran = []
        out = _guarded(c, ran)("x")
        # the env proxy was not contacted (the direct attempt fails: DNS error, or a box-level
        # network filter answering 5xx - either way a local block)
        assert ran == [] and _ProxyRecorder.hits == [] and "BLOCKED" in out
        out = _guarded(opt, ran)("x")
        assert ran == [] and len(_ProxyRecorder.hits) == 1 and "GATE_HTTP_502" in out
        monkeypatch.setenv("POS_CONNECT_USE_ENV_PROXY", "1")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            assert GateClient("http://gate.example.invalid").use_env_proxy is True
    finally:
        srv.shutdown()


def test_h_default_opener_has_no_env_proxy():
    import urllib.request
    assert not any(isinstance(h, urllib.request.ProxyHandler) and h.proxies for h in C._OPENER.handlers)


def test_h_snapshot_performance_large_structure(fake, local_client):
    o = fake()
    big = {"rows": [{"id": i, "name": f"row-{i}", "tags": ["a", "b", "e\u0301"], "v": i * 0.5}
                    for i in range(50_000)],
           "deep": {"k": list(range(100_000))}}
    ran = []
    t = time.perf_counter()
    assert _guarded(local_client, ran)(big) == "RAN"
    elapsed = time.perf_counter() - t
    print(f"snapshot+hash+recheck of ~350k values: {elapsed:.2f}s")
    assert elapsed < 30 and len(ran[0]["rows"]) == 50_000
    t = time.perf_counter()
    strict_copy(big)
    assert time.perf_counter() - t < 10


def test_h_deep_nesting_blocked_not_crash(fake, local_client):
    o = fake()
    x = []
    cur = x
    for _ in range(10_000):
        nxt = []
        cur.append(nxt)
        cur = nxt
    ran = []
    out = _guarded(local_client, ran)(x)
    assert ran == [] and o.requests == [] and "PARAMS_TOO_DEEP" in out
