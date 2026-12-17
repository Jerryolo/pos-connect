"""Regression tests for 0.1.6: F1 redaction, F2 TOCTOU, F3 proxy, testgate guard,
contract/version mismatch, single version source. Synthetic data only."""
import asyncio
import json
import os
import pathlib
import subprocess
import sys
import threading
import warnings

import pytest

import pos_connect
from pos_connect import GateClient, PoSBlocked, pos_guard, redact
from pos_connect.client import Decision, _is_secret_key, redacted_value
from pos_connect.mcp_proxy import Proxy

ROOT = pathlib.Path(__file__).resolve().parents[1]


# ---------------- F1: whole-segment redaction + hash binding ----------------
@pytest.mark.parametrize("key", ["max_tokens", "session_id", "cc_secretary", "authorization_id",
                                 "token_count", "tokens", "keyboard", "author", "passage",
                                 "secretary", "monkey", "api_key_id", "sessionId", "max-tokens"])
def test_f1_non_secret_keys_pass_through(key):
    assert not _is_secret_key(key), key
    assert redact({key: "v1"}) == {key: "v1"}


@pytest.mark.parametrize("key", ["password", "Password", "passwd", "secret", "token", "api_key",
                                 "apiKey", "APIKEY", "X-Api-Key", "private_key", "privateKey",
                                 "Authorization", "cookie", "Set-Cookie", "access_token",
                                 "refreshToken", "client_secret", "Auth-Token", "github.token",
                                 "db_password", "session_token", "id_token", "secret_value",
                                 "credentials", "passwords"])
def test_f1_secret_keys_redacted(key):
    assert _is_secret_key(key), key
    out = json.dumps(redact({key: "SYNTH-S3CRET"}))
    assert "SYNTH-S3CRET" not in out and "[REDACTED:sha256:" in out


def test_f1_redacted_values_are_bound_by_hash():
    a, b = redacted_value("synthetic-A"), redacted_value("synthetic-B")
    assert a != b and a == redacted_value("synthetic-A")
    assert a.startswith("[REDACTED:sha256:") and len(a) == len("[REDACTED:sha256:]") + 64
    k = redacted_value("synthetic-A", key="local-test-key")
    assert k.startswith("[REDACTED:hmac-sha256:") and k != a
    assert redacted_value("synthetic-A", mode="mask") == "[REDACTED]"
    with pytest.raises(ValueError):
        redacted_value("x", mode="nope")


def test_f1_grant_binds_values_end_to_end(client):
    # max_tokens is now sent as a value -> params_hash differs per value
    s1, h1 = client.prepare_params({"max_tokens": 10, "token": "SYN-1"})
    s2, h2 = client.prepare_params({"max_tokens": 9999, "token": "SYN-1"})
    s3, h3 = client.prepare_params({"max_tokens": 10, "token": "SYN-2"})
    assert s1["max_tokens"] == 10 and h1 != h2 and h1 != h3
    assert "SYN-1" not in json.dumps(s1)
    d = client.decide("read_file", {"session_id": "sess-42", "path": "a"})
    assert d.allowed and d.raw  # gate saw and echoed the hash of session_id's real value


def test_f1_mask_mode_keeps_015_behaviour(gate_factory):
    c = GateClient(gate_factory(), redaction="mask")
    safe, _ = c.prepare_params({"password": "SYN"})
    assert safe == {"password": "[REDACTED]"}
    with pytest.raises(ValueError):
        GateClient(gate_factory(), redaction="none")


def test_f1_redact_key_from_env(gate_factory, monkeypatch):
    monkeypatch.setenv("POS_CONNECT_REDACT_KEY", "synthetic-local-key")
    c = GateClient(gate_factory())
    safe, _ = c.prepare_params({"api_key": "SYN"})
    assert safe["api_key"].startswith("[REDACTED:hmac-sha256:")
    assert "synthetic-local-key" not in repr(c)


# ---------------- F2: TOCTOU snapshot ----------------
class _SlowClient:
    """Wraps a real client; mutates the caller's object while the gate is deciding."""
    def __init__(self, inner, mutate):
        self.inner, self.mutate = inner, mutate

    def decide(self, *a, **kw):
        d = self.inner.decide(*a, **kw)
        self.mutate()
        return d

    def prepare_params(self, p):
        return self.inner.prepare_params(p)

    def snapshot(self, v):
        return self.inner.snapshot(v)

    @property
    def strict_types(self):
        return self.inner.strict_types


def test_f2_sync_mutation_during_decision_does_not_reach_tool(client):
    order = {"amount": 10, "iban": "IE00SYNTH"}
    seen = []

    def mutate():
        order["amount"] = 9999
        order["iban"] = "IE00ATTACK"

    @pos_guard(_SlowClient(client, mutate), "read_file")
    def pay(o):
        seen.append(dict(o))

    pay(order)
    assert seen == [{"amount": 10, "iban": "IE00SYNTH"}]


def test_f2_async_mutation_during_decision_does_not_reach_tool(client):
    order = {"amount": 10, "iban": "IE00SYNTH"}
    seen = []

    @pos_guard(client, "read_file")
    async def pay(o):
        seen.append(dict(o))

    async def main():
        task = asyncio.create_task(pay(order))
        await asyncio.sleep(0)          # gate round-trip runs in a thread
        order["amount"], order["iban"] = 9999, "IE00ATTACK"
        await task

    asyncio.run(main())
    assert seen == [{"amount": 10, "iban": "IE00SYNTH"}]


def test_f2_uncopyable_arg_changed_after_decision_is_blocked(client):
    class Uncopyable:
        def __init__(self):
            self.v = "a"

        def __deepcopy__(self, memo):
            raise TypeError("no copy")

        def __str__(self):
            return f"U({self.v})"

    u = Uncopyable()
    calls = []

    def mutate():
        u.v = "b"

    # strict mode (default) refuses such an argument before the gate is asked
    @pos_guard(client, "read_file")
    def strict_tool(x):
        calls.append("strict")

    with pytest.raises(PoSBlocked) as e0:
        strict_tool(u)
    assert calls == [] and e0.value.decision.reasons == ("PARAMS_TYPE_NOT_ALLOWED",)

    # legacy mode (strict_types=False), 0.1.7rc2: an argument that cannot be copied is blocked
    # before the gate is asked; the original object is never used as a fallback
    with pytest.warns(RuntimeWarning):
        legacy = GateClient(client.endpoint[:-len("/v1/gate")], strict_types=False, timeout=3)

    @pos_guard(_SlowClient(legacy, mutate), "read_file")
    def tool(x):
        calls.append(str(x))

    with pytest.raises(PoSBlocked) as e:
        tool(u)
    assert calls == [] and e.value.decision.reasons == ("PARAMS_NOT_COPYABLE",)


def test_f2_decision_without_params_hash_is_blocked(client):
    from pos_connect.guard import changed_after_decision
    d = Decision("r", "a", "ACT_NOW", (), "sha256:x")
    assert changed_after_decision(client, {}, d).reasons == ("PARAMS_CHANGED_AFTER_DECISION",)


# ---------------- F3: proxy batches and non-object arguments ----------------
def _call(i, name, args=None, params=None):
    p = params if params is not None else {"name": name, "arguments": args if args is not None else {}}
    return json.dumps({"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": p})


@pytest.mark.parametrize("line", [
    "[[" + _call(1, "send_email") + "]]",
    "[[" + _call(1, "read_file") + "]]",
    "[" + _call(1, "read_file") + ",[" + _call(2, "send_email") + "]]",
    '[{"jsonrpc":"2.0","id":1,"method":"ping"}, 5]',
    "[]",
])
def test_f3_malformed_batches_refused(client, line):
    fwd, local = Proxy(client).handle(line)
    assert fwd is None and local and all(r["error"]["code"] == -32600 for r in local)


def test_f3_plain_batch_without_tools_still_forwarded(client):
    line = '[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","id":2,"method":"tools/list"}]'
    assert Proxy(client).handle(line) == (line, [])


@pytest.mark.parametrize("args", [[{"to": "x"}], "to=x", 5, None, True])
def test_f3_non_object_arguments_refused(client, args):
    fwd, local = Proxy(client).handle(_call(1, "read_file", params={"name": "read_file", "arguments": args}))
    assert fwd is None and local[0]["error"]["code"] == -32602


@pytest.mark.parametrize("params", [["read_file"], "read_file", 7])
def test_f3_non_object_params_refused(client, params):
    line = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params})
    fwd, local = Proxy(client).handle(line)
    assert fwd is None and local[0]["error"]["code"] == -32602


def test_f3_missing_arguments_allowed_and_forwarded_as_evaluated(client):
    fwd, local = Proxy(client).handle(_call(1, "read_file", params={"name": "read_file"}))
    assert fwd and not local and json.loads(fwd)["params"] == {"name": "read_file"}


def test_f3_forwarded_line_is_reserialised_object(client):
    raw = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"a"}}}   '
    fwd, _ = Proxy(client).handle(raw)
    assert json.loads(fwd) == json.loads(raw) and fwd != raw


@pytest.mark.parametrize("lit", ["NaN", "Infinity", "-Infinity"])
def test_f3_nan_literals_dropped(client, lit):
    line = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"n":%s}}}' % lit
    _f, _l = Proxy(client).handle(line)  # 0.1.7rc2 (H02-R06): refused with a JSON-RPC parse error
    assert _f is None and _l[0]["error"]["code"] == -32700


def test_f3_overflow_float_not_forwarded(client):
    line = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"n":1e400}}}'
    fwd, local = Proxy(client).handle(line)
    assert fwd is None and local[0]["error"]["code"] == -32602


# ---------------- testgate guard ----------------
def test_testgate_refuses_without_flag(monkeypatch):
    from pos_connect.testgate import TestGateRefused, serve
    monkeypatch.delenv("POS_CONNECT_ALLOW_TESTGATE", raising=False)
    with pytest.raises(TestGateRefused):
        serve(0, {"read_file"})
    monkeypatch.setenv("POS_CONNECT_ALLOW_TESTGATE", "yes")  # only exactly "1"
    with pytest.raises(TestGateRefused):
        serve(0, {"read_file"})


def test_testgate_cli_refuses_without_flag():
    env = {k: v for k, v in os.environ.items() if k != "POS_CONNECT_ALLOW_TESTGATE"}
    p = subprocess.run([sys.executable, "-m", "pos_connect.testgate", "--port", "0"], env=env,
                       capture_output=True, text=True, timeout=20)
    assert p.returncode == 2 and "refused to start" in p.stderr


def test_testgate_warns_and_marks_answers(monkeypatch):
    from pos_connect.testgate import TEST_PROOF_TTL_SECONDS, serve
    monkeypatch.setenv("POS_CONNECT_ALLOW_TESTGATE", "1")
    with pytest.warns(RuntimeWarning, match="TEST ONLY"):
        srv = serve(0, {"read_file"})
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        d = GateClient(f"http://127.0.0.1:{srv.server_address[1]}").decide("read_file", {})
        assert d.allowed and d.raw["test_only"] is True
        tp = d.raw["test_proof"]
        assert tp["expires_at"] - tp["issued_at"] == TEST_PROOF_TTL_SECONDS <= 60
        # with the flag removed, the running test gate answers 503 (H01-R R05) -> blocked
        monkeypatch.delenv("POS_CONNECT_ALLOW_TESTGATE")
        d2 = GateClient(f"http://127.0.0.1:{srv.server_address[1]}").decide("read_file", {})
        assert not d2.allowed and d2.local and d2.reasons == ("GATE_HTTP_503",)
        monkeypatch.setenv("POS_CONNECT_ALLOW_TESTGATE", "1")
        d3 = GateClient(f"http://127.0.0.1:{srv.server_address[1]}", allow_test_gate=False).decide("read_file", {})
        assert d3.reasons == ("GATE_IS_TEST_ONLY",)
    finally:
        srv.shutdown()


def test_testgate_has_no_replay_protection_documented():
    import pos_connect.testgate as tg
    assert "NO REPLAY PROTECTION" in tg.__doc__ and tg.__doc__.startswith("TEST ONLY")


# ---------------- contract / version mismatch ----------------
@pytest.mark.parametrize("mode", ["bad_contract", "contract_not_string"])
def test_contract_mismatch_rejected(gate_factory, mode):
    d = GateClient(gate_factory(mode), timeout=3).decide("read_file", {"path": "a"})
    assert not d.allowed and d.local and d.verdict == "REJECT" and d.reasons == ("GATE_CONTRACT_MISMATCH",)


def test_contract_missing_default_and_strict(gate_factory, monkeypatch):
    url = gate_factory("no_contract")
    assert GateClient(url, timeout=3).decide("read_file", {}).allowed   # documented 1.1.2 answer shape
    d = GateClient(url, timeout=3, strict_contract=True).decide("read_file", {})
    assert not d.allowed and d.reasons == ("GATE_CONTRACT_MISSING",)
    monkeypatch.setenv("POS_CONNECT_STRICT_CONTRACT", "1")
    assert GateClient(url, timeout=3).decide("read_file", {}).reasons == ("GATE_CONTRACT_MISSING",)


def test_mismatch_blocks_guarded_tool(gate_factory):
    c = GateClient(gate_factory("bad_contract"), timeout=3)
    calls = []

    @pos_guard(c, "read_file")
    def read_file(path):
        calls.append(path)

    with pytest.raises(PoSBlocked):
        read_file("a")
    assert calls == []


# ---------------- version: single source ----------------
def test_version_single_source():
    assert pos_connect.__version__ == "0.1.9"
    sj = ROOT / "server.json"
    if sj.exists():
        data = json.loads(sj.read_text())
        assert data["name"] == "io.github.Jerryolo/pos-connect"
        assert data["version"] == pos_connect.__version__
        assert all(p["version"] == pos_connect.__version__ for p in data["packages"])
    for f in ("README.md", "README.pl.md", "NOTICE"):
        p = ROOT / f
        if p.exists():
            assert "0.1.2" not in p.read_text(encoding="utf-8"), f


def test_cli_version():
    p = subprocess.run([sys.executable, "-m", "pos_connect.mcp_proxy", "--version"],
                       capture_output=True, text=True, timeout=20)
    assert p.stdout.strip() == f"pos-connect {pos_connect.__version__}"


# ---------------- HTTPS enforcement and redirects (0.1.6 round 2) ----------------
@pytest.mark.parametrize("url", ["http://gate.example.com", "http://10.0.0.5:8080", "http://127.0.0.1.example.com",
                                 "http://localhost.example", "ftp://gate.example.com", "https://", "gate.example.com"])
def test_http_to_non_local_refused(url, monkeypatch):
    monkeypatch.delenv("POS_CONNECT_ALLOW_INSECURE_HTTP", raising=False)
    with pytest.raises(ValueError):
        GateClient(url)
    with pytest.raises(ValueError):
        GateClient(url, allow_insecure_http=True)   # the old argument alone is no longer enough


@pytest.mark.parametrize("url", ["http://127.0.0.1:8787", "http://localhost:8787", "http://[::1]:8787",
                                 "https://gate.example.com"])
def test_local_http_and_https_allowed(url, monkeypatch):
    monkeypatch.delenv("POS_CONNECT_ALLOW_INSECURE_HTTP", raising=False)
    GateClient(url)


def test_insecure_http_env_flag_test_only(monkeypatch):
    monkeypatch.setenv("POS_CONNECT_ALLOW_INSECURE_HTTP", "true")   # only exactly "1"
    with pytest.raises(ValueError):
        GateClient("http://gate.example.com")
    monkeypatch.setenv("POS_CONNECT_ALLOW_INSECURE_HTTP", "1")
    with pytest.warns(RuntimeWarning, match="unencrypted"):
        c = GateClient("http://gate.example.com")
    assert c.insecure_http


def test_redirect_not_followed_and_token_not_forwarded():
    import http.server
    hits = []

    class Catch(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _any(self):
            hits.append(self.headers.get("Authorization"))
            self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"{}")
        do_GET = do_POST = _any

    catcher = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Catch)
    threading.Thread(target=catcher.serve_forever, daemon=True).start()
    try:
        from pos_connect.testgate import serve
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            gate = serve(0, {"read_file"}, "redirect")
        gate.redirect_to = f"http://127.0.0.1:{catcher.server_address[1]}/steal"
        threading.Thread(target=gate.serve_forever, daemon=True).start()
        c = GateClient(f"http://127.0.0.1:{gate.server_address[1]}", token="SYNTHETIC-TEST-TOKEN", timeout=3)
        d = c.decide("read_file", {})
        gate.shutdown()
        assert not d.allowed and d.local and d.reasons == ("GATE_HTTP_302",)
        assert hits == []        # nothing reached the redirect target, token not forwarded
    finally:
        catcher.shutdown()


# ---------------- SILENCE handling ----------------
def test_silence_blocks_and_tells_agent_not_to_retry(gate_factory):
    from pos_connect import blocked_message
    c = GateClient(gate_factory("silence"), timeout=3)
    calls = []

    @pos_guard(c, "read_file", on_block="message")
    def read_file(path):
        calls.append(path)

    msg = read_file("a")
    assert calls == [] and msg.startswith("BLOCKED by PoS Connect - answer from a TEST/DEMO gate, not Proof-of-Silence")
    assert "Verdict SILENCE (gate)" in msg and "do not retry it and do not escalate it" in msg
    d = c.decide("read_file", {})
    assert d.verdict == "SILENCE" and not d.allowed and not d.local


# ---------------- retry guidance in agent-facing messages ----------------
@pytest.mark.parametrize("verdict,local,expect", [
    ("WAIT", False, "Retry only after the missing human approval or evidence has been supplied."),
    ("SILENCE", False, "do not retry it and do not escalate it"),
    ("REJECT", False, "Do not retry this request."),
    ("REJECT", True, "Do not retry automatically; wait for a human."),
    ("WAIT", True, "Do not retry automatically; wait for a human."),
])
def test_blocked_message_retry_guidance(verdict, local, expect):
    from pos_connect import blocked_message
    m = blocked_message(Decision("r", "send_email", verdict, ("X",), local=local))
    assert m.startswith("BLOCKED by Proof-of-Silence: action 'send_email' was NOT executed.") and expect in m


def test_unreachable_gate_message_says_wait_for_human():
    from pos_connect import blocked_message
    d = GateClient("http://127.0.0.1:1", timeout=1).decide("send_email", {})
    m = blocked_message(d)
    assert "GATE_UNREACHABLE" in m and "Do not retry automatically; wait for a human." in m


def test_evidence_hash_is_plain_sha256_of_utf8():
    import hashlib
    from pos_connect import evidence_hash
    assert evidence_hash("invoice INV-SYNTH-1") == "sha256:" + hashlib.sha256(b"invoice INV-SYNTH-1").hexdigest()
    assert evidence_hash(b"\x00\x01") == "sha256:" + hashlib.sha256(b"\x00\x01").hexdigest()


def test_origin_default_is_model(gate_factory):
    import http.server
    seen = []

    class Rec(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            seen.append(json.loads(self.rfile.read(int(self.headers["Content-Length"])))["origin"])
            self.send_response(500); self.end_headers()

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Rec)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        c = GateClient(f"http://127.0.0.1:{srv.server_address[1]}", timeout=3)
        c.decide("a", {})
        c.decide("a", {}, origin="operator")

        @pos_guard(c, "b", on_block="message")
        def b():
            pass
        b()
        assert seen == ["model", "operator", "model"]
    finally:
        srv.shutdown()
