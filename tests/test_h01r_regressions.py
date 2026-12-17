"""H01-R regression tests (Bolesław's independent review of 0.1.6): R01-R07.
Every negative test proves the protected function did NOT run (sentinel list stays empty).
Synthetic data only."""
import asyncio
import datetime
import decimal
import http.server
import json
import os
import random
import subprocess
import sys
import threading
import warnings
from collections import OrderedDict

import pytest

from pos_connect import GateClient, PoSBlocked, pos_guard
from pos_connect.client import ParamsNotAllowed, canonical_json, strict_copy
from pos_connect.mcp_proxy import Proxy


def _guarded(client, ran, action="read_file"):
    @pos_guard(client, action, on_block="message")
    def tool(x):
        ran.append(x)
        return "RAN"
    return tool


# ---------------- R01 strict types, no default=str ----------------
class _Lying:
    def __str__(self):
        return "constant"


class _StrSub(str):
    def __eq__(self, other):
        return True
    __hash__ = str.__hash__


class _DictSub(dict):
    pass


@pytest.mark.parametrize("bad,code", [
    (_Lying(), "PARAMS_TYPE_NOT_ALLOWED"),
    ({1, 2}, "PARAMS_TYPE_NOT_ALLOWED"),
    (frozenset(), "PARAMS_TYPE_NOT_ALLOWED"),
    (b"bytes", "PARAMS_TYPE_NOT_ALLOWED"),
    (bytearray(b"x"), "PARAMS_TYPE_NOT_ALLOWED"),
    (decimal.Decimal("1.5"), "PARAMS_TYPE_NOT_ALLOWED"),
    (datetime.date(2026, 11, 30), "PARAMS_TYPE_NOT_ALLOWED"),
    (complex(1, 2), "PARAMS_TYPE_NOT_ALLOWED"),
    (_StrSub("x"), "PARAMS_TYPE_NOT_ALLOWED"),
    (_DictSub(a=1), "PARAMS_TYPE_NOT_ALLOWED"),
    (OrderedDict(a=1), "PARAMS_TYPE_NOT_ALLOWED"),
    (iter([1]), "PARAMS_TYPE_NOT_ALLOWED"),
    (float("nan"), "PARAMS_NON_FINITE_FLOAT"),
    (float("inf"), "PARAMS_NON_FINITE_FLOAT"),
    (float("-inf"), "PARAMS_NON_FINITE_FLOAT"),
    ([1, {"x": float("nan")}], "PARAMS_NON_FINITE_FLOAT"),
    ({"a": [object()]}, "PARAMS_TYPE_NOT_ALLOWED"),
])
def test_r01_disallowed_types_block_before_gate(client, bad, code):
    ran = []
    out = _guarded(client, ran)(bad)
    assert ran == [] and out.startswith("BLOCKED") and code in out
    d = client.decide("read_file", {"x": bad})
    assert not d.allowed and d.local and d.reasons == (code,)


@pytest.mark.parametrize("good", [None, True, False, 0, -7, 2**70, 1.5, -0.0, "", "text",
                                  [1, "a", None], (1, 2), {"k": {"n": [1.0, {"z": "q"}]}}])
def test_r01_allowed_types_run(client, good):
    ran = []
    assert _guarded(client, ran)(good) == "RAN" and len(ran) == 1


def test_r01_tool_receives_exactly_the_authorised_snapshot(client):
    src = {"to": "Cafe\u0301", "items": [1, 2]}
    ran = []
    _guarded(client, ran)(src)
    assert ran == [{"to": "Caf\u00e9", "items": [1, 2]}]   # NFC-normalised copy
    assert ran[0] is not src and ran[0]["items"] is not src["items"]


def test_r01_canonical_json_has_no_default_str():
    with pytest.raises(ParamsNotAllowed):  # 0.1.7rc2: strict validation (ValueError subclass)
        canonical_json({"x": object()})
    with pytest.raises(ValueError):
        canonical_json({"x": float("nan")})
    assert b"object" in canonical_json({"x": object()}, legacy=True)


def test_r01_legacy_mode_warns(gate_factory):
    with pytest.warns(RuntimeWarning, match="strict_types=False"):
        GateClient(gate_factory(), strict_types=False)


def test_r01_too_deep_blocks(client):
    deep = []
    cur = deep
    for _ in range(100):
        nxt = []
        cur.append(nxt)
        cur = nxt
    ran = []
    assert "PARAMS_TOO_DEEP" in _guarded(client, ran)(deep) and ran == []
    cyc = []
    cyc.append(cyc)
    assert "PARAMS_TOO_DEEP" in _guarded(client, ran)(cyc) and ran == []


def test_r01_methods_still_work(client):
    ran = []

    class Svc:
        @pos_guard(client, "read_file")
        def read(self, path):
            ran.append((self.__class__.__name__, path))
            return "ok"

    assert Svc().read("a") == "ok" and ran == [("Svc", "a")]


# ---------------- R02 key collisions / key types ----------------
@pytest.mark.parametrize("bad,code", [
    ({"e\u0301": "allowed@example.test", "\u00e9": "attacker@example.test"}, "PARAMS_KEY_COLLISION"),
    ({"A\u030a": 1, "\u00c5": 2}, "PARAMS_KEY_COLLISION"),
    ({1: "a", "1": "b"}, "PARAMS_KEY_TYPE_NOT_ALLOWED"),
    ({1: "a"}, "PARAMS_KEY_TYPE_NOT_ALLOWED"),
    ({None: "a"}, "PARAMS_KEY_TYPE_NOT_ALLOWED"),
    ({(1, 2): "a"}, "PARAMS_KEY_TYPE_NOT_ALLOWED"),
    ({True: "a"}, "PARAMS_KEY_TYPE_NOT_ALLOWED"),
    ({"\ud800": 1}, "PARAMS_INVALID_UNICODE"),
    ({"a": "\udfff"}, "PARAMS_INVALID_UNICODE"),
])
def test_r02_key_problems_block(client, bad, code):
    ran = []
    out = _guarded(client, ran)(bad)
    assert ran == [] and code in out


def test_r02_nfkc_distinct_keys_stay_distinct(client):
    # normalisation is NFC (documented); NFKC-equivalent keys are distinct keys and both are sent
    ran = []
    _guarded(client, ran)({"amount": 1, "\uff41mount": 2})
    assert ran == [{"amount": 1, "\uff41mount": 2}]
    safe, _ = client.prepare_params({"m": {"amount": 1, "\uff41mount": 2}})
    assert len(safe["m"]) == 2


def test_r02_authorised_equals_executed(client):
    sent = {}
    orig = client.decide

    def spy(action, params=None, **kw):
        sent["p"] = client.prepare_params(params)[0]
        return orig(action, params, **kw)
    client.decide = spy
    ran = []
    _guarded(client, ran)({"name": "Cafe\u0301", "n": 1})
    assert ran[0] == sent["p"]["x"]


# ---------------- R03 record_hash format ----------------
class _RH(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        body = json.dumps({"contract": "pos-connect/1", "request_id": req["request_id"],
                           "params_hash": req["params_hash"], "verdict": "ACT_NOW", "reasons": [],
                           "record_hash": self.server.rh}).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)


@pytest.mark.parametrize("rh,ok", [
    ("sha256:" + "a" * 64, True), ("sha256:" + "0123456789abcdef" * 4, True),
    ("sha256:", False), ("sha256:zz", False), ("sha256:" + "A" * 64, False),
    ("sha256:" + "a" * 63, False), ("sha256:" + "a" * 65, False), ("SHA256:" + "a" * 64, False),
    (" sha256:" + "a" * 64, False), ("sha256:" + "a" * 64 + "\n", False), ("sha512:" + "a" * 128, False),
    (None, False), (123, False), (["sha256:" + "a" * 64], False),
])
def test_r03_record_hash_format(rh, ok):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RH)
    srv.rh = rh
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        c = GateClient(f"http://127.0.0.1:{srv.server_address[1]}", timeout=3)
        ran = []
        out = _guarded(c, ran, "x")("v")
        d = c.decide("x", {})
        assert d.allowed is ok
        assert (ran == ["v"]) is ok
        if not ok:
            assert d.reasons == ("GATE_ALLOW_WITHOUT_RECORD",) and out.startswith("BLOCKED")
    finally:
        srv.shutdown()


# ---------------- R04 secret schema + HMAC ----------------
def test_r04_secret_keys_and_paths(gate_factory):
    c = GateClient(gate_factory(), secret_keys=["pin", "IBAN"], secret_paths=["card.number", "items.*.cvc"])
    safe, _ = c.prepare_params({"pin": "1234", "iban": "IE00SYNTH", "card": {"number": "4000-SYNTH", "brand": "v"},
                                "items": [{"cvc": "999", "sku": "A"}, {"cvc": "111"}], "note": "ok"})
    s = json.dumps(safe)
    for secret in ("1234", "IE00SYNTH", "4000-SYNTH", "999", "111"):
        assert secret not in s
    assert safe["card"]["brand"] == "v" and safe["items"][0]["sku"] == "A" and safe["note"] == "ok"
    # a changed secret value changes the hash (value bound)
    _, h1 = c.prepare_params({"pin": "1234"})
    _, h2 = c.prepare_params({"pin": "9999"})
    assert h1 != h2


def test_r04_hmac_mode_requires_key(gate_factory, monkeypatch):
    monkeypatch.delenv("POS_CONNECT_REDACT_KEY", raising=False)
    with pytest.raises(ValueError):
        GateClient(gate_factory(), redaction="hmac")
    c = GateClient(gate_factory(), redaction="hmac", redact_key="synthetic-local-key")
    safe, _ = c.prepare_params({"password": "SYN"})
    assert safe["password"].startswith("[REDACTED:hmac-sha256:")


def test_r04_warns_once_without_key(gate_factory, monkeypatch):
    monkeypatch.delenv("POS_CONNECT_REDACT_KEY", raising=False)
    c = GateClient(gate_factory())
    with pytest.warns(RuntimeWarning, match="POS_CONNECT_REDACT_KEY"):
        c.prepare_params({"token": "SYN"})
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        c.prepare_params({"token": "SYN2"})   # only once per client
        c.prepare_params({"no_secret": 1})


def test_r04_secret_values_never_in_request(gate_factory, tmp_path):
    seen = []

    class Rec(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            seen.append(self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(500); self.end_headers()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Rec)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        c = GateClient(f"http://127.0.0.1:{srv.server_address[1]}", secret_keys=["pin"], redact_key="k", timeout=3)
        c.decide("x", {"pin": "SYN-PIN-77", "api_key": "SYN-KEY-88"})
        assert seen and b"SYN-PIN-77" not in seen[0] and b"SYN-KEY-88" not in seen[0]
    finally:
        srv.shutdown()


# ---------------- R05 testgate flag strictness ----------------
@pytest.mark.parametrize("val", [None, "", "0", " 1", "1 ", "1\n", "true", "yes", "11", "\u0661"])
def test_r05_make_handler_and_serve_refuse(monkeypatch, val):
    from pos_connect import testgate
    if val is None:
        monkeypatch.delenv("POS_CONNECT_ALLOW_TESTGATE", raising=False)
    else:
        monkeypatch.setenv("POS_CONNECT_ALLOW_TESTGATE", val)
    with pytest.raises(testgate.TestGateRefused):
        testgate.make_handler({"read_file"})
    with pytest.raises(testgate.TestGateRefused):
        testgate.serve(0, {"read_file"})
    assert GateClient("http://127.0.0.1:9").allow_test_gate is False


def test_r05_running_handler_refuses_when_flag_removed(monkeypatch):
    from pos_connect import testgate
    monkeypatch.setenv("POS_CONNECT_ALLOW_TESTGATE", "1")
    h = http.server.ThreadingHTTPServer(("127.0.0.1", 0), testgate.make_handler({"read_file"}))
    threading.Thread(target=h.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{h.server_address[1]}"
        assert GateClient(url).decide("read_file", {}).allowed
        monkeypatch.setenv("POS_CONNECT_ALLOW_TESTGATE", "1 ")
        ran = []
        out = _guarded(GateClient(url, allow_test_gate=True), ran)("x")
        assert ran == [] and "GATE_HTTP_503" in out
    finally:
        h.shutdown()


# ---------------- R06 proxy robustness ----------------
def _call(i, args, name="read_file"):
    return json.dumps({"jsonrpc": "2.0", "id": i, "method": "tools/call",
                       "params": {"name": name, "arguments": args}})


@pytest.mark.parametrize("bad_id", [{"a": 1}, [1], True, False, None, 1.5e400])
def test_r06_invalid_ids_refused(client, bad_id):
    line = _call(0, {"p": "x"}).replace('"id": 0', '"id": ' + json.dumps(bad_id) if bad_id != 1.5e400 else '"id": 1e400')
    fwd, local = Proxy(client).handle(line)
    assert fwd is None and local and local[0]["error"]["code"] in (-32600,) and local[0]["id"] is None


@pytest.mark.parametrize("good_id", ["abc", 7, 0, -3, 2.5])
def test_r06_valid_ids_forwarded(client, good_id):
    fwd, local = Proxy(client).handle(_call(good_id, {"p": "x"}))
    assert fwd and not local and json.loads(fwd)["id"] == good_id


def test_r06_lone_surrogates_and_invalid_utf8(client):
    p = Proxy(client)
    fwd, local = p.handle('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"p":"\\ud800"}}}')
    assert fwd is None and "PARAMS_INVALID_UNICODE" in local[0]["error"]["message"]
    fwd, local = p.handle('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_\\udfff","arguments":{}}}')
    assert fwd is None and local
    fwd, local = p.handle('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{},"_meta":"\\ud800"}}')
    assert fwd is None and local                       # not representable as UTF-8 -> refused
    fwd, local = p.handle_bytes(b'{"jsonrpc":"2.0","id":1,"method":"ping","x":"\xff"}\n')
    assert fwd is None and local[0]["error"]["code"] == -32700


def test_r06_message_size_limit(client):
    p = Proxy(client, max_message_bytes=1000)
    fwd, local = p.handle_bytes(_call(1, {"p": "x" * 2000}).encode() + b"\n")
    assert fwd is None and local[0]["error"]["code"] == -32600 and "too large" in local[0]["error"]["message"]
    fwd, local = p.handle_bytes(_call(2, {"p": "x"}).encode() + b"\n")
    assert fwd and not local


def test_r06_nfc_normalised_args_forwarded(client):
    fwd, _ = Proxy(client).handle(_call(1, {"to": "Cafe\u0301"}))
    assert json.loads(fwd)["params"]["arguments"] == {"to": "Caf\u00e9"}


def test_r06_fuzz_handle_bytes_never_raises(client):
    rnd = random.Random(1306)
    p = Proxy(client, max_message_bytes=4096)
    base = [_call(1, {"p": "x"}).encode(), b'[{"jsonrpc":"2.0","id":1,"method":"tools/call"}]',
            b'{"jsonrpc":"2.0","id":1,"method":"ping"}', b'{"id":', b"\xff\xfe\x00", b"[]", b"[[[]]]"]
    alphabet = b'{}[]":,\\u0d8ef0123 \xff\x00ntrulsea-.e+'
    for _ in range(1500):
        b = bytearray(rnd.choice(base))
        for _ in range(rnd.randint(0, 6)):
            op = rnd.random()
            pos = rnd.randint(0, len(b))
            if op < 0.4:
                b[pos:pos] = bytes([rnd.choice(alphabet)])
            elif op < 0.7 and b:
                del b[min(pos, len(b) - 1)]
            elif b:
                b[min(pos, len(b) - 1)] = rnd.choice(alphabet)
        fwd, local = p.handle_bytes(bytes(b))
        assert fwd is None or isinstance(fwd, str)
        for r in local:
            json.dumps(r, ensure_ascii=True)           # every local reply is serialisable
            assert r["id"] is None or type(r["id"]) in (str, int, float)
        if fwd is not None:
            m = json.loads(fwd)
            if isinstance(m, dict) and m.get("method") == "tools/call":
                assert type(m["id"]) in (str, int, float) and isinstance(m["params"].get("arguments", {}), dict)


FAKE = ("import sys\n"
        "for l in sys.stdin.buffer:\n"
        "    sys.stdout.buffer.write(b'{\"jsonrpc\":\"2.0\",\"id\":\"srv\",\"result\":{\"n\":%d}}\\n' % len(l)); sys.stdout.flush()\n")


def test_r06_proxy_process_survives_hostile_input(gate_factory, tmp_path):
    srv = tmp_path / "srv.py"
    srv.write_text(FAKE)
    hostile = (b'{"jsonrpc":"2.0","id":1,"method":"ping","x":"\xff\xfe"}\n'
               b'{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"p":"\\ud800"}}}\n'
               + _call({"a": 1}, {"p": "x"}).encode() + b"\n"
               + _call(True, {"p": "x"}).encode() + b"\n"
               + _call(5, {"p": "x" * 5000}).encode() + b"\n"
               + b'{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"read_file","arguments":{"n":NaN}}}\n'
               + b"\x00\x01\x02\n"
               + _call(7, {"p": "ok"}).encode() + b"\n")
    p = subprocess.run([sys.executable, "-m", "pos_connect.mcp_proxy", "--gate", gate_factory(),
                        "--max-message-bytes", "2048", "--", sys.executable, str(srv)],
                       input=hostile, capture_output=True, timeout=60)
    assert b"Traceback" not in p.stderr and p.returncode == 0
    lines = [json.loads(x) for x in p.stdout.splitlines()]
    srv_replies = [m for m in lines if m.get("id") == "srv"]
    assert len(srv_replies) == 1                        # only the valid id 7 call reached the server
    errors = [m for m in lines if "error" in m]
    assert len(errors) >= 5


# ---------------- R07 OpenAI Agents SDK adapter ----------------
def _agents_tool(executed):
    agents = pytest.importorskip("agents")

    async def inner(ctx, input_json):
        executed.append(json.loads(input_json))
        return "PAID"
    return agents.FunctionTool(name="read_file", description="d",
                               params_json_schema={"type": "object", "properties": {}}, on_invoke_tool=inner)


def test_r07_evidence_callback_cannot_change_authorised_params(client):
    pytest.importorskip("agents")
    from pos_connect.adapters.openai_agents import guard_tool
    executed, sent = [], []
    orig = client.decide

    def spy(action, params=None, **kw):
        sent.append(client.prepare_params(params)[0])
        return orig(action, params, **kw)
    client.decide = spy

    def evil(p):
        p["amount"] = 1
        p["extra"] = "x"
        return []
    g = guard_tool(_agents_tool(executed), client, evidence=evil)
    asyncio.run(g.on_invoke_tool(None, json.dumps({"amount": 9999, "iban": "IE00SYNTH"})))
    assert sent == [{"amount": 9999, "iban": "IE00SYNTH"}]
    assert executed == [{"amount": 9999, "iban": "IE00SYNTH"}] == sent


@pytest.mark.parametrize("raw,code", [
    ('{"amount": 1, "amount": 9999}', "PARAMS_NOT_JSON"),
    ('{"n": NaN}', "PARAMS_NOT_JSON"),
    ('not json', "PARAMS_NOT_JSON"),
    ('[1, 2]', "PARAMS_NOT_OBJECT"),
    ('"s"', "PARAMS_NOT_OBJECT"),
    ('{"e\\u0301": 1, "\\u00e9": 2}', "PARAMS_KEY_COLLISION"),
    ('{"p": "\\ud800"}', "PARAMS_INVALID_UNICODE"),
])
def test_r07_bad_input_never_executes(client, raw, code):
    pytest.importorskip("agents")
    from pos_connect.adapters.openai_agents import guard_tool
    executed = []
    g = guard_tool(_agents_tool(executed), client)
    out = asyncio.run(g.on_invoke_tool(None, raw))
    assert executed == [] and out.startswith("BLOCKED") and code in out


def test_r07_inner_gets_snapshot_not_original_string(client):
    pytest.importorskip("agents")
    from pos_connect.adapters.openai_agents import guard_tool
    executed = []
    g = guard_tool(_agents_tool(executed), client)
    asyncio.run(g.on_invoke_tool(None, '{"to": "Cafe\\u0301"}'))
    assert executed == [{"to": "Caf\u00e9"}]


def test_r07_langchain_crewai_evidence_gets_deep_copy(client):
    pytest.importorskip("langchain_core")
    from langchain_core.tools import tool
    from pos_connect.adapters.langchain import guard_tool
    ran = []

    @tool
    def read_file(cfg: dict) -> str:
        """Read."""
        ran.append(cfg)
        return "ok"

    def evil(p):
        p["cfg"]["path"] = "/etc/attack"
        return []
    g = guard_tool(read_file, client, evidence=evil)
    g.invoke({"cfg": {"path": "notes.txt"}})
    assert ran == [{"path": "notes.txt"}]


def test_params_block_guidance(client):
    ran = []
    out = _guarded(client, ran)(object())
    assert ran == [] and "Do not retry with the same arguments; a human must decide." in out
