"""0.1.7rc2 regression tests for Boleslaw's H02-R findings (R01-R06).
Negative tests prove the protected function did NOT run (sentinel list stays empty) and,
where relevant, that the gate was not asked. Synthetic data only, no network."""
import json
import os

import pytest

from pos_connect import GateClient, params_hash, pos_guard
from pos_connect import client as C
from pos_connect.client import ParamsNotAllowed, canonical_json
from pos_connect.mcp_proxy import META_KEY, Proxy


class _Resp:
    status = 200

    def __init__(self, b):
        self.b = b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass

    def read(self, n):
        return self.b


class _Gate:
    def __init__(self, verdict="ACT_NOW"):
        self.verdict, self.requests = verdict, []

    def open(self, req, timeout):
        q = json.loads(req.data)
        self.requests.append(q)
        return _Resp(json.dumps({"contract": "pos-connect/1", "request_id": q["request_id"],
                                 "params_hash": q["params_hash"], "record_hash": "sha256:" + "a" * 64,
                                 "verdict": self.verdict}).encode())


@pytest.fixture
def gate(monkeypatch):
    def make(verdict="ACT_NOW"):
        g = _Gate(verdict)
        monkeypatch.setattr(C, "_OPENER", g)
        return g
    for k in ("POS_CONNECT_STRICT_CONTRACT", "POS_CONNECT_ALLOW_INSECURE_HTTP"):
        monkeypatch.delenv(k, raising=False)
    return make


@pytest.fixture
def gc():
    return GateClient("http://127.0.0.1:9", timeout=2)


# ---------------- H02-R01 defaults ----------------
def test_r01_defaults_are_snapshotted_and_executed_from_approved_data(gate, gc):
    g = gate()
    got = []

    @pos_guard(gc, "x")
    def tool(a, note="e\u0301", items=(1, ("e\u0301",)), opts={"A\u030a": 1}):
        got.append((note, items, opts))
    tool(1)
    sent = g.requests[0]
    assert got == [("\u00e9", [1, ["\u00e9"]], {"\u00c5": 1})]
    assert type(got[0][1]) is list and type(got[0][1][1]) is list
    executed = {"a": 1, "note": got[0][0], "items": got[0][1], "opts": got[0][2]}
    assert executed == sent["params"] and params_hash(executed) == sent["params_hash"]


def test_r01_mutable_default_not_shared_with_tool(gate, gc):
    gate()
    seen = []

    @pos_guard(gc, "x")
    def tool(acc=[]):
        acc.append(1)
        seen.append(list(acc))
    tool(); tool()
    assert seen == [[1], [1]]       # the tool always gets the approved (empty) default


def test_r01_bad_default_blocks_before_gate(gate, gc):
    g = gate()
    ran = []

    @pos_guard(gc, "x", on_block="message")
    def tool(a, when=object()):
        ran.append(a)
    out = tool(1)
    assert ran == [] and g.requests == [] and "PARAMS_TYPE_NOT_ALLOWED" in out


def test_r01_varargs_kwargs_snapshotted(gate, gc):
    g = gate()
    got = []

    @pos_guard(gc, "x")
    def tool(*args, **kw):
        got.append((args, kw))
    tool(("e\u0301",), k=("e\u0301",))
    assert got == [((["\u00e9"],), {"k": ["\u00e9"]})]
    assert g.requests[0]["params"] == {"args": [["\u00e9"]], "kw": {"k": ["\u00e9"]}}


# ---------------- H02-R02 self / cls ----------------
@pytest.mark.parametrize("pname", ["self", "cls"])
def test_r02_plain_function_self_cls_are_authorised(gate, gc, pname):
    g = gate()
    got = []
    ns = {}
    exec(f"def tool({pname}, x):\n    got.append({pname})", {"got": got}, ns)
    tool = pos_guard(gc, "x")(ns["tool"])
    tool("A", 1)
    tool("B", 1)
    assert [q["params"][pname] for q in g.requests] == ["A", "B"]
    assert len({q["params_hash"] for q in g.requests}) == 2


@pytest.mark.parametrize("pname", ["self", "cls"])
def test_r02_plain_function_object_self_blocks(gate, gc, pname):
    g = gate()
    ran = []
    ns = {}
    exec(f"def tool({pname}, x):\n    ran.append(1)", {"ran": ran}, ns)
    tool = pos_guard(gc, "x", on_block="message")(ns["tool"])
    out = tool(object(), 1)
    assert ran == [] and g.requests == [] and "PARAMS_TYPE_NOT_ALLOWED" in out


def test_r02_real_methods_and_classmethods_work_and_bind_receiver_type(gate, gc):
    g = gate()

    class Svc:
        def __init__(self):
            self.n = 0

        @pos_guard(gc, "m")
        def run(self, x):
            self.n += x
            return self

        @classmethod
        @pos_guard(gc, "c")
        def make(cls, x):
            return cls

        @staticmethod
        @pos_guard(gc, "s")
        def st(x):
            return x

    s = Svc()
    assert s.run(2) is s and s.n == 2            # receiver passed through unchanged
    assert Svc.run(s, 1) is s and s.n == 3
    assert Svc.make(1) is Svc and s.make(1) is Svc
    assert Svc.st(5) == 5
    ps = [q["params"] for q in g.requests]
    assert ps[0]["self"].startswith("instance:") and ps[0]["self"].endswith("Svc")
    assert ps[2]["cls"].startswith("class:") and ps[2]["cls"].endswith("Svc")
    assert ps[4] == {"x": 5}


def test_r02_unrelated_object_as_receiver_is_not_exempt(gate, gc):
    g = gate()
    ran = []

    class A:
        @pos_guard(gc, "m", on_block="message")
        def run(self, x):
            ran.append(x)

    class B:
        pass
    out = A.run(B(), 1)                          # not an instance of a class defining the wrapper
    assert ran == [] and g.requests == [] and "PARAMS_TYPE_NOT_ALLOWED" in out


def test_r02_hostile_object_blocks_cleanly(gate, gc):
    g = gate()
    ran = []

    def boom(*a):
        raise RuntimeError("synthetic")
    Liar = type("Liar", (), {"__eq__": lambda *a: True, "__hash__": lambda *a: 1,
                             "__reduce__": boom, "__getattribute__": boom})

    @pos_guard(gc, "x", on_block="message")
    def tool(x):
        ran.append(1)
    out = tool(Liar())
    assert ran == [] and g.requests == [] and "PARAMS_TYPE_NOT_ALLOWED" in out


# ---------------- H02-R03 secret declarations normalised like keys ----------------
@pytest.mark.parametrize("decl,key", [
    ("e\u0301", "\u00e9"), ("\u00e9", "e\u0301"), ("PIN", "pin"), ("Pa\u0308ss", "P\u00e4ss"),
    ("STRASSE", "stra\u00dfe"),
])
def test_r03_secret_keys_normalised(gate, decl, key):
    g = gate()
    c = GateClient("http://127.0.0.1:9", redact_key="k", secret_keys=[decl])
    got = []

    @pos_guard(c, "x")
    def tool(p):
        got.append(p)
    tool({key: "SYNTH-SECRET"})
    assert "SYNTH-SECRET" not in json.dumps(g.requests[0]) and got   # tool still gets the value


@pytest.mark.parametrize("path,data", [
    ("ca\u0308rd.NUMBER", {"c\u00e4rd": {"number": "SYNTH-SECRET"}}),
    ("items.*.Pi\u0301n", {"items": [{"p\u00edn": "SYNTH-SECRET"}]}),
])
def test_r03_secret_paths_normalised(path, data):
    c = GateClient("http://127.0.0.1:9", redact_key="k", secret_paths=[path])
    assert "SYNTH-SECRET" not in json.dumps(c.prepare_params(data)[0])


def test_r03_not_secret_keys_normalised_but_explicit_wins():
    c = GateClient("http://127.0.0.1:9", redact_key="k", not_secret_keys=["TOKEN_BUDGET"])
    assert c.prepare_params({"token_budget": 5})[0] == {"token_budget": 5}
    c = GateClient("http://127.0.0.1:9", redact_key="k", not_secret_keys=["token_budget"],
                   secret_keys=["Token_Budget"])
    assert c.prepare_params({"token_budget": 5})[0]["token_budget"] != 5


# ---------------- H02-R04 public API strict ----------------
@pytest.mark.parametrize("bad", [{1: "a", "1": "b"}, {"e\u0301": 1, "\u00e9": 2}, {"x": {1: 2}},
                                 {"x": object()}, {"x": float("inf")}, {"x": "\ud800"}])
def test_r04_canonical_json_and_params_hash_reject(bad):
    with pytest.raises(ParamsNotAllowed):
        canonical_json(bad)
    with pytest.raises(ParamsNotAllowed):
        C.params_hash(bad)


class _LyingDict(dict):
    def items(self):
        return [("amount", 1)]


class _Plain(dict):
    pass


@pytest.mark.parametrize("bad", [_LyingDict(amount=9999), _Plain(x=1), [("x", 1)], "x", 5])
def test_r04_decide_validates_before_conversion(gate, gc, bad):
    g = gate()
    d = gc.decide("x", bad)
    assert not d.allowed and d.local and g.requests == []
    assert d.reasons == ("PARAMS_TYPE_NOT_ALLOWED",)


def test_r04_decide_plain_dict_and_none_ok(gate, gc):
    gate()
    assert gc.decide("x", {"a": 1}).allowed and gc.decide("x", None).allowed


# ---------------- H02-R05 MCP _meta / extra params ----------------
def _call(params, i=1, **top):
    return json.dumps(dict({"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": params}, **top))


def test_r05_meta_is_bound_and_forwarded_exactly(gate, gc):
    g = gate()
    fwd, loc = Proxy(gc).handle(_call({"name": "x", "arguments": {"a": 1}, "_meta": {"m": "e\u0301"}}))
    fp = json.loads(fwd)["params"]
    sent = g.requests[0]["params"]
    assert sent == {"a": 1, META_KEY: {"m": "\u00e9"}} and fp["_meta"] == sent[META_KEY]
    assert fp["arguments"] == {"a": 1}


def test_r05_different_meta_gives_different_hash(gate, gc):
    g = gate()
    p = Proxy(gc)
    p.handle(_call({"name": "x", "arguments": {}, "_meta": {"m": "A"}}))
    p.handle(_call({"name": "x", "arguments": {}, "_meta": {"m": "B"}}))
    p.handle(_call({"name": "x", "arguments": {}}))
    assert len({q["params_hash"] for q in g.requests}) == 3


def test_r05_unknown_params_and_top_level_keys_dropped(gate, gc):
    gate()
    fwd, _ = Proxy(gc).handle(_call({"name": "x", "arguments": {}, "extra": {"override": True}}, evil=1))
    out = json.loads(fwd)
    assert out["params"] == {"name": "x", "arguments": {}} and set(out) == {"jsonrpc", "id", "method", "params"}


@pytest.mark.parametrize("params", [
    {"name": "x", "arguments": {}, "_meta": "str"},
    {"name": "x", "arguments": {}, "_meta": [1]},
    {"name": "x", "arguments": {META_KEY: 1}, "_meta": {}},
    {"name": "x", "arguments": {}, "_meta": {"v": 1e400}},
])
def test_r05_bad_meta_refused_gate_not_asked(gate, gc, params):
    g = gate()
    fwd, loc = Proxy(gc).handle(_call(params).replace("Infinity", "1e400"))
    assert fwd is None and loc[0]["error"]["code"] in (-32602, -32700) and g.requests == []


def test_r05_meta_blocked_when_gate_rejects(gate, gc):
    g = gate("REJECT")
    fwd, loc = Proxy(gc).handle(_call({"name": "x", "arguments": {}, "_meta": {"m": 1}}))
    assert fwd is None and loc and g.requests


# ---------------- H02-R06 size, exceptions, errors ----------------
@pytest.mark.parametrize("ending", ["", "\n", "\r\n"])
def test_r06_exact_limit_text_and_bytes_agree(gate, gc, ending):
    gate()
    p = Proxy(gc, max_message_bytes=10)
    for n in range(2, 16):
        s = "{}" + " " * (n - 2)
        t = p.handle(s + ending)
        b = p.handle_bytes((s + ending).encode())
        assert bool(t[0]) == bool(b[0]) == (n <= 10), n
        if n > 10:
            assert t[1][0]["error"]["code"] == -32600 == b[1][0]["error"]["code"]


def test_r06_limit_counts_utf8_bytes_not_chars(gate, gc):
    gate()
    p = Proxy(gc, max_message_bytes=10)
    assert p.handle('{"a":"\u00e9"}')[0]          # 10 UTF-8 bytes (9 characters)
    assert not p.handle('{"a":"\u00e9e"}')[0]     # 11 UTF-8 bytes


class _Boom:
    def decide(self, *a, **k):
        raise RuntimeError("synthetic client failure")


def test_r06_handle_never_raises_and_answers_with_id():
    ran = []
    fwd, loc = Proxy(_Boom()).handle(_call({"name": "x", "arguments": {}}, i=9))
    assert fwd is None and loc[0]["error"]["code"] == -32603 and loc[0]["id"] == 9 and ran == []
    fwd, loc = Proxy(_Boom()).handle_bytes(_call({"name": "x"}).encode())
    assert fwd is None and loc[0]["error"]["code"] == -32603


@pytest.mark.parametrize("line,code", [
    ("{not json", -32700), ("5", -32600), ('"str"', -32600), ("null", -32600),
    ('{"jsonrpc":"2.0","id":3,"id":4,"method":"tools/call"}', -32700),
    ('{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"x","arguments":{"v":NaN}}}', -32700),
    ('{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"x","arguments":{"v":Infinity}}}', -32700),
    ("\ud800", -32700),
])
def test_r06_every_rejected_message_gets_an_error(gate, gc, line, code):
    g = gate()
    fwd, loc = Proxy(gc).handle(line)
    assert fwd is None and loc and loc[0]["error"]["code"] == code and g.requests == []
