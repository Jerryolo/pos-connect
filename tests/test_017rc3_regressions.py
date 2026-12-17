"""0.1.7rc3 regression tests: H04-R (engine 1.1.2 r2 integration), H03-R items, earlier proposals.
Negative tests prove the protected function did NOT run (sentinel stays empty) and, where relevant,
that the gate was not asked. Synthetic data only, no network."""
import functools
import json
import re
from pathlib import Path

import pytest

import pos_connect
from pos_connect import GateClient, PoSBlocked, pos_guard
from pos_connect import client as C
from pos_connect.mcp_proxy import Proxy

ROOT = Path(__file__).resolve().parents[1]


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
    def __init__(self, verdict="ACT_NOW", limits=None):
        self.verdict, self.limits, self.requests = verdict, limits, []

    def open(self, req, timeout):
        q = json.loads(req.data)
        self.requests.append(q)
        ans = {"contract": "pos-connect/1", "request_id": q["request_id"], "params_hash": q["params_hash"],
               "record_hash": "sha256:" + "a" * 64, "verdict": self.verdict}
        if self.limits is not None:
            ans["grant_limits"] = self.limits
        return _Resp(json.dumps(ans).encode())


@pytest.fixture
def gate(monkeypatch):
    for k in ("POS_CONNECT_STRICT_CONTRACT", "POS_CONNECT_ALLOW_INSECURE_HTTP", "POS_CONNECT_ENGINE_PROFILE"):
        monkeypatch.delenv(k, raising=False)

    def make(verdict="ACT_NOW", limits=None):
        g = _Gate(verdict, limits)
        monkeypatch.setattr(C, "_OPENER", g)
        return g
    return make


def _spec(**kw):
    return C.ActionSpec(**kw)


PAY_TYPES = {"amount": int, "to": str, "options": {"enabled": bool}}


# ---------------- H04-R01: bool never equals int, any depth ----------------
@pytest.mark.parametrize("bad", [{"amount": 5, "to": "IE00SYNTH", "options": {"enabled": 1}},
                                 {"amount": True, "to": "IE00SYNTH", "options": {"enabled": True}},
                                 {"amount": 5.0, "to": "IE00SYNTH", "options": {"enabled": True}},
                                 {"amount": 5, "to": "IE00SYNTH", "options": {"enabled": 0}}])
def test_h04r01_spec_refuses_wrong_type_before_gate(gate, bad):
    g = gate()
    gc = GateClient("http://127.0.0.1:9", action_specs={"pay": _spec(types=PAY_TYPES)})
    ran = []
    d = gc.decide("pay", bad)
    assert not d.allowed and d.local and d.reasons == ("PARAMS_SPEC_TYPE",) and g.requests == []
    f = pos_guard(gc, "pay")(lambda amount, to, options: ran.append(1))
    with pytest.raises(PoSBlocked):
        f(**bad)
    assert ran == [] and g.requests == []


@pytest.mark.parametrize("params,code", [({"amount": 5, "to": "X"}, "PARAMS_SPEC_MISSING"),
                                         ({"amount": 5, "to": "X", "options": {"enabled": True}, "x": 1}, "PARAMS_SPEC_UNEXPECTED"),
                                         ({"amount": 5, "to": "X", "options": {"enabled": True, "y": 1}}, "PARAMS_SPEC_UNEXPECTED")])
def test_h04r01_spec_missing_or_extra_keys(gate, params, code):
    g = gate()
    gc = GateClient("http://127.0.0.1:9", action_specs={"pay": _spec(types=PAY_TYPES)})
    d = gc.decide("pay", params)
    assert d.reasons == (code,) and g.requests == []


def test_h04r01_spec_control_passes(gate):
    g = gate()
    gc = GateClient("http://127.0.0.1:9", action_specs={"pay": _spec(types=PAY_TYPES)})
    assert gc.decide("pay", {"amount": 5, "to": "X", "options": {"enabled": True}}).allowed and len(g.requests) == 1


def test_h04r01_echoed_grant_bool_vs_int_rejected(gate):
    g = gate(limits={"options": {"enabled": True}})
    gc = GateClient("http://127.0.0.1:9")
    ran = []
    f = pos_guard(gc, "pay")(lambda options: ran.append(1))
    with pytest.raises(PoSBlocked) as e:
        f({"enabled": 1})
    assert e.value.decision.reasons == ("GATE_GRANT_TYPE_MISMATCH",) and ran == []
    f({"enabled": True})
    assert ran == [1]


@pytest.mark.parametrize("limits,params,ok", [({"amount": 100}, {"amount": 50}, True),
                                              ({"amount": 100}, {"amount": True}, False),
                                              ({"to": ["A", "B"]}, {"to": "A"}, True),
                                              ({"to": [1, 2]}, {"to": True}, False),
                                              ({"to": "A"}, {"to": "B"}, False)])
def test_h04r01_echoed_limits_semantics(gate, limits, params, ok):
    gate(limits=limits)
    d = GateClient("http://127.0.0.1:9").decide("pay", params)
    assert d.allowed is ok
    if not ok:
        assert d.reasons == ("GATE_GRANT_TYPE_MISMATCH",)


def test_h04r01_echo_not_object_rejected(gate):
    gate(limits=[1])
    assert GateClient("http://127.0.0.1:9").decide("pay", {"a": 1}).reasons == ("GATE_GRANT_LIMITS_INVALID",)


# ---------------- exact-operation authorization vs limit grant ----------------
@pytest.mark.parametrize("limits,code", [(None, "GATE_EXACT_BINDING_UNVERIFIABLE"),
                                         ({"amount": 100}, "GATE_EXACT_BINDING_FAILED"),
                                         ({"amount": 50.0}, "GATE_GRANT_TYPE_MISMATCH"),
                                         ({"to": "X"}, "GATE_EXACT_BINDING_FAILED")])
def test_exact_binding_fail_closed(gate, limits, code):
    if limits == {"amount": 50.0}:
        code = "GATE_EXACT_BINDING_FAILED"   # cap check passes (number), exact check fails (50 != 50.0)
    gate(limits=limits)
    gc = GateClient("http://127.0.0.1:9", action_specs={"pay": _spec(types={"amount": int, "to": str}, exact=("amount",))})
    ran = []
    f = pos_guard(gc, "pay")(lambda amount, to: ran.append(1))
    with pytest.raises(PoSBlocked) as e:
        f(50, "X")
    assert e.value.decision.reasons == (code,) and ran == []


def test_exact_binding_ok(gate):
    gate(limits={"amount": 50, "to": "X"})
    gc = GateClient("http://127.0.0.1:9", action_specs={"pay": _spec(types={"amount": int, "to": str}, exact=("amount", "to"))})
    assert gc.decide("pay", {"amount": 50, "to": "X"}).allowed


# ---------------- H04-R02: list-valued args / *args ----------------
def test_h04r02_profile_refuses_list_args_clearly(gate):
    g = gate()
    gc = GateClient("http://127.0.0.1:9", engine_profile="pos-1.1.2")
    d = gc.decide("pay", {"items": [1, 2]})
    assert d.reasons == ("PARAMS_LIST_UNSUPPORTED_BY_ENGINE",) and d.local and g.requests == []
    assert gc.decide("pay", {"o": {"items": [1, 2]}}).allowed   # nested list inside an object: equality


def test_h04r02_profile_env_and_invalid(gate, monkeypatch):
    gate()
    monkeypatch.setenv("POS_CONNECT_ENGINE_PROFILE", "pos-1.1.2")
    assert GateClient("http://127.0.0.1:9").engine_profile == "pos-1.1.2"
    with pytest.raises(ValueError):
        GateClient("http://127.0.0.1:9", engine_profile="pos-9")


def test_h04r02_empty_varargs_not_sent(gate):
    g = gate()
    gc = GateClient("http://127.0.0.1:9", engine_profile="pos-1.1.2")
    got = []

    @pos_guard(gc, "pay")
    def pay(amount=50, *args, **kw):
        got.append((amount, args, kw))
    pay()
    assert g.requests[-1]["params"] == {"amount": 50} and got == [(50, (), {})]
    pay(50, note="x")
    assert g.requests[-1]["params"] == {"amount": 50, "kw": {"note": "x"}} and got[-1] == (50, (), {"note": "x"})
    with pytest.raises(PoSBlocked) as e:
        pay(50, 1, 2)
    assert e.value.decision.reasons == ("PARAMS_LIST_UNSUPPORTED_BY_ENGINE",) and len(got) == 2 and len(g.requests) == 2


# ---------------- consent consumption vs execution ----------------
def test_execution_states_recorded_no_retry(gate, tmp_path):
    g = gate()
    rec = tmp_path / "r.jsonl"
    gc = GateClient("http://127.0.0.1:9", receipts=str(rec))
    calls = []

    @pos_guard(gc, "pay")
    def ok(a):
        calls.append(a)

    @pos_guard(gc, "pay")
    def boom(a):
        calls.append(a)
        raise RuntimeError("synthetic")
    ok(1)
    with pytest.raises(RuntimeError):
        boom(2)
    ev = [json.loads(x) for x in rec.read_text().splitlines() if "client-event" in x]
    assert [e["state"] for e in ev] == ["authorized", "executed", "confirmed", "authorized", "executed", "failed"]
    assert len(g.requests) == 2 and calls == [1, 2]   # boom ran once, never retried
    assert ev[-1]["detail"] == "RuntimeError"


# ---------------- mask forbidden for critical ----------------
def test_mask_forbidden_for_critical(gate):
    g = gate()
    with pytest.raises(ValueError):
        GateClient("http://127.0.0.1:9", redaction="mask", action_specs={"pay": _spec(types={"password": str}, critical=True)})
    gc = GateClient("http://127.0.0.1:9", action_specs={"pay": _spec(types={"password": str}, critical=True)})
    gc.redaction = "mask"
    d = gc.decide("pay", {"password": "synthetic-A"})
    assert d.reasons == ("PARAMS_MASK_FORBIDDEN_CRITICAL",) and g.requests == []


# ---------------- H03-R: functools.partial ----------------
def test_partial_refused_every_call(gate):
    g = gate()
    gc = GateClient("http://127.0.0.1:9")
    ran = []
    with pytest.warns(RuntimeWarning):
        f = pos_guard(gc, "pay")(functools.partial(lambda target, amount: ran.append(target), {"label": "A"}))
    with pytest.raises(PoSBlocked) as e:
        f(50)
    assert e.value.decision.reasons == ("PARAMS_PARTIAL_NOT_SUPPORTED",) and ran == [] and g.requests == []


# ---------------- H03-R: MCP _meta vs _mcp_meta, version, evidence ----------------
def _call(params, ver="2.0", i=1):
    m = {"id": i, "method": "tools/call", "params": params}
    if ver is not None:
        m["jsonrpc"] = ver
    return json.dumps(m)


def test_mcp_meta_key_reserved_without_meta(gate):
    g = gate()
    fwd, loc = Proxy(GateClient("http://127.0.0.1:9")).handle(_call({"name": "t", "arguments": {"_mcp_meta": {"trace": "s"}}}))
    assert fwd is None and loc[0]["error"]["code"] == -32602 and g.requests == []
    fwd, _ = Proxy(GateClient("http://127.0.0.1:9")).handle(_call({"name": "t", "arguments": {}, "_meta": {"trace": "s"}}))
    assert fwd is not None and g.requests[-1]["params"] == {"_mcp_meta": {"trace": "s"}}


@pytest.mark.parametrize("ver", ["1.0", None, 2.0, "2.0 "])
def test_mcp_bad_version_rejected_even_if_gate_allows(gate, ver):
    g = gate("ACT_NOW")
    fwd, loc = Proxy(GateClient("http://127.0.0.1:9")).handle(_call({"name": "t", "arguments": {}}, ver=ver, i=7))
    assert fwd is None and loc[0]["error"]["code"] == -32600 and loc[0]["id"] == 7 and g.requests == []


def test_mcp_no_evidence_unless_caller_supplies_it(gate):
    g = gate()
    Proxy(GateClient("http://127.0.0.1:9")).handle(_call({"name": "t", "arguments": {}}))
    assert g.requests[-1]["evidence"] == []
    ev = [C.evidence_item("synthetic ticket", origin="operator", received_at="2026-11-30T20:00:00+00:00")]
    Proxy(GateClient("http://127.0.0.1:9"), evidence=ev).handle(_call({"name": "t", "arguments": {}}))
    sent = g.requests[-1]["evidence"]
    assert sent[0]["label"] == "caller-supplied" and sent[0]["content_hash"] == ev[0]["content_hash"]
    assert "label" not in ev[0]     # caller's list not mutated
    n = len(g.requests)
    fwd, loc = Proxy(GateClient("http://127.0.0.1:9"), evidence=lambda n_, a: ["notadict"]).handle(_call({"name": "t", "arguments": {}}))
    assert fwd is None and loc[0]["error"]["code"] == -32602 and len(g.requests) == n


# ---------------- reserved keys ----------------
@pytest.mark.parametrize("p", [{"signature": "x"}, {"a": {"record_hash": 1}}, {"a": [{"cosignatures": []}]}])
def test_reserved_keys_refused_any_depth(gate, p):
    g = gate()
    ran = []
    d = GateClient("http://127.0.0.1:9").decide("t", p)
    assert d.reasons == ("PARAMS_RESERVED_KEY",) and g.requests == [] and ran == []


def test_reserved_keys_exact_names_only(gate):
    gate()
    assert GateClient("http://127.0.0.1:9").decide("t", {"Signature": 1, "signature_x": 2}).allowed


# ---------------- helpers / docs ----------------
def test_evidence_item_complete():
    e = C.evidence_item("x")
    assert set(e) == {"content_hash", "origin", "received_at"} and e["origin"] == "operator"
    assert re.fullmatch(r"sha256:[0-9a-f]{64}", e["content_hash"]) and e["received_at"].endswith("+00:00")


def test_testgate_no_grant_is_reject():
    src = (Path(pos_connect.__file__).parent / "testgate.py").read_text()
    assert '"REJECT", ["PERMISSION:NO_GRANT"]' in src and '"WAIT", ["NO_GRANT"]' not in src


def test_readme_compat_claims():
    if not (ROOT / "README.md").exists():
        pytest.skip("source tree only")
    r = (ROOT / "README.md").read_text()
    assert "tested against engine 1.1.2 r2 through a local test harness, not a production interface" in r
    assert "native HTTP" not in r.replace("no native HTTP", "")
    assert "grants must cover every argument" in r.lower()
    assert pos_connect.__version__ == "0.1.8"
