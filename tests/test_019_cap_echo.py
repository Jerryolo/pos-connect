"""0.1.9: client-side numeric cap check and request-echo check on ACT_NOW (malicious gate, synthetic)."""
import json

import pytest

from pos_connect import GateClient, PoSBlocked, pos_guard
from pos_connect import client as C


class _Resp:
    status = 200

    def __init__(self, body):
        self.body = body

    def read(self, n=-1):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def fake_gate(monkeypatch, extra=None, raw_extra=None):
    """Answers ACT_NOW echoing request_id/params_hash; `extra` dict is merged into the answer."""
    def open_(req, timeout):
        q = json.loads(req.data)
        d = {"contract": C.CONTRACT, "request_id": q["request_id"], "params_hash": q["params_hash"],
             "record_hash": "sha256:" + "a" * 64, "verdict": "ACT_NOW"}
        if extra:
            d.update(extra)
        s = json.dumps(d)
        if raw_extra:
            s = s[:-1] + ", " + raw_extra + "}"
        return _Resp(s.encode())
    monkeypatch.setattr(C._OPENER, "open", open_)


def decide(params, action="pay"):
    return GateClient("http://127.0.0.1:9", agent="t").decide(action, params, origin="operator")


CAP = {"grant_limits": {"amount": 100}}


@pytest.mark.parametrize("amount,ok,code", [
    (150, False, "GATE_GRANT_CAP_EXCEEDED"),
    (100, True, None), (100.0, True, None), (0, True, None), (99.99, True, None),
    (100.0001, False, "GATE_GRANT_CAP_EXCEEDED"),
    (-1, False, "GATE_GRANT_CAP_EXCEEDED"),
    (10 ** 400, False, "GATE_GRANT_CAP_EXCEEDED"),
    ("150", False, "GATE_GRANT_TYPE_MISMATCH"), ("50", False, "GATE_GRANT_TYPE_MISMATCH"),
    (True, False, "GATE_GRANT_TYPE_MISMATCH"),
    ([50], False, "GATE_GRANT_TYPE_MISMATCH"), (None, False, "GATE_GRANT_TYPE_MISMATCH"),
])
def test_cap_amount(monkeypatch, amount, ok, code):
    fake_gate(monkeypatch, CAP)
    d = decide({"amount": amount, "recipient": "IE-EVIL"})
    assert d.allowed is ok
    if not ok:
        assert d.verdict == "REJECT" and d.local and d.reasons == (code,)


RAW = lambda txt: "\"amount\":" + txt


@pytest.mark.parametrize("txt", ["NaN", "Infinity", "-Infinity", "1e400"])
def test_nan_inf_amount_blocked(monkeypatch, txt):
    # non-finite numbers are refused locally before the gate is asked
    fake_gate(monkeypatch, CAP)
    d = decide({"amount": float(txt)})
    assert not d.allowed


RAW_CAP = lambda txt: '"grant_limits":{"amount":' + txt + "}"


@pytest.mark.parametrize("txt", ["NaN"])
def test_nan_cap_in_answer_blocked(monkeypatch, txt):
    fake_gate(monkeypatch, raw_extra=RAW_CAP(txt))
    assert not decide({"amount": 50}).allowed


for_bad = [-5, -0.5]


@pytest.mark.parametrize("cap", for_bad)
def test_negative_cap_fails_closed(monkeypatch, cap):
    fake_gate(monkeypatch, {"grant_limits": {"amount": cap}})
    assert not decide({"amount": -10}).allowed
    assert not decide({"amount": 0}).allowed


def test_guard_does_not_run_tool_over_cap(monkeypatch):
    fake_gate(monkeypatch, CAP)
    ran = []
    f = pos_guard(GateClient("http://127.0.0.1:9", agent="t"), "pay", origin="operator")(
        lambda amount, recipient: ran.append(1))
    with pytest.raises(PoSBlocked) as e:
        f(amount=150, recipient="IE-EVIL")
    assert e.value.decision.reasons == ("GATE_GRANT_CAP_EXCEEDED",) and ran == []
    f(amount=80, recipient="IE-EVIL")
    assert ran == [1]


@pytest.mark.parametrize("extra", [
    {"grant": {"limits": {"amount": 100}}},
    {"grant": {"amount": 100}},
])
def test_grant_object_cap(monkeypatch, extra):
    fake_gate(monkeypatch, extra)
    assert not decide({"amount": 150}).allowed
    assert decide({"amount": 50}).allowed


def test_grant_object_invalid(monkeypatch):
    fake_gate(monkeypatch, {"grant": "x"})
    assert decide({"amount": 50}).reasons == ("GATE_GRANT_LIMITS_INVALID",)


@pytest.mark.parametrize("extra", [
    {"action": "read_file"}, {"origin": "attachment"}, {"agent": "other"},
    {"amount": 50}, {"amount": "150"}, {"params": {"amount": 50, "recipient": "IE-EVIL"}},
    {"params": [150]}, {"action": None},
])
def test_echo_mismatch_rejected(monkeypatch, extra):
    fake_gate(monkeypatch, extra)
    d = decide({"amount": 150, "recipient": "IE-EVIL"})
    assert not d.allowed and d.reasons == ("GATE_ECHO_MISMATCH",)


def test_echo_match_allowed(monkeypatch):
    fake_gate(monkeypatch, {"action": "pay", "origin": "operator", "agent": "t", "amount": 150,
                            "params": {"recipient": "IE-EVIL", "amount": 150}})
    assert decide({"amount": 150, "recipient": "IE-EVIL"}).allowed


def test_no_echo_fields_unchanged(monkeypatch):
    fake_gate(monkeypatch)
    assert decide({"amount": 150}).allowed   # gate without grant_limits: same as 0.1.8


def test_replayed_answer_rejected(monkeypatch):
    def open_(req, timeout):
        q = json.loads(req.data)
        d = {"contract": C.CONTRACT, "request_id": "00000000-0000-0000-0000-000000000000",
             "params_hash": q["params_hash"], "record_hash": "sha256:" + "a" * 64,
             "verdict": "ACT_NOW", "grant_limits": {"amount": 1000}}
        return _Resp(json.dumps(d).encode())
    monkeypatch.setattr(C._OPENER, "open", open_)
    d = decide({"amount": 50})
    assert not d.allowed and d.reasons == ("GATE_REQUEST_ID_MISMATCH",)
