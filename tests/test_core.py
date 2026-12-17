import asyncio
import json

import pytest

from pos_connect import GateClient, PoSBlocked, pos_guard, redact


def test_allow(client):
    d = client.decide("read_file", {"path": "a.txt"})
    assert d.allowed and d.verdict == "ACT_NOW" and d.record_hash.startswith("sha256:")


def test_wait_without_grant(client):
    d = client.decide("send_email", {"to": "x@example.com"})
    assert not d.allowed and d.verdict == "REJECT" and not d.local


def test_reject_attachment_origin(client):
    d = client.decide("read_file", {}, origin="attachment")
    assert not d.allowed and d.verdict == "REJECT"


@pytest.mark.parametrize("mode,reason", [
    ("wrong_id", "GATE_REQUEST_ID_MISMATCH"),
    ("wrong_hash", "GATE_PARAMS_HASH_MISMATCH"),
    ("no_record", "GATE_ALLOW_WITHOUT_RECORD"),
    ("weird_verdict", "GATE_VERDICT_UNKNOWN"),
    ("garbage", "GATE_RESPONSE_NOT_JSON"),
    ("http500", "GATE_HTTP_500"),
    ("huge", "GATE_RESPONSE_TOO_LARGE"),
])
def test_misbehaving_gate_fails_closed(gate_factory, mode, reason):
    c = GateClient(gate_factory(mode), timeout=3)
    d = c.decide("read_file", {"path": "a"})  # read_file would be allowed by a correct gate
    assert not d.allowed and d.local and d.reasons == (reason,)


def test_unreachable_fails_closed():
    d = GateClient("http://127.0.0.1:1", timeout=1).decide("read_file", {})
    assert not d.allowed and d.reasons == ("GATE_UNREACHABLE",)


def test_https_required_for_remote():
    with pytest.raises(ValueError):
        GateClient("http://gate.example.com")
    GateClient("https://gate.example.com")  # ok


def test_nested_secrets_redacted():
    r = redact({"to": "a", "cfg": {"api_key": "S1", "deep": [{"Password": "S2"}]}, "Auth-Token": "S3"})
    s = json.dumps(r)
    assert "S1" not in s and "S2" not in s and "S3" not in s and '"to": "a"' in s


def test_secret_never_sent(gate_factory, tmp_path):
    c = GateClient(gate_factory(), receipts=str(tmp_path / "r.jsonl"))
    c.decide("read_file", {"token": "TOPSECRET", "path": "p"})
    assert "TOPSECRET" not in (tmp_path / "r.jsonl").read_text()


def test_receipts_written(client, tmp_path):
    client.decide("read_file", {"path": "a"})
    client.decide("send_email", {})
    lines = [json.loads(x) for x in (tmp_path / "receipts.jsonl").read_text().splitlines()]
    assert [l["verdict"] for l in lines] == ["ACT_NOW", "REJECT"]


def test_require_raises(client):
    with pytest.raises(PoSBlocked):
        client.require("delete_db", {})


def test_guard_sync_blocks_and_allows(client):
    calls = []

    @pos_guard(client, "send_email")
    def send(to):
        calls.append(to)

    @pos_guard(client)
    def read_file(path):
        calls.append(path)
        return "ok"

    with pytest.raises(PoSBlocked):
        send("x@example.com")
    assert read_file("a.txt") == "ok"
    assert calls == ["a.txt"]  # blocked function never ran


def test_guard_async_and_message_mode(client):
    calls = []

    @pos_guard(client, "wire_money", on_block="message")
    async def pay(amount):
        calls.append(amount)

    out = asyncio.run(pay(100))
    assert calls == [] and out.startswith("BLOCKED by PoS Connect - answer from a TEST/DEMO gate, not Proof-of-Silence")


def test_blocked_message_strips_control_chars(gate_factory):
    from pos_connect.client import Decision, blocked_message
    m = blocked_message(Decision("r", "evil‮​tool\n", "WAIT", ("X",)))
    assert "‮" not in m and "​" not in m and "\n" not in m


def test_non_json_params_and_unicode_hash_consistency(client, gate_factory):
    # 0.1.7rc1 (H01-R R01): non-JSON types are refused by default (strict_types=True);
    # the 0.1.5 behaviour (default=str) is only available with strict_types=False.
    import datetime
    import warnings
    from pos_connect import params_hash
    name = "Cafe\u0301"  # decomposed e + combining acute -> NFC
    params = {"when": datetime.date(2026, 11, 27), "obj": object(), "name": name}
    d = client.decide("read_file", params)
    assert not d.allowed and d.local and d.reasons == ("PARAMS_TYPE_NOT_ALLOWED",)
    assert client.decide("read_file", {"name": name}).allowed  # NFC: sent == hashed
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        legacy = GateClient(gate_factory(), strict_types=False, timeout=3)
    assert legacy.decide("read_file", params).allowed  # legacy: gate echoed the same params_hash


def test_evidence_normalised():
    from pos_connect.client import _evidence_list
    from pos_connect import evidence_hash
    h = evidence_hash("ticket text")
    out = _evidence_list([h, {"content_hash": h, "origin": "customer", "label": "t", "junk": 1}, 5, {"x": 1}])
    assert out == [{"content_hash": h}, {"content_hash": h, "origin": "customer", "label": "t"}]
    assert h.startswith("sha256:") and len(h) == 71
