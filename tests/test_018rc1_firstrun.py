"""0.1.8: first-run fixes - built-in demo gate, examples in the wheel, demo-aware messages."""
import io
import json
import os
import subprocess
import sys
import urllib.request
from importlib import resources

import pytest

from pos_connect import Decision, GateClient, PoSBlocked, blocked_message, pos_guard
from pos_connect.demo import DEMO_LABEL, DemoGate, demo_gate, example_client, run_demo

EMAIL = {"to": "ada@example.com", "body": "hi"}


def _guarded(client, sent, origin="operator"):
    @pos_guard(client, "send_email", origin=origin, evidence=lambda p: ["sha256:" + "0" * 64])
    def send_email(to, body):
        sent.append(to)
        return "ok"
    return send_email


def test_demo_shows_all_four_verdicts_and_runs_tool_once():
    buf = io.StringIO()
    lines = run_demo(out=buf)
    text = "\n".join(lines)
    assert "Verdicts shown: ACT_NOW, REJECT, SILENCE, WAIT" in text
    assert "Tool calls executed: 1 (only step 2)" in text
    assert DEMO_LABEL in text
    assert "GATE_IS_TEST_ONLY" in text


def test_demo_is_deterministic():
    a = run_demo(out=io.StringIO())
    b = run_demo(out=io.StringIO())
    assert a == b


def test_no_approval_wait_then_approved_act_now_then_replay_reject():
    sent = []
    with demo_gate() as g:
        f = _guarded(g.client(), sent)
        with pytest.raises(PoSBlocked) as e:
            f(**EMAIL)
        assert e.value.decision.verdict == "WAIT" and sent == []
        g.approve("send_email", EMAIL)
        assert f(**EMAIL) == "ok" and sent == ["ada@example.com"]
        with pytest.raises(PoSBlocked) as e:
            f(**EMAIL)
        assert e.value.decision.verdict == "REJECT" and "DEMO_APPROVAL_ALREADY_USED" in e.value.decision.reasons
        assert sent == ["ada@example.com"]


@pytest.mark.parametrize("swap", [{"to": "mallory@example.net"}, {"body": "HI"}, {"to": "ADA@example.com"}])
def test_param_swap_after_approval_is_blocked(swap):
    sent = []
    with demo_gate() as g:
        g.approve("send_email", EMAIL)
        f = _guarded(g.client(), sent)
        with pytest.raises(PoSBlocked) as e:
            f(**{**EMAIL, **swap})
        assert e.value.decision.verdict == "WAIT" and sent == []


def test_attachment_origin_rejected_even_if_approved():
    sent = []
    with demo_gate() as g:
        g.approve("send_email", EMAIL)
        f = _guarded(g.client(), sent, origin="attachment")
        with pytest.raises(PoSBlocked) as e:
            f(**EMAIL)
        assert e.value.decision.verdict == "REJECT" and sent == []
        # the approval was not consumed by the refused attachment call
        assert _guarded(g.client(), sent)(**EMAIL) == "ok"


def test_decline_is_silence():
    sent = []
    with demo_gate() as g:
        g.decline("send_email", EMAIL)
        g.approve("send_email", EMAIL)        # decline wins over approval
        with pytest.raises(PoSBlocked) as e:
            _guarded(g.client(), sent)(**EMAIL)
        assert e.value.decision.verdict == "SILENCE" and sent == []


def test_ordinary_client_refuses_demo_answers(monkeypatch):
    monkeypatch.delenv("POS_CONNECT_ALLOW_TESTGATE", raising=False)
    sent = []
    with demo_gate() as g:
        g.approve("send_email", EMAIL)
        plain = GateClient(g.url, agent="x", timeout=3)
        f = _guarded(plain, sent)
        with pytest.raises(PoSBlocked) as e:
            f(**EMAIL)
        assert e.value.decision.verdict == "REJECT" and "GATE_IS_TEST_ONLY" in e.value.decision.reasons
        assert e.value.decision.local and sent == []


def test_demo_answers_are_marked_test_only_and_local_only():
    with demo_gate() as g:
        assert g.server.server_address[0] == "127.0.0.1"
        d = g.client().decide("send_email", EMAIL, origin="operator")
        assert d.raw.get("test_only") is True and d.raw.get("demo") == DEMO_LABEL
        assert d.from_test_gate and not d.allowed


def test_demo_rejects_garbage_requests():
    with demo_gate() as g:
        req = urllib.request.Request(g.url + "/v1/gate", data=b"[1,2]", method="POST",
                                     headers={"Content-Type": "application/json"})
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(req, timeout=3)
        assert e.value.code == 400


def test_block_message_names_demo_gate_not_pos():
    with demo_gate() as g:
        d = g.client().decide("send_email", EMAIL, origin="operator")
    m = blocked_message(d)
    assert "not Proof-of-Silence" in m and not m.startswith("BLOCKED by Proof-of-Silence")
    assert "TEST/DEMO gate (not Proof-of-Silence)" in str(PoSBlocked(d))


def test_real_gate_message_unchanged():
    d = Decision("r", "send_email", "WAIT", ("X",), raw={"verdict": "WAIT"})
    assert blocked_message(d).startswith("BLOCKED by Proof-of-Silence: action 'send_email'")
    assert str(PoSBlocked(d)).startswith("Proof-of-Silence blocked 'send_email'")
    # a non-bool test_only does not switch the wording (and is rejected by the client anyway)
    d2 = Decision("r", "send_email", "WAIT", ("X",), raw={"test_only": "true"})
    assert not d2.from_test_gate


def test_example_client_uses_real_url_when_set(monkeypatch):
    monkeypatch.setenv("POS_GATE_URL", "https://gate.example.com")
    client, demo = example_client("a", approve=[("send_email", EMAIL)])
    assert demo is None and client.endpoint.startswith("https://gate.example.com")
    assert client.allow_test_gate is False or os.environ.get("POS_CONNECT_ALLOW_TESTGATE") == "1"


def test_example_client_demo_when_unset(monkeypatch, capsys):
    monkeypatch.delenv("POS_GATE_URL", raising=False)
    with pytest.warns(RuntimeWarning):
        client, demo = example_client("a", approve=[("send_email", EMAIL)])
    try:
        assert demo is not None and DEMO_LABEL in capsys.readouterr().out
        assert client.decide("send_email", EMAIL, origin="operator").verdict == "ACT_NOW"
    finally:
        demo.close()


def test_examples_are_packaged():
    names = sorted(e.name for e in resources.files("pos_connect").joinpath("examples").iterdir()
                   if e.name.endswith(".py"))
    assert names == ["01_pos_guard.py", "02_gate_client.py", "03_langchain.py", "04_crewai.py",
                     "05_openai_agents.py", "06_mcp_proxy.py", "07_testgate_local.py"]


def test_copy_examples(tmp_path):
    r = subprocess.run([sys.executable, "-m", "pos_connect.demo", "--copy-examples", str(tmp_path)],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0 and len(list(tmp_path.glob("*.py"))) == 7


def test_readme_header_matches_version():
    import pathlib, pos_connect
    root = pathlib.Path(__file__).resolve().parents[1]
    for f in ("README.md", "README.pl.md"):
        p = root / f
        if not p.exists():
            pytest.skip("source tree only")
        assert p.read_text(encoding="utf-8").splitlines()[0] == "# PoS Connect " + pos_connect.__version__


@pytest.mark.parametrize("origin", ["Attachment", " attachment", "ATTACHMENT", "email_attachment", "web", ""])
def test_demo_origin_allow_list(origin):
    sent = []
    with demo_gate() as g:
        g.approve("send_email", EMAIL)
        with pytest.raises(PoSBlocked) as e:
            _guarded(g.client(), sent, origin=origin)(**EMAIL)
        assert e.value.decision.verdict == "REJECT" and sent == []


def test_example_client_empty_url_never_falls_back(monkeypatch):
    monkeypatch.setenv("POS_GATE_URL", "")
    with pytest.raises(ValueError):
        example_client("a", approve=[("send_email", EMAIL)])


def test_example_client_no_demo_switch(monkeypatch):
    monkeypatch.delenv("POS_GATE_URL", raising=False)
    monkeypatch.setenv("POS_CONNECT_NO_DEMO", "1")
    with pytest.raises(ValueError):
        example_client("a", approve=[("send_email", EMAIL)])
