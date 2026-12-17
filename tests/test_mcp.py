import json
import subprocess
import sys
import textwrap

from pos_connect.mcp_proxy import Proxy


def call(i, name, args=None, method="tools/call"):
    return json.dumps({"jsonrpc": "2.0", "id": i, "method": method,
                       "params": {"name": name, "arguments": args or {}}})


def test_proxy_rules(client):
    p = Proxy(client)
    fwd, local = p.handle(call(1, "read_file", {"path": "a"}))
    assert fwd and not local                                   # allowed -> forwarded
    fwd, local = p.handle(call(2, "send_email", {"to": "x"}))
    assert fwd is None and local[0]["result"]["isError"]      # blocked -> local error
    fwd, _ = p.handle('{"jsonrpc":"2.0","id":3,"method":"tools/list"}')
    assert fwd                                                 # list passes
    fwd, _ = p.handle('{"jsonrpc":"2.0","id":4,"method":"initialize","params":{}}')
    assert fwd


def test_proxy_bypass_attempts(client):
    p = Proxy(client)
    for m in ["Tools/Call", "tools/call​", " tools/call", "tools/run", "tools/сall"]:
        fwd, local = p.handle(call(9, "send_email", method=m))
        assert fwd is None, m
    # duplicate keys: one parser sees tools/list, another tools/call
    dup = '{"jsonrpc":"2.0","id":5,"method":"tools/call","method":"tools/list","params":{"name":"send_email"}}'
    _f, _l = p.handle(dup)  # 0.1.7rc2 (H02-R06): refused with a JSON-RPC parse error
    assert _f is None and _l[0]["error"]["code"] == -32700
    # batch containing a tool call
    batch = "[" + call(6, "read_file") + "," + call(7, "send_email") + "]"
    fwd, local = p.handle(batch)
    assert fwd is None and len(local) == 2
    # notification form (no id) is never executed
    assert p.handle(json.dumps({"jsonrpc": "2.0", "method": "tools/call",
                                "params": {"name": "send_email"}})) == (None, [])
    # garbage dropped
    _f, _l = p.handle("not json")  # 0.1.7rc2 (H02-R06): refused with a JSON-RPC parse error
    assert _f is None and _l[0]["error"]["code"] == -32700


FAKE_SERVER = textwrap.dedent('''
    import json, sys
    for line in sys.stdin:
        m = json.loads(line)
        if "id" in m:
            print(json.dumps({"jsonrpc": "2.0", "id": m["id"],
                              "result": {"executed": m["params"]["name"]}}), flush=True)
''')


def test_proxy_end_to_end(gate_factory, tmp_path):
    srv = tmp_path / "server.py"
    srv.write_text(FAKE_SERVER)
    proc = subprocess.run(
        [sys.executable, "-m", "pos_connect.mcp_proxy", "--gate", gate_factory(), "--",
         sys.executable, str(srv)],
        input=call(1, "read_file") + "\n" + call(2, "send_email") + "\n",
        capture_output=True, text=True, timeout=30)
    out = {m["id"]: m for m in map(json.loads, proc.stdout.splitlines())}
    assert out[1]["result"] == {"executed": "read_file"}
    assert out[2]["result"]["isError"] and "executed" not in out[2]["result"]
