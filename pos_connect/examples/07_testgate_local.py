# LOCAL DEMO ONLY — uses pos_connect.testgate, a TEST ONLY stub, NOT a Proof-of-Silence gate.
# Run with:  POS_CONNECT_ALLOW_TESTGATE=1 python 07_testgate_local.py
# It signs nothing. Do not use it in production.
# Needs a paid Proof-of-Silence gate from neonai.shop for real proof.
"""Local loop on 127.0.0.1 against the test stub. Not a PoS gate."""
import os
import sys
import threading

from pos_connect import GateClient, PoSBlocked, pos_guard
from pos_connect.testgate import serve

if os.environ.get("POS_CONNECT_ALLOW_TESTGATE") != "1":
    sys.exit("Set POS_CONNECT_ALLOW_TESTGATE=1 to run this TEST ONLY demo.")

# Test stub, 127.0.0.1 only. NOT a Proof-of-Silence gate.
server = serve(0, {"read_file"})
threading.Thread(target=server.serve_forever, daemon=True).start()
client = GateClient(f"http://127.0.0.1:{server.server_address[1]}", agent="demo")

@pos_guard(client, "read_file")
def read_file(path: str) -> str:
    return f"contents of {path}"

print("allowed:", read_file("notes.txt"))
try:
    client.require("send_email", {"to": "ada@example.com"})
except PoSBlocked as exc:
    print("blocked (fail-closed):", exc)
server.shutdown()
