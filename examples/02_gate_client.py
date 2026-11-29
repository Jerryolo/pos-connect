# Needs a paid Proof-of-Silence gate from neonai.shop for real proof.
# This plugin alone is not a PoS gate and signs nothing.
# Example: call GateClient directly and handle fail-closed decisions.
import os

from pos_connect import GateClient, PoSBlocked

url = os.environ.get("POS_GATE_URL", "http://127.0.0.1:1")
# If POS_GATE_URL is unset, this uses an unreachable local port to show fail-closed.
# That port is not a Proof-of-Silence gate.
client = GateClient(url, agent="sales-agent", timeout=2)

decision = client.decide("send_email", {"to": "ada@example.com"})
print("verdict:", decision.verdict, "allowed:", decision.allowed, "local:", decision.local)

try:
    client.require("send_email", {"to": "ada@example.com"})
    print("gate allowed the action")
except PoSBlocked as exc:
    print("blocked (fail-closed):", exc)
