# PoS Connect example: call GateClient directly and see FAIL-CLOSED.
# Without POS_GATE_URL this deliberately uses an unreachable local port (127.0.0.1:1, not a gate)
# to show that an unreachable gate blocks the action. Expected: verdict REJECT, local True.
# To see an allowed decision locally run: pos-connect-demo   (demo gate, not Proof-of-Silence)
import os
import sys

from pos_connect import GateClient, PoSBlocked

url = os.environ.get("POS_GATE_URL", "http://127.0.0.1:1")
try:
    client = GateClient(url, agent="sales-agent", timeout=2)
except ValueError as exc:  # 0.1.9: bad/empty POS_GATE_URL -> short refusal, no traceback (still refuses)
    sys.exit(f"PoS Connect example refused (fail-closed, nothing executed): {exc}")

decision = client.decide("send_email", {"to": "ada@example.com"})
print("verdict:", decision.verdict, "allowed:", decision.allowed, "local:", decision.local)

try:
    client.require("send_email", {"to": "ada@example.com"})
    print("gate allowed the action")
except PoSBlocked as exc:
    print("blocked (fail-closed, expected without a gate):", exc)
