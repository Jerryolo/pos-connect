# Needs a paid Proof-of-Silence gate from neonai.shop for real proof.
# This plugin alone is not a PoS gate and signs nothing.
# Example: wrap a Python function with @pos_guard.
import os
import sys

from pos_connect import GateClient, PoSBlocked, evidence_hash, pos_guard

url = os.environ.get("POS_GATE_URL")
if not url:
    sys.exit("Set POS_GATE_URL to your paid Proof-of-Silence gate (neonai.shop).")

client = GateClient(url, agent="sales-agent")  # token: env POS_GATE_TOKEN
ticket_text = "Customer asked for a copy of the invoice."

@pos_guard(client, "send_email", evidence=lambda p: [evidence_hash(ticket_text)])
def send_email(to: str, body: str) -> str:
    return f"sent to {to}"

try:
    print(send_email("ada@example.com", "Here is your invoice."))
except PoSBlocked as exc:
    print("blocked (fail-closed):", exc)
