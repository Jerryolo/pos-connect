# PoS Connect example: wrap a Python function with @pos_guard.
# Without POS_GATE_URL it runs against the built-in demo gate (demo gate, not Proof-of-Silence):
# nothing is signed or proven. Real proof needs a Proof-of-Silence gate (neonai.shop):
#   POS_GATE_URL=https://your-gate.example python <this file>
from pos_connect import PoSBlocked, evidence_item, pos_guard
from pos_connect.demo import example_client

ticket_text = "Customer asked for a copy of the invoice."   # stays on your machine; only its hash is sent
EMAIL = {"to": "ada@example.com", "body": "Here is your invoice."}

client, demo = example_client("sales-agent", approve=[("send_email", EMAIL)])

@pos_guard(client, "send_email", origin="operator",
           evidence=lambda p: [evidence_item(ticket_text, origin="operator")])
def send_email(to: str, body: str) -> str:
    return f"sent to {to}"

try:
    print(send_email(**EMAIL))
except PoSBlocked as exc:
    print("blocked (fail-closed):", exc)
if demo:
    demo.close()
