# PoS Connect example: LangChain adapter. Install: pip install "pos-connect[langchain]"
# Without POS_GATE_URL it runs against the built-in demo gate (demo gate, not Proof-of-Silence):
# nothing is signed or proven. Real proof needs a Proof-of-Silence gate (neonai.shop):
#   POS_GATE_URL=https://your-gate.example python <this file>
import sys

try:
    from langchain_core.tools import tool
except ImportError:
    sys.exit('This example needs the optional extra: pip install "pos-connect[langchain]"')

from pos_connect.adapters.langchain import guard_tools
from pos_connect.demo import example_client

try:
    client, demo = example_client("sales-agent", approve=[("send_email", {"to": "ada@example.com"})])
except ValueError as exc:  # 0.1.9: bad/empty POS_GATE_URL -> short refusal, no traceback (still refuses)
    sys.exit(f"PoS Connect example refused (fail-closed, nothing executed): {exc}")

@tool
def send_email(to: str) -> str:
    """Send an email."""
    return f"sent to {to}"

guarded = guard_tools([send_email], client)
print(guarded[0].invoke({"to": "ada@example.com"}))
if demo:
    demo.close()
