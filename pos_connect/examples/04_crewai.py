# PoS Connect example: CrewAI adapter. Install: pip install "pos-connect[crewai]"
# Without POS_GATE_URL it runs against the built-in demo gate (demo gate, not Proof-of-Silence):
# nothing is signed or proven. Real proof needs a Proof-of-Silence gate (neonai.shop):
#   POS_GATE_URL=https://your-gate.example python <this file>
import sys

try:
    from crewai.tools import tool
except ImportError:
    sys.exit('This example needs the optional extra: pip install "pos-connect[crewai]"')

from pos_connect.adapters.crewai import guard_tool
from pos_connect.demo import example_client

client, demo = example_client("sales-agent", approve=[("send_email", {"to": "ada@example.com"})])

@tool("send_email")
def send_email(to: str) -> str:
    """Send an email."""
    return f"sent to {to}"

print(guard_tool(send_email, client).run(to="ada@example.com"))
if demo:
    demo.close()
