# Needs a paid Proof-of-Silence gate from neonai.shop for real proof.
# This plugin alone is not a PoS gate and signs nothing.
# Example: CrewAI adapter. Install: pip install "pos-connect[crewai]"
import os
import sys

from crewai.tools import tool

from pos_connect import GateClient
from pos_connect.adapters.crewai import guard_tool

url = os.environ.get("POS_GATE_URL")
if not url:
    sys.exit("Set POS_GATE_URL to your paid Proof-of-Silence gate (neonai.shop).")

client = GateClient(url, agent="sales-agent")

@tool("send_email")
def send_email(to: str) -> str:
    """Send an email."""
    return f"sent to {to}"

print(guard_tool(send_email, client).run(to="ada@example.com"))
