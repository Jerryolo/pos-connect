# Needs a paid Proof-of-Silence gate from neonai.shop for real proof.
# This plugin alone is not a PoS gate and signs nothing.
# Example: LangChain adapter. Install: pip install "pos-connect[langchain]"
import os
import sys

from langchain_core.tools import tool

from pos_connect import GateClient
from pos_connect.adapters.langchain import guard_tools

url = os.environ.get("POS_GATE_URL")
if not url:
    sys.exit("Set POS_GATE_URL to your paid Proof-of-Silence gate (neonai.shop).")

client = GateClient(url, agent="sales-agent")

@tool
def send_email(to: str) -> str:
    """Send an email."""
    return f"sent to {to}"

guarded = guard_tools([send_email], client)
print(guarded[0].invoke({"to": "ada@example.com"}))
