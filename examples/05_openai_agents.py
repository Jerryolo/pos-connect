# Needs a paid Proof-of-Silence gate from neonai.shop for real proof.
# This plugin alone is not a PoS gate and signs nothing.
# Example: OpenAI Agents SDK adapter. Install: pip install "pos-connect[openai-agents]"
import asyncio
import json
import os
import sys

from agents import function_tool

from pos_connect import GateClient
from pos_connect.adapters.openai_agents import guard_tool

url = os.environ.get("POS_GATE_URL")
if not url:
    sys.exit("Set POS_GATE_URL to your paid Proof-of-Silence gate (neonai.shop).")

client = GateClient(url, agent="sales-agent")

@function_tool
def send_email(to: str) -> str:
    """Send an email."""
    return f"sent to {to}"

async def main():
    tool = guard_tool(send_email, client)
    args = json.dumps({"to": "ada@example.com"})
    print(await tool.on_invoke_tool(None, args))

asyncio.run(main())
