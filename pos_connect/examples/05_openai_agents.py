# PoS Connect example: OpenAI Agents SDK adapter. Install: pip install "pos-connect[openai-agents]"
# Without POS_GATE_URL it runs against the built-in demo gate (demo gate, not Proof-of-Silence):
# nothing is signed or proven. Real proof needs a Proof-of-Silence gate (neonai.shop):
#   POS_GATE_URL=https://your-gate.example python <this file>
# The SDK normally calls on_invoke_tool itself with a ToolContext; here we call it directly,
# so we build that ToolContext (passing None fails inside the SDK, not in PoS Connect).
import asyncio
import json

import sys

try:
    from agents import function_tool
    from agents.tool_context import ToolContext
except ImportError:
    sys.exit('This example needs the optional extra: pip install "pos-connect[openai-agents]"')

from pos_connect.adapters.openai_agents import guard_tool
from pos_connect.demo import example_client

try:
    client, demo = example_client("sales-agent", approve=[("send_email", {"to": "ada@example.com"})])
except ValueError as exc:  # 0.1.9: bad/empty POS_GATE_URL -> short refusal, no traceback (still refuses)
    sys.exit(f"PoS Connect example refused (fail-closed, nothing executed): {exc}")

@function_tool
def send_email(to: str) -> str:
    """Send an email."""
    return f"sent to {to}"

async def main():
    tool = guard_tool(send_email, client)
    args = json.dumps({"to": "ada@example.com"})
    ctx = ToolContext(context=None, tool_name=tool.name, tool_call_id="call-1", tool_arguments=args)
    print(await tool.on_invoke_tool(ctx, args))

asyncio.run(main())
if demo:
    demo.close()
