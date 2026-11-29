# Needs a paid Proof-of-Silence gate from neonai.shop for real proof.
# This plugin alone is not a PoS gate and signs nothing.
# Example: MCP proxy. Put this in front of any MCP server:
#   pos-mcp-proxy --gate "$POS_GATE_URL" --agent desktop -- <mcp server command>
# Claude Desktop / Cursor config (token: env POS_GATE_TOKEN):
#   { "command": "pos-mcp-proxy",
#     "args": ["--gate", "https://your-gate.example", "--agent", "desktop",
#              "--", "npx", "your-mcp-server"] }
import os
import sys

url = os.environ.get("POS_GATE_URL")
if not url:
    sys.exit("Set POS_GATE_URL to your paid Proof-of-Silence gate (neonai.shop).")

cmd = os.environ.get("MCP_SERVER", "npx your-mcp-server")
print("Run:")
print(f"  pos-mcp-proxy --gate {url} --agent desktop -- {cmd}")
print("Only ACT_NOW is forwarded; anything else is answered locally as blocked.")
