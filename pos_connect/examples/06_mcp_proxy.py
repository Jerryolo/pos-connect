# PoS Connect example: MCP proxy. Put this in front of any MCP server:
#   pos-connect --gate "$POS_GATE_URL" --agent desktop -- <mcp server command>
#   (pos-mcp-proxy: deprecated alias, kept in 0.1.x, planned removal in 0.2.0)
# Claude Desktop / Cursor config (token: env POS_GATE_TOKEN):
#   { "command": "pos-connect",
#     "args": ["--gate", "https://your-gate.example", "--agent", "desktop",
#              "--", "npx", "your-mcp-server"] }
# The proxy needs a gate URL. Real proof needs a Proof-of-Silence gate (neonai.shop).
import os

url = os.environ.get("POS_GATE_URL")
cmd = os.environ.get("MCP_SERVER", "npx your-mcp-server")
if not url:
    print("POS_GATE_URL is not set, so this prints the command with a placeholder.")
    print("To see one gate decision locally first, run: pos-connect-demo  (demo gate, not Proof-of-Silence)")
    url = "https://your-gate.example"
print("Run:")
print(f"  pos-connect --gate {url} --agent desktop -- {cmd}")
print("Only ACT_NOW is forwarded; anything else is answered locally as blocked.")
