# MCP_GATE_QUICKSTART — Gating MCP Tool Calls with Proof-of-Silence™

- **Engine:** Proof-of-Silence™ v1.1.3-r4a FINAL (https://neonai.shop)
- **Open-source MCP Client / Proxy:** \`pos-connect 0.1.9\` (Apache-2.0, \`pip install pos-connect==0.1.9\`)
- **Slogan:** AI proposes. Humans approve. No Proof, No Action.
- **Audit status:** adversarially tested by the author and QA-tested by other AI models; no independent professional security audit yet

> **Important:** The gate stops nothing by itself — the MCP proxy or host application must invoke the gate before every tool call.

## 1. Verdict Mapping (Fail-Closed)

| PoS Verdict | MCP Proxy / Wrapper Behaviour | Tool Executed? | Ledger Record |
|---|---|---|---|
| \`ACT_NOW\` | Forward \`tools/call\` to MCP server and return result | **Yes** | Signed \`ACT_NOW\` record with \`proposal_hash\` and grant reference |
| \`WAIT\` | Hold in human-review queue; return \`isError: true\` to client | **No** | Signed \`WAIT\` record |
| \`SILENCE\` | Fail-closed; return \`isError: true\` to client | **No** | Signed \`SILENCE\` record |
| \`REJECT\` | Refuse call; return \`isError: true\` to client | **No** | Signed \`REJECT\` record |

## 2. Option A — Zero-Code Stdio Proxy (\`pos-connect 0.1.9\`)

Place \`pos-connect\` in front of any stdio MCP server:

\`\`\`bash
pip install pos-connect==0.1.9
export POS_GATE_TOKEN="your-gate-token"
pos-connect --gate "https://your-gate.example" --agent desktop-agent -- npx your-mcp-server
\`\`\`

MCP client configuration (e.g. Claude Desktop / Cursor):

\`\`\`json
{
  "mcpServers": {
    "gated-tools": {
      "command": "pos-connect",
      "args": [
        "--gate", "https://your-gate.example",
        "--agent", "desktop-agent",
        "--", "npx", "your-mcp-server"
      ]
    }
  }
}
\`\`\`

\`pos-connect 0.1.9\` enforces strict JSON parsing (rejects duplicate keys and \`NaN\`/\`Infinity\`), forwards only \`ACT_NOW\` responses in normalised form, and checks numeric \`grant_limits\` (\`GATE_GRANT_CAP_EXCEEDED\`) and echoed request fields (\`GATE_ECHO_MISMATCH\`) client-side.

## 3. Option B — Python MCP Tool Wrapper (~25 lines)

Wrap tool dispatch (\`send_email\`, \`purchase\`, \`write_file\`) directly against the local Proof-of-Silence™ gate:

\`\`\`python
import hashlib, json
from datetime import datetime, timezone
from pos import ActionRequest, Evidence

def gated_mcp_call(gate, grants, *, request_id: str, agent_id: str,
                   tool_name: str, arguments: dict, origin: str, execute_fn):
    params_digest = "sha256:" + hashlib.sha256(
        json.dumps(arguments, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    ev = Evidence(
        content_hash=params_digest,
        origin=origin,
        received_at=datetime.now(timezone.utc),
        label=f"mcp:{tool_name}",
    )
    req = ActionRequest(
        request_id=request_id, agent_id=agent_id,
        action=tool_name, params=arguments,
        origin=origin, evidence=(ev,), subject_id=f"mcp:{tool_name}",
    )
    decision = gate.evaluate(req, grants, now=datetime.now(timezone.utc))
    if decision.verdict.value != "ACT_NOW":
        return {"isError": True, "verdict": decision.verdict.value, "executed": False}
    return {"isError": False, "verdict": "ACT_NOW", "executed": True, "output": execute_fn(arguments)}
\`\`\`

## 4. Run the Included Example & Verify Offline

\`\`\`bash
python3 mcp_gate_example.py --pos-path /path/to/proof-of-silence-v1.1.3-r4a-standard --workdir .
\`\`\`

Expected flow (see \`mcp_quickstart_run.log\`):
1. \`send_email\` without a human-signed grant → \`REJECT\` (not executed).
2. \`purchase\` exceeding grant cap (\`1200 EUR > 500 EUR\`) → \`REJECT\` (not executed).
3. \`write_file\` with a valid Ed25519 human-signed grant → \`ACT_NOW\` (executed).
4. \`purchase\` within grant cap (\`120 EUR <= 500 EUR\`) with a valid grant → \`ACT_NOW\` (executed).
5. Offline ledger verification via \`verify_chain()\` → \`VERIFIED\` (5 records).
