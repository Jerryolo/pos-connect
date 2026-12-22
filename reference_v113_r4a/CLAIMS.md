# Proof-of-Silence™ v1.1.3-r4a FINAL — CLAIMS

Audit status: adversarially tested by the author and QA-tested by other AI models; no independent professional security audit yet

Link: https://neonai.shop

## What Proof-of-Silence™ v1.1.3-r4a DOES

| Area | Behaviour |
|---|---|
| Action gate | Returns one of four verdicts before a critical action: `ACT_NOW`, `WAIT`, `SILENCE`, `REJECT`. |
| Human authorization | Accepts a grant signed by a human key (Ed25519), bounded by action, command origin and amount. |
| Amount limit | The amount in a grant is a per-call cap (not a running total). |
| Evidence | Records decisions in a SHA-256 hash-chained journal that can be verified offline. |
| Fail-closed | Missing or invalid proof leads to a non-ACT_NOW verdict (No Proof, No Action). |
| Regulation | Supports key EU AI Act requirements (human oversight, record-keeping) as a technical building block. |
| Client plugin | `pos-connect` (Apache-2.0, open source, PyPI 0.1.9) connects agents and MCP tool calls to a locally installed gate. |
| Licences | Lite (free), Standard (own use), Commercial (embedding in customer products); one-time payment. |

## What it DOES NOT DO

| Area | Limitation |
|---|---|
| Enforcement | The gate stops nothing by itself — the application must call it. |
| OS safety | Provides no OS-level safety property. Non-bypassability needs an OS / container / egress boundary in the deployment. |
| Audit | No independent professional security audit yet. Tests by the author's own AI tools are not independent tests. |
| Legal status | Not a formal legal approval or conformity assessment; supports key EU AI Act requirements only as a technical building block. |
| Delivery | No hosted version. Runs locally under the customer's control. |
| Languages | The PoS engine is Python only; there is no port in another language. |
| Source | The PoS engine stays private; only `pos-connect` is open source. |
| Other libraries | Qualia Suite is a separate, lighter library with different rules; it is not Proof-of-Silence™ and not part of this release. |
