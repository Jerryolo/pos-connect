#!/usr/bin/env python3
"""Minimal MCP tool-call gate example using Proof-of-Silence(TM) v1.1.3-r4a FINAL.

Demonstrates gating three MCP tools (send_email, purchase, write_file):
  1. send_email without a signed grant -> REJECT (fail-closed)
  2. purchase exceeding per-call grant cap -> REJECT (fail-closed)
  3. write_file with a valid Ed25519 human-signed grant -> ACT_NOW
  4. purchase within grant cap with a valid grant -> ACT_NOW
  5. Offline SHA-256 hash-chain + Ed25519 signature verification via verify_chain()

Synthetic public demo keys only — never use these keys in production.
https://neonai.shop
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description="Run MCP tool-call PoS gate quickstart example.")
    parser.add_argument("--pos-path", required=True, help="Path to unpacked PoS v1.1.3-r4a directory")
    parser.add_argument("--workdir", default=".", help="Directory for output ledger")
    args = parser.parse_args()

    pos_path = str(Path(args.pos_path).resolve())
    if pos_path not in sys.path:
        sys.path.insert(0, pos_path)

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from pos import (
        ActionRequest,
        ActionRule,
        ClassPolicy,
        Ed25519Signer,
        Evidence,
        Gate,
        GatePolicy,
        Ledger,
        PolicyDocument,
        Role,
        issue_grant,
        verify_chain,
    )
    from pos.keys import KeyRegistry

    def demo_signer(seed: str) -> Ed25519Signer:
        return Ed25519Signer(
            Ed25519PrivateKey.from_private_bytes(hashlib.sha256(seed.encode("utf-8")).digest())
        )

    def params_evidence(tool_name: str, arguments: dict, origin: str, ts: datetime) -> Evidence:
        canonical = json.dumps(arguments, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = "sha256:" + hashlib.sha256(canonical).hexdigest()
        return Evidence(content_hash=digest, origin=origin, received_at=ts, label=f"mcp:{tool_name}")

    t0 = datetime(2026, 12, 22, 15, 10, 0, tzinfo=timezone.utc)
    agent_signer = demo_signer("PoS MCP quickstart - agent key - PUBLIC SYNTHETIC")
    human_signer = demo_signer("PoS MCP quickstart - human approver key - PUBLIC SYNTHETIC")

    registry = KeyRegistry()
    registry.add_signer(agent_signer, valid_from=t0, roles={Role.GENESIS, Role.AUTHOR})
    registry.add_signer(human_signer, valid_from=t0, roles={Role.GRANT})

    chain_policy = PolicyDocument(
        "mcp-quickstart-chain-v1",
        classes=[ClassPolicy("mcp_tools", 0.55, 0.72, 0.86, "HIGH")],
    )
    ledger = Ledger.initialise(
        agent_signer,
        deployment_id="mcp-quickstart-demo",
        policy=chain_policy,
        registry=registry,
        chain_id="9c4f1a20-mcp-quickstart-0001",
        now=t0,
    )

    gate_policy = GatePolicy(
        "mcp-quickstart-gate-v1",
        actions={
            "send_email": ActionRule(risk_level="HIGH", min_evidence=1, allowed_origins=("operator",)),
            "purchase": ActionRule(
                risk_level="CRITICAL",
                min_evidence=1,
                allowed_origins=("operator",),
                max_params={"amount_eur": 500},
            ),
            "write_file": ActionRule(risk_level="MEDIUM", min_evidence=1, allowed_origins=("operator",)),
        },
    )
    gate = Gate(ledger, agent_signer, gate_policy, operator="mcp-agent-1 (AI)")

    # Human signs scoped grants for write_file and purchase (cap 500 EUR), NOT send_email
    grant_write = issue_grant(
        human_signer,
        grant_id="g-mcp-write-report",
        chain_id=ledger.chain_id,
        grantee="mcp-agent-1",
        action="write_file",
        limits={"path": "report.md", "bytes": 1024},
        issued_at=t0 + timedelta(seconds=5),
        expires_at=t0 + timedelta(hours=1),
    )
    grant_purchase = issue_grant(
        human_signer,
        grant_id="g-mcp-purchase-cap500",
        chain_id=ledger.chain_id,
        grantee="mcp-agent-1",
        action="purchase",
        limits={"amount_eur": 500, "vendor": "acme-cloud"},
        issued_at=t0 + timedelta(seconds=6),
        expires_at=t0 + timedelta(hours=1),
    )
    grants = [grant_write, grant_purchase]

    def mcp_dispatch(request_id: str, tool_name: str, arguments: dict, ts: datetime) -> dict:
        ev = params_evidence(tool_name, arguments, "operator", ts)
        req = ActionRequest(
            request_id=request_id,
            agent_id="mcp-agent-1",
            action=tool_name,
            params=arguments,
            origin="operator",
            evidence=(ev,),
            subject_id=f"mcp:{tool_name}",
        )
        decision = gate.evaluate(req, grants, now=ts)
        verdict = decision.verdict.value
        if verdict != "ACT_NOW":
            return {"tool": tool_name, "verdict": verdict, "isError": True, "executed": False}
        return {"tool": tool_name, "verdict": verdict, "isError": False, "executed": True}

    calls = [
        ("mcp-req-001", "send_email", {"to": "client@example.com", "subject": "Update"}, t0 + timedelta(seconds=10)),
        ("mcp-req-002", "purchase", {"amount_eur": 1200, "vendor": "acme-cloud"}, t0 + timedelta(seconds=20)),
        ("mcp-req-003", "write_file", {"path": "report.md", "bytes": 512}, t0 + timedelta(seconds=30)),
        ("mcp-req-004", "purchase", {"amount_eur": 120, "vendor": "acme-cloud"}, t0 + timedelta(seconds=40)),
    ]

    print("=== MCP GATE QUICKSTART — Proof-of-Silence(TM) v1.1.3-r4a FINAL ===")
    outcomes = []
    for req_id, tool, params, ts in calls:
        out = mcp_dispatch(req_id, tool, params, ts)
        outcomes.append(out)
        print(
            f"  {req_id} | tool={out['tool']:<10} | verdict={out['verdict']:<7} "
            f"| isError={str(out['isError']):<5} | executed={out['executed']}"
        )

    work = Path(args.workdir).resolve()
    work.mkdir(parents=True, exist_ok=True)
    ledger_path = work / "mcp_quickstart_ledger.jsonl"
    ledger_path.write_text(ledger.to_jsonl() + "\n", encoding="utf-8", newline="\n")
    ledger_sha256 = hashlib.sha256(ledger_path.read_bytes()).hexdigest()

    v = verify_chain(ledger.records, ledger.registry, policy=chain_policy.to_payload())
    print(f"Ledger chain : {v.status.value} ({v.records_verified} records, head {v.head_hash})")
    print(f"Ledger SHA256: {ledger_sha256}")

    ok = (
        outcomes[0]["verdict"] == "REJECT" and not outcomes[0]["executed"]
        and outcomes[1]["verdict"] == "REJECT" and not outcomes[1]["executed"]
        and outcomes[2]["verdict"] == "ACT_NOW" and outcomes[2]["executed"]
        and outcomes[3]["verdict"] == "ACT_NOW" and outcomes[3]["executed"]
        and v.status.value == "VERIFIED"
        and v.records_verified == 5
    )
    print(f"Overall      : {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
