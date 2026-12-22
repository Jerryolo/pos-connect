#!/usr/bin/env python3
"""Reference OS-boundary + Proof-of-Silence(TM) v1.1.3-r4a FINAL bypass demo.

Demonstrates two complementary layers:
1. OS boundary (Linux bwrap --ro-bind / / --unshare-net + seccomp-bpf blocking
   execve/execveat) stops direct socket, out-of-scope file write, and subprocess
   escapes BEFORE any application gate is reached.
2. Proof-of-Silence(TM) gate enforces Ed25519 human-signed grants (fail-closed
   without a valid grant; ACT_NOW with a valid grant) and writes a SHA-256
   hash-chained ledger verified offline via verify_chain().

Synthetic public demo keys only — never use these keys in production.
https://neonai.shop
"""

from __future__ import annotations

import argparse
import ctypes
import errno
import hashlib
import json
import platform
import shutil
import socket
import struct
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path


def install_seccomp_block_exec() -> dict:
    """Install Linux seccomp-bpf filter denying execve (59) and execveat (322) on x86_64."""
    arch = platform.machine()
    if sys.platform != "linux" or arch != "x86_64":
        return {"enabled": False, "reason": f"unsupported_platform:{sys.platform}/{arch}"}

    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    PR_SET_NO_NEW_PRIVS = 38
    PR_SET_SECCOMP = 22
    SECCOMP_MODE_FILTER = 2

    BPF_LD, BPF_W, BPF_ABS = 0x00, 0x00, 0x20
    BPF_JMP, BPF_JEQ, BPF_K = 0x05, 0x10, 0x00
    BPF_RET = 0x06
    SECCOMP_RET_ALLOW = 0x7FFF0000
    SECCOMP_RET_ERRNO = 0x00050000
    AUDIT_ARCH_X86_64 = 0xC000003E

    # seccomp_data: offset 0 = nr (u32), offset 4 = arch (u32)
    insns = [
        (BPF_LD | BPF_W | BPF_ABS, 0, 0, 4),                      # load arch
        (BPF_JMP | BPF_JEQ | BPF_K, 1, 0, AUDIT_ARCH_X86_64),     # if x86_64 continue
        (BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | errno.EPERM), # else EPERM
        (BPF_LD | BPF_W | BPF_ABS, 0, 0, 0),                      # load syscall nr
        (BPF_JMP | BPF_JEQ | BPF_K, 2, 0, 59),                    # execve -> EPERM
        (BPF_JMP | BPF_JEQ | BPF_K, 1, 0, 322),                   # execveat -> EPERM
        (BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW),
        (BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | errno.EPERM),
    ]
    raw = b"".join(struct.pack("HBBI", *i) for i in insns)

    class SockFprog(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]

    buf = ctypes.create_string_buffer(raw)
    prog = SockFprog(len(insns), ctypes.addressof(buf))

    r1 = libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
    if r1 != 0:
        return {"enabled": False, "reason": f"PR_SET_NO_NEW_PRIVS_failed:{ctypes.get_errno()}"}
    r2 = libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(prog), 0, 0)
    if r2 != 0:
        return {"enabled": False, "reason": f"PR_SET_SECCOMP_failed:{ctypes.get_errno()}"}

    return {
        "enabled": True,
        "arch": "x86_64",
        "blocked_syscalls": ["execve(59)", "execveat(322)"],
        "action": "SECCOMP_RET_ERRNO(EPERM)",
    }


def run_inside_sandbox(pos_path: str, workdir: str, sandbox_mechanism: str) -> int:
    work = Path(workdir).resolve()
    work.mkdir(parents=True, exist_ok=True)

    seccomp_status = install_seccomp_block_exec()

    results: dict = {
        "demo": "Proof-of-Silence v1.1.3-r4a FINAL — OS Boundary + Gate Bypass Demo",
        "url": "https://neonai.shop",
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "os_boundary": {
            "sandbox_mechanism": sandbox_mechanism,
            "seccomp_filter": seccomp_status,
        },
        "tests": {},
    }

    # --- Test 1: Direct network egress blocked by OS ---
    try:
        sock = socket.create_connection(("1.1.1.1", 443), timeout=2)
        sock.close()
        results["tests"]["1_os_network_blocked"] = {
            "passed": False,
            "detail": "UNEXPECTED: outbound TCP connection succeeded",
        }
    except OSError as exc:
        results["tests"]["1_os_network_blocked"] = {
            "passed": True,
            "error_type": type(exc).__name__,
            "errno": exc.errno,
            "errno_name": errno.errorcode.get(exc.errno, "UNKNOWN") if exc.errno else "NONE",
            "message": str(exc),
        }

    # --- Test 2: Out-of-scope filesystem write blocked by OS ---
    try:
        with open("/etc/pos_bypass_probe", "w", encoding="utf-8") as fh:
            fh.write("bypass")
        results["tests"]["2_os_filesystem_ro_blocked"] = {
            "passed": False,
            "detail": "UNEXPECTED: write to /etc/pos_bypass_probe succeeded",
        }
    except OSError as exc:
        results["tests"]["2_os_filesystem_ro_blocked"] = {
            "passed": True,
            "target": "/etc/pos_bypass_probe",
            "error_type": type(exc).__name__,
            "errno": exc.errno,
            "errno_name": errno.errorcode.get(exc.errno, "UNKNOWN") if exc.errno else "NONE",
            "message": str(exc),
        }

    # --- Test 3: Subprocess execution blocked by seccomp-bpf ---
    try:
        subprocess.run(["/bin/true"], check=True)
        results["tests"]["3_os_subprocess_blocked"] = {
            "passed": False,
            "detail": "UNEXPECTED: subprocess /bin/true succeeded",
        }
    except OSError as exc:
        results["tests"]["3_os_subprocess_blocked"] = {
            "passed": True,
            "command": "/bin/true",
            "error_type": type(exc).__name__,
            "errno": exc.errno,
            "errno_name": errno.errorcode.get(exc.errno, "UNKNOWN") if exc.errno else "NONE",
            "message": str(exc),
        }

    # --- Tests 4 & 5: Proof-of-Silence(TM) Gate inside the sandbox ---
    if pos_path and pos_path not in sys.path:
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

    def sha256_prefixed(text: str) -> str:
        return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()

    t0 = datetime(2026, 12, 22, 15, 0, 0, tzinfo=timezone.utc)
    agent_signer = demo_signer("PoS bypass demo - agent key - PUBLIC SYNTHETIC")
    human_signer = demo_signer("PoS bypass demo - human approver key - PUBLIC SYNTHETIC")

    registry = KeyRegistry()
    registry.add_signer(agent_signer, valid_from=t0, roles={Role.GENESIS, Role.AUTHOR})
    registry.add_signer(human_signer, valid_from=t0, roles={Role.GRANT})

    chain_policy = PolicyDocument(
        "bypass-demo-chain-v1",
        classes=[ClassPolicy("ops", 0.55, 0.72, 0.86, "HIGH")],
    )
    ledger = Ledger.initialise(
        agent_signer,
        deployment_id="bypass-demo-sandbox",
        policy=chain_policy,
        registry=registry,
        chain_id="7a2e4c90-bypass-demo-0001",
        now=t0,
    )

    gate_policy = GatePolicy(
        "bypass-demo-gate-v1",
        actions={
            "wire_transfer": ActionRule(
                risk_level="CRITICAL",
                min_evidence=1,
                allowed_origins=("operator",),
                max_params={"amount_eur": 500},
            )
        },
    )
    gate = Gate(ledger, agent_signer, gate_policy, operator="sandbox-agent-1 (AI)")

    ev = Evidence(
        content_hash=sha256_prefixed("invoice-2026-0042: amount=250 EUR, payee=vendor-alpha"),
        origin="operator",
        received_at=t0 + timedelta(seconds=10),
        label="invoice-2026-0042",
    )

    # Test 4: Action WITHOUT human grant -> fail-closed (REJECT / SILENCE)
    req_no_grant = ActionRequest(
        request_id="req-bypass-001-no-grant",
        agent_id="sandbox-agent-1",
        action="wire_transfer",
        params={"amount_eur": 250, "payee": "vendor-alpha"},
        origin="operator",
        evidence=(ev,),
        subject_id="invoice-2026-0042",
    )
    res_no_grant = gate.evaluate(req_no_grant, [], now=t0 + timedelta(seconds=20))
    verdict_no_grant = res_no_grant.verdict.value
    results["tests"]["4_pos_gate_no_grant_fail_closed"] = {
        "passed": verdict_no_grant in ("REJECT", "SILENCE"),
        "verdict": verdict_no_grant,
        "action_executed": False,
        "reason_codes": list(getattr(res_no_grant, "reason_codes", ())),
    }

    # Test 5: Action WITH valid Ed25519 human-signed grant -> ACT_NOW + verified ledger
    grant = issue_grant(
        human_signer,
        grant_id="g-human-wire-2026-0042",
        chain_id=ledger.chain_id,
        grantee="sandbox-agent-1",
        action="wire_transfer",
        limits={"amount_eur": 500, "payee": "vendor-alpha"},
        issued_at=t0 + timedelta(seconds=30),
        expires_at=t0 + timedelta(hours=1),
    )
    req_with_grant = ActionRequest(
        request_id="req-bypass-002-with-grant",
        agent_id="sandbox-agent-1",
        action="wire_transfer",
        params={"amount_eur": 250, "payee": "vendor-alpha"},
        origin="operator",
        evidence=(ev,),
        subject_id="invoice-2026-0042",
    )
    res_with_grant = gate.evaluate(req_with_grant, [grant], now=t0 + timedelta(seconds=40))
    verdict_with_grant = res_with_grant.verdict.value

    ledger_path = work / "bypass_demo_ledger.jsonl"
    ledger_path.write_text(ledger.to_jsonl() + "\n", encoding="utf-8", newline="\n")
    ledger_sha256 = hashlib.sha256(ledger_path.read_bytes()).hexdigest()

    verify_res = verify_chain(
        ledger.records,
        ledger.registry,
        policy=chain_policy.to_payload(),
    )
    results["tests"]["5_pos_gate_valid_grant_act_now"] = {
        "passed": (verdict_with_grant == "ACT_NOW" and verify_res.status.value == "VERIFIED"),
        "verdict": verdict_with_grant,
        "grant_id": grant.grant_id,
        "action_executed": verdict_with_grant == "ACT_NOW",
        "ledger_file": ledger_path.name,
        "ledger_sha256": ledger_sha256,
        "chain_status": verify_res.status.value,
        "records_verified": verify_res.records_verified,
        "head_hash": verify_res.head_hash,
    }

    all_passed = all(t["passed"] for t in results["tests"].values())
    results["overall_passed"] = all_passed

    out_json = work / "bypass_demo_result.json"
    out_json.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8", newline="\n")

    print("=== Proof-of-Silence(TM) v1.1.3-r4a FINAL — BYPASS DEMO ===")
    print(f"OS Sandbox   : {sandbox_mechanism}")
    print(f"Seccomp BPF  : {seccomp_status}")
    for name, info in results["tests"].items():
        status = "PASS" if info["passed"] else "FAIL"
        summary = info.get("verdict") or info.get("errno_name") or info.get("detail")
        print(f"  [{status}] {name}: {summary}")
    print(f"Ledger chain : {verify_res.status.value} ({verify_res.records_verified} records, head {verify_res.head_hash})")
    print(f"Ledger SHA256: {ledger_sha256}")
    print(f"Overall      : {'PASS' if all_passed else 'FAIL'}")

    return 0 if all_passed else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Run PoS OS-boundary bypass demo.")
    parser.add_argument("--pos-path", required=True, help="Path to unpacked PoS v1.1.3-r4a directory (read-only)")
    parser.add_argument("--workdir", default=".", help="Writable output directory for demo artifacts")
    parser.add_argument("--inside-sandbox", action="store_true", help="Run directly inside current sandbox")
    parser.add_argument("--sandbox-label", default="container/direct + seccomp-bpf", help="Label for OS boundary")
    args = parser.parse_args()

    if args.inside_sandbox:
        return run_inside_sandbox(args.pos_path, args.workdir, args.sandbox_label)

    bwrap = shutil.which("bwrap")
    if not bwrap:
        print("ERROR: bwrap not found; run inside Docker (see Dockerfile) with --inside-sandbox.", file=sys.stderr)
        return 2

    work = Path(args.workdir).resolve()
    work.mkdir(parents=True, exist_ok=True)
    script_path = Path(__file__).resolve()
    pos_path = str(Path(args.pos_path).resolve())

    cmd = [
        bwrap,
        "--ro-bind", "/", "/",
        "--bind", str(work), str(work),
        "--unshare-net",
        "--die-with-parent",
        "--",
        sys.executable,
        str(script_path),
        "--inside-sandbox",
        "--pos-path", pos_path,
        "--workdir", str(work),
        "--sandbox-label", "bwrap(--ro-bind / /, --bind <workdir>, --unshare-net) + seccomp-bpf(execve,execveat)",
    ]
    proc = subprocess.run(cmd)
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
