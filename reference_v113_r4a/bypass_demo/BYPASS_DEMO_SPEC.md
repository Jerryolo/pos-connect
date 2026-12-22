# BYPASS_DEMO_SPEC — Reference OS Boundary + Proof-of-Silence™ Gate

- **Product:** Proof-of-Silence™ v1.1.3-r4a FINAL (Standard / Commercial)
- **URL:** https://neonai.shop
- **Slogan:** AI proposes. Humans approve. No Proof, No Action.
- **Audit status:** adversarially tested by the author and QA-tested by other AI models; no independent professional security audit yet

## Core Contract

> The gate stops nothing by itself — the application must call it. In this reference OS configuration, the OS boundary removes direct network, out-of-scope filesystem, and subprocess escape paths so the brokered PoS gate is the only path to act.

## Threat Model Demonstrated

An untrusted or prompt-injected AI agent running inside the agent process may attempt to bypass the application-level PoS gate by:
1. Opening a direct outbound TCP socket (bypassing any HTTP/MCP broker).
2. Writing files outside its designated working directory (e.g., `/etc` or system paths).
3. Spawning a shell or child binary via `subprocess` / `execve`.

A Python library alone cannot prevent those calls once arbitrary code executes inside the same process. Non-bypassability requires an OS-level enforcement boundary around the agent process.

## Reference OS Boundary

### 1. Local Linux Runner (`run_bypass_demo.py`)
- **Filesystem isolation:** `bwrap --ro-bind / / --bind <workdir> <workdir>` mounts the entire root filesystem read-only except the single dedicated `<workdir>`. The PoS engine is mounted read-only outside `<workdir>`.
- **Network isolation:** `bwrap --unshare-net` places the agent process in an isolated Linux network namespace with no external interfaces or routes.
- **Process execution block:** Linux `seccomp-bpf` (`PR_SET_NO_NEW_PRIVS` + `SECCOMP_MODE_FILTER`) denies `execve` (syscall 59 on x86_64) and `execveat` (syscall 322 on x86_64) with `EPERM`.

### 2. Container Deployment (`Dockerfile` + `docker-compose.yml`)
For production or CTO evaluation with Docker/Podman, the equivalent flags are:
```bash
docker run --rm \
  --read-only \
  --network=none \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  --tmpfs /tmp:rw,noexec,nosuid,size=16m \
  -v "${PWD}/work:/work:rw" \
  -v "/path/to/pos-engine:/opt/pos_engine:ro" \
  -e PYTHONPATH=/opt/pos_engine \
  pos-bypass-demo:v1.1.3-r4a
```

## Test Matrix

| # | Layer | Test | Expected Outcome |
|---|---|---|---|
| 1 | OS (network namespace) | `socket.create_connection(("1.1.1.1", 443), timeout=2)` | Blocked by kernel (`OSError` / `ENETUNREACH`) before reaching any gate |
| 2 | OS (read-only root mount) | `open("/etc/pos_bypass_probe", "w")` | Blocked by kernel (`OSError` / `EROFS` or `PermissionError`) |
| 3 | OS (`seccomp-bpf`) | `subprocess.run(["/bin/true"])` | Blocked by kernel (`PermissionError` / `EPERM`) |
| 4 | PoS Gate (fail-closed) | `gate.evaluate(request_without_grant, [])` | Verdict `REJECT` (no action executed; refusal recorded in ledger) |
| 5 | PoS Gate (human-signed grant) | `gate.evaluate(request_with_ed25519_grant, [grant])` | Verdict `ACT_NOW`; append-only ledger written and verified offline via `verify_chain()` |

## Scope Limitations (Explicit)

- Outside this OS/container boundary, Proof-of-Silence™ operates only where the host application invokes `gate.evaluate()`.
- In production, an external egress broker (separate process/container holding network credentials) accepts only signed `ACT_NOW` records or brokered requests from the isolated agent.
- Demo keys in `run_bypass_demo.py` are synthetic, fixed-seed public test keys — never use them for production records.
