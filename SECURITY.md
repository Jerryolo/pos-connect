# Security Policy

## Supported versions

| Version | Supported |
|---------|-----------|
| 0.1.9   | Yes (active) |
| < 0.1.9 | No, please upgrade |

## Reporting a vulnerability

Please do not open a public issue for a security problem.

- Preferred: GitHub Private Vulnerability Reporting in this repository (Security tab -> "Report a vulnerability"), which creates a private Security Advisory.
- Alternative: email sales@neonai.shop with subject "pos-connect security".

Please include the affected version, steps to reproduce and the impact you expect. We aim to acknowledge reports within 7 days.

## Scope

In scope: the Apache-2.0 `pos-connect` client library, its framework adapters and the MCP proxy (`pos-connect` / `pos-mcp-proxy`) in this repository.

Out of scope here: the separate commercial Proof-of-Silence™ engine (https://neonai.shop). It is not part of this repository; issues with it can be reported to sales@neonai.shop.

## Security and audit status

adversarially tested by the author and QA-tested by other AI models; no independent professional security audit yet

## Threat model note

`pos-connect` is an application-level gate: it only protects actions that the application routes through it. Code running in the same process or with the same OS permissions can bypass it. For real enforcement, combine it with an OS-level boundary (for example `bwrap`, `seccomp-bpf` or a container). See [reference_v113_r4a/bypass_demo/BYPASS_DEMO_SPEC.md](reference_v113_r4a/bypass_demo/BYPASS_DEMO_SPEC.md).
