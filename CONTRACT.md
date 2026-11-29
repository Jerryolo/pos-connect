# Gate contract `pos-connect/1`

PoS Connect knows only this HTTP contract. It contains no engine logic.
Your Proof-of-Silence gate (or a thin shim in front of it) must implement it.

## Request

`POST {gate_url}/v1/gate` · `Content-Type: application/json` · `Authorization: Bearer <token>`

```json
{
  "contract": "pos-connect/1",
  "request_id": "uuid4, new for every call",
  "agent": "demo-agent",
  "action": "send_email",
  "origin": "model | operator | attachment | ...",
  "params": { "...": "tool arguments, secret-looking keys already [REDACTED], NFC-normalised" },
  "params_hash": "sha256:<hex of canonical JSON of params>",
  "evidence": [{"content_hash": "sha256:...", "origin": "customer",
                "received_at": "2026-11-27T09:00:00+00:00", "label": "ticket #4471"}],
  "context": {},
  "client_ts": 1795435560
}
```

Evidence is referenced by hash only; the content never leaves the client. `origin`,
`received_at` and `label` are optional (gate defaults: the request origin, and the time
the gate received it). The real PoS 1.1.2 gate requires at least one piece of evidence
for every action — without it the answer is `WAIT EVIDENCE_MISSING`.

Canonical JSON = sorted keys, separators `,` and `:`, UTF-8, no ASCII escaping, strings NFC.

## Response (HTTP 200)

```json
{
  "request_id": "same as request",
  "params_hash": "recomputed by the gate from params",
  "verdict": "ACT_NOW | WAIT | SILENCE | REJECT",
  "reasons": ["..."],
  "record_hash": "sha256:<hash of the signed gate record>",
  "grant_id": "optional"
}
```

With the PoS 1.1.2 gate, `params_hash` is the value stored in the signed decision record,
and `reasons` lists failed checks as `CHECK:CODE` (e.g. `PERMISSION:NO_VALID_GRANT`).

## Client rule (fail-closed)

The tool runs **only** if all are true: HTTP 200, valid JSON object ≤ 64 KB,
`request_id` echoed, `params_hash` matches, `verdict == "ACT_NOW"`, `record_hash` present.
Anything else blocks the tool. Blocks decided by the client are marked `local: true`
(not a signed gate record).

## What the client does NOT prove

The client does not verify the gate's signature (it has no key). It trusts the gate over
HTTPS + bearer token. Signed proof lives in the gate's chain and is checked with the
Proof-of-Silence offline verifier using `record_hash`.
