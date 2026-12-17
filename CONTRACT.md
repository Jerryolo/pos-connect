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
  "params": { "...": "tool arguments, NFC-normalised; values of secret keys replaced by [REDACTED:sha256:<hex>]" },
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

MCP proxy (since 0.1.7rc2): `params._meta` of a `tools/call` is sent inside `params` under the reserved
key `_mcp_meta`. Canonical JSON = sorted keys, separators `,` and `:`, UTF-8, no ASCII escaping, strings and keys
NFC, no NaN/Infinity. Since 0.1.6 the client sends only JSON types (strict mode); arguments it
cannot represent exactly are blocked locally and never reach the gate.

Secret values (0.1.6): keys are matched as whole segments (see README "Secrets and parameter
binding"). The value is replaced by `[REDACTED:sha256:<hex>]` where `<hex>` =
SHA-256(`"pos-connect/redacted-value/v1\0"` + canonical JSON of the value), or by
`[REDACTED:hmac-sha256:<hex>]` when the client has a local key (HMAC-SHA256, same input).
To the gate it is an ordinary string, so `params_hash` and grants bind it like any other value.
`redaction="mask"` sends the bare 0.1.5 `[REDACTED]` (value not bound).

## Response (HTTP 200)

```json
{
  "contract": "pos-connect/1 (recommended; if present it must be exactly this)",
  "request_id": "same as request",
  "params_hash": "recomputed by the gate from params",
  "verdict": "ACT_NOW | WAIT | SILENCE | REJECT",
  "reasons": ["..."],
  "record_hash": "sha256:<64 lowercase hex: hash of the signed gate record>",
  "grant_id": "optional"
}
```

With the PoS 1.1.2 gate, `params_hash` is the value stored in the signed decision record,
and `reasons` lists failed checks as `CHECK:CODE` (e.g. `PERMISSION:NO_VALID_GRANT`).

## Client rule (fail-closed)

The tool runs **only** if all are true: HTTP 200, valid JSON object ≤ 64 KB without duplicate
keys or NaN/Infinity,
`contract` absent or exactly `"pos-connect/1"` (absent is rejected too with
`strict_contract=True` / `POS_CONNECT_STRICT_CONTRACT=1`), `test_only` absent or a JSON boolean (`false`, or `true` only if the
client allows the test gate; `null`/strings/numbers are rejected), `request_id` echoed, `params_hash` matches,
`verdict == "ACT_NOW"`, `record_hash` matching exactly `^sha256:[0-9a-f]{64}$`.
Anything else blocks the tool. Blocks decided by the client are marked `local: true`
(not a signed gate record).

## Transport (0.1.6)

`https://` required except for `127.0.0.1`, `::1`, `localhost` (tests: `POS_CONNECT_ALLOW_INSECURE_HTTP=1`).
Redirects are not followed; any 3xx is a local block (`GATE_HTTP_3xx`).
0.1.7rc1: gate URL without user info, query, fragment or whitespace; environment proxies are
ignored unless `use_env_proxy=True` / `POS_CONNECT_USE_ENV_PROXY=1`.

## Verdict guidance sent to the agent (client side)

The client blocks every verdict except `ACT_NOW`. Its message to the agent differs only in guidance:
`WAIT` → retry only after the missing human approval or evidence has been supplied; `SILENCE` →
take no action, do not retry, do not escalate; `REJECT` → do not retry; local blocks (gate
unreachable, timeout, invalid answer) → do not retry automatically, wait for a human.
When a gate chooses `SILENCE` is gate policy and not part of this contract.

## What the client does NOT prove

The client does not verify the gate's signature (it has no key). It trusts the gate over
HTTPS + bearer token. Signed proof lives in the gate's chain and is checked with the
Proof-of-Silence offline verifier using `record_hash`.

0.1.7rc3 (client side, optional field): an `ACT_NOW` answer MAY include `"grant_limits"` - the limits
object of the grant the gate used. If present it must be an object; the client cross-checks every
sent argument against it with strict types (number = cap, list = allowed set, else exact equality;
`bool` never equals `int`) and REJECTs on mismatch. Actions declared with `ActionSpec(exact=...)`
REQUIRE it. Engine 1.1.2 does not send it; a gate interface in front of the engine has to add it.
Argument names `signature`, `record_hash`, `cosignatures` (any depth) are refused by the client
(`PARAMS_RESERVED_KEY`). The MCP proxy requires `"jsonrpc": "2.0"` on `tools/call` and reserves
`_mcp_meta` in `arguments` always; evidence is only ever caller-supplied (label `caller-supplied`).

0.1.9 (client side): when `grant_limits` gives a number, it is a cap and the client requires the
argument to be a finite number in `0..cap` (same range as the grant semantics); otherwise `REJECT`
(`GATE_GRANT_CAP_EXCEEDED`, or `GATE_GRANT_TYPE_MISMATCH` for a non-number). A `grant` object in an
`ACT_NOW` answer is checked the same way (its `limits`, or the object itself). If an `ACT_NOW` answer
echoes `action`, `origin`, `agent`, `amount` or `params`, each must equal this request exactly,
otherwise `REJECT` (`GATE_ECHO_MISMATCH`); absent echo fields are not required.
