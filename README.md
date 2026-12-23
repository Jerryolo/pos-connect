# PoS Connect 0.1.9

<!-- mcp-name: io.github.Jerryolo/pos-connect -->

**PoS Connect is the client plugin that asks a Proof-of-Silence gate before a tool runs; the gate (a private engine) keeps a signed, hash-chained record of each decision.**
PoS means **Proof-of-Silence** (not Point of Sale). The plugin itself signs nothing and verifies no signatures; it only asks the gate and enforces the answer.
Wrap a tool (payment, email, system change) with PoS Connect and it runs only on the gate's `ACT_NOW`; every other answer, error or timeout blocks it.

> AI proposes. Humans approve. No Proof, No Action.

**Name:** the product is **PoS Connect**; the Python package and the command are **`pos-connect`**
(`pip install pos-connect`, `import pos_connect`). Author: Jerzy Skiba · [neonai.shop](https://neonai.shop).

This software was adversarially tested by the author and QA-tested by other AI models; no independent professional security audit yet.

---

## What you get

PoS Connect has one shared core; each framework adapter is a thin wrapper around it.

| Where your agent runs | How to connect |
|---|---|
| Any Python function | `@pos_guard(client, "send_email")` |
| LangChain | `pos_connect.adapters.langchain.guard_tools(tools, client)` |
| CrewAI | `pos_connect.adapters.crewai.guard_tools(tools, client)` |
| OpenAI Agents SDK | `pos_connect.adapters.openai_agents.guard_tools(tools, client)` |
| Any MCP client (Claude Desktop, Cursor, …) | `pos-connect --gate URL -- <MCP server command>` |

The plugin is the client side only. It talks to a gate over HTTP using the contract
`pos-connect/1` (see `CONTRACT.md`). **The Proof-of-Silence engine is not part of this package
and is not open source.** For signed decision records you need a Proof-of-Silence gate (see
[Get a real gate](#get-a-real-gate)). PoS Connect alone signs nothing and authorises nothing.

> **Known limitations in 0.1.9** (same as 0.1.7rc3 and 0.1.8; 0.1.9 adds a client-side numeric cap check and a request-echo check on `ACT_NOW`, but does not change the limits below)
> - **The MCP proxy never creates evidence.** A real Proof-of-Silence gate needs at least one piece
>   of evidence per action, so without `--evidence-file` MCP tool calls end in `WAIT`
>   (`EVIDENCE_MISSING`). Evidence you supply is sent labelled `caller-supplied`.
> - Engine 1.1.2 has no HTTP interface of its own (no native HTTP compatibility): PoS Connect was
>   tested against engine 1.1.2 r2 through a local test harness, not a production interface.
> - Engine 1.1.2 compares grant limits with Python equality (`True == 1`) and treats a list in a
>   grant as a set of allowed values, so a list-valued argument can never be authorised. See
>   [Integrating with engine 1.1.2](#integrating-with-engine-112) for the client-side checks.
> - `@pos_guard` binds a method receiver by its type name only, not by its state: two instances of
>   the same class look the same to the gate. Put state that matters into arguments.
> - The client does not verify gate signatures. Offline verification uses the Proof-of-Silence
>   offline verifier, which ships with the licensed engine package; without a licence you cannot
>   verify records offline.
> - Secrets inside free text (e.g. an email body) are not detected.

## What the proof is (client view)

For every guarded call the client sends the gate:

- `action` (tool name), `agent`, `origin` (who proposed it: `model`, `operator`, `attachment`, …).
  `origin` is set by you, the developer (`origin=` on `decide()`, `@pos_guard`, the adapters, or
  `--origin` on the proxy); the plugin does not detect it. If you do not set it, it is `"model"`.
- `params`: the tool arguments as canonical JSON (see [Arguments](#arguments-what-is-bound-exactly)), with secret values replaced by a hash placeholder
- `params_hash`: SHA-256 of exactly those params
- `request_id`: a fresh UUID for every call (one request, one answer)
- `evidence`: hashes of the material that justifies the action (e.g. the customer's ticket); the content stays with you
- `client_ts`: client time

On the gate side, an `ACT_NOW` is meant to be backed by an approval signed with a human
approver's key that names the action and its parameters (for example recipient and amount),
the allowed origin and an expiry. The gate answers with the verdict and a `record_hash` of its
signed decision record. How the gate checks grants is engine-internal and not described here.

The client checks, before anything runs: HTTP 200, a JSON object ≤ 64 KB, the same `request_id`,
the same `params_hash` (recomputed by the gate), a known `contract` value, a known verdict and,
on every `ACT_NOW`, a `record_hash` of exactly `sha256:` + 64 lowercase hex characters. The client does **not** verify the gate's signature (it holds
no key); verify records with the Proof-of-Silence offline verifier (part of the licensed engine
package) using `record_hash`.

## Verdicts

Only `ACT_NOW` runs the tool. The examples are illustrative; real reasons come from your gate.

| Verdict | Meaning | Example |
|---|---|---|
| `ACT_NOW` | allowed for exactly these params | pay €40 to supplier IE00SYNTH, and a human approval for that amount and recipient is in place → the payment tool runs |
| `WAIT` | not yet: a human must approve, or evidence is missing | email to a new external recipient with no approval yet → not sent; the agent is told to wait for a human |
| `SILENCE` | no action; the agent must not retry or escalate this request | see note below |
| `REJECT` | refused | "restart the production database" proposed by text inside an email attachment (`origin: attachment`) → refused |

Anything else (unknown verdict, lower-case `act_now`, a missing field) is treated as `REJECT`.

**WAIT vs SILENCE vs REJECT, from the client's side.** `WAIT`: something is missing (a human
approval or evidence); a new request can succeed once it is provided. `REJECT`: refused.
`SILENCE`: the gate recorded a decision not to act; it is final for this request, so the agent
drops it, does not retry and does not escalate. The difference: after `WAIT` a retry can succeed
once the missing approval or evidence is supplied; after `SILENCE` there is no retry.
When a gate returns `SILENCE` rather than `WAIT` or `REJECT` is gate policy and is not defined by
the `pos-connect/1` contract. What the client does is fixed: nothing runs, and the message to the
agent says "Take no action on this request: do not retry it and do not escalate it."

*Illustrative only, not a description of engine behaviour:* an agent proposes sending a routine
newsletter at 03:00, and the gate policy records a decision not to act on this request because it
is outside an allowed time window → `SILENCE`: the agent drops it, does not retry, does not escalate.

## How the gate decides (high level)

The gate compares the proposed action with what humans approved: is there a valid approval for
this action and these exact parameters, is the origin allowed, is there evidence, is the request
new. If all checks pass: `ACT_NOW` and a signed record. If something is missing: `WAIT`.
If something is wrong: `REJECT`. `SILENCE` is a recorded decision not to act (see above).
Every verdict, including a decision not to act, is recorded by the gate. Details are engine-internal.

## Arguments: what is bound exactly

By default (`strict_types=True`) the client accepts only these argument types, exact types,
no subclasses: `None`, `bool`, `int`, finite `float`, `str`, `list`, `tuple`, `dict` with `str`
keys (nesting up to 64 levels). Strings and keys are normalised to Unicode **NFC**. Before the
gate is asked, the client makes a validated copy; the gate decides on that copy and the tool
receives exactly that copy. In strict mode the tool receives the value rebuilt from the same canonical JSON that is
hashed (before secret redaction), so a `tuple` arrives as a `list` and dict keys are sorted.
Anything else blocks the call locally, without asking the gate, and the tool does not run:

| Reason | Cause |
|---|---|
| `PARAMS_TYPE_NOT_ALLOWED` | any other type: objects, `set`, `bytes`, `Decimal`, dates, `str`/`dict` subclasses, `OrderedDict`, iterators, pydantic models … |
| `PARAMS_KEY_TYPE_NOT_ALLOWED` | a dict key that is not a `str` |
| `PARAMS_KEY_COLLISION` | two keys that are equal after NFC (e.g. `é` written two ways) |
| `PARAMS_NON_FINITE_FLOAT` | `NaN`, `Infinity`, `-Infinity` |
| `PARAMS_INVALID_UNICODE` | lone surrogates or other text that is not valid UTF-8 |
| `PARAMS_TOO_DEEP` | more than 64 levels, or a self-referencing structure |

Keys that differ only under NFKC (e.g. full-width `ａmount` and `amount`) are distinct keys and
both are sent. Convert other types yourself (e.g. a date to an ISO string) before the call.

With `@pos_guard`, parameter defaults are applied before the copy (0.1.7rc2), so defaults are
validated, sent to the gate and given to the function from the same approved copy as passed
arguments (a default tuple arrives as a list). Every parameter is covered, also one named `self`
or `cls` in a plain function. Only a real receiver is passed through unchanged: an instance whose
class defines the guarded method, or a class for a guarded `classmethod` (decided by identity, not
by name). The gate sees the receiver as its type name, e.g. `"self": "instance:app.Mailer"`; the
receiver's own state is not bound. `canonical_json()`, `params_hash()` and `GateClient.decide()`
validate with the same strict rules (exact plain `dict` at the root, no key collisions) and raise
or block (`PARAMS_*`) instead of converting first.
`GateClient(strict_types=False)` restores the 0.1.5 behaviour (`default=str`; arguments of other
types are then **not** bound exactly, and an object whose `__deepcopy__` or `__str__` lies is not
detected); if an argument cannot be deep-copied the call is blocked (`PARAMS_NOT_COPYABLE`). It
warns and is not meant for production.

What this does **not** cover: what your tool does with the arguments after it starts (e.g.
reading a file or URL whose content changed), global state the tool reads, and other processes.
The binding is between the arguments the gate decided on and the arguments the tool is called with.

## Retry guidance (what the agent is told)

| Outcome | Agent-facing guidance in the `BLOCKED` message |
|---|---|
| `WAIT` | "Retry only after the missing human approval or evidence has been supplied." |
| `SILENCE` | "Take no action on this request: do not retry it and do not escalate it." |
| `REJECT` | "Do not retry this request." |
| gate unreachable / timeout / invalid answer (local block) | "The gate did not confirm this action (unreachable or invalid answer). Do not retry automatically; wait for a human." |
| arguments refused locally (`PARAMS_*`) | "The arguments cannot be checked exactly by the gate. Do not retry with the same arguments; a human must decide." |

## What happens if the gate does not respond

- The gate is down, unreachable, or slower than `timeout` (default 10 s): the client decides
  `REJECT` locally with reason `GATE_UNREACHABLE` (or `GATE_HTTP_500`, `GATE_RESPONSE_NOT_JSON`, …).
  **The tool does not run.** Local decisions are marked `local=True`; they are not gate records.
- What the agent sees: with `@pos_guard` a `PoSBlocked` exception (or, with `on_block="message"`,
  text); framework adapters return the text; the MCP proxy returns a tool result with `isError: true`:

  ```
  BLOCKED by Proof-of-Silence: action 'send_email' was NOT executed. Verdict REJECT (local (gate not confirmed)); reasons: GATE_UNREACHABLE. The gate did not confirm this action (unreachable or invalid answer). Do not retry automatically; wait for a human.
  ```

Availability trade-off: when the gate is down, guarded actions stop. This is intended.

## First run: see one decision in 1 minute (no gate needed)

```bash
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install pos-connect==0.1.9
pos-connect-demo                    # or: python -m pos_connect.demo
```

`pos-connect-demo` starts a **demo gate, not Proof-of-Silence** on 127.0.0.1 for a few seconds and
runs one agent action (`send_email`) through the real client path. It shows `WAIT` (no human
approval yet), `ACT_NOW` (approved, the tool runs once), `REJECT` for a replay, `WAIT` for a swapped
recipient, `REJECT` for an instruction from an attachment, `SILENCE` after a human "do not act",
and that an ordinary client refuses demo answers (`GATE_IS_TEST_ONLY`). The demo rules are
simplified teaching rules, not the engine's rules; nothing is signed or proven.

The examples ship inside the package. Copy them and run any of them; without `POS_GATE_URL`
they use the same demo gate and print a banner saying so:

```bash
pos-connect-demo --copy-examples ./pos_examples
python pos_examples/01_pos_guard.py
```

With a real gate set `POS_GATE_URL` (and `POS_GATE_TOKEN`): the examples then talk only to your gate.
Without any gate, the plugin itself never allows an action (fail-closed): `02_gate_client.py` shows that.

## Quick start in your own code (runs locally with the test gate)

The test gate (`pos_connect.testgate`) is a **TEST ONLY** stub, not Proof-of-Silence (see below).
It refuses to start unless you set `POS_CONNECT_ALLOW_TESTGATE=1`.

```bash
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install pos-connect==0.1.9
export POS_CONNECT_ALLOW_TESTGATE=1               # PowerShell: $env:POS_CONNECT_ALLOW_TESTGATE="1"
python quickstart.py
```

`quickstart.py`:

```python
import threading
from pos_connect import GateClient, PoSBlocked, evidence_item, pos_guard
from pos_connect.testgate import serve

gate = serve(0, allow={"read_file"})          # TEST ONLY stub on 127.0.0.1
threading.Thread(target=gate.serve_forever, daemon=True).start()
client = GateClient(f"http://127.0.0.1:{gate.server_address[1]}", agent="demo")

@pos_guard(client, "read_file")
def read_file(path: str) -> str:
    return f"contents of {path}"

invoice_text = "Invoice INV-SYNTH-1: 40 EUR to IE00SYNTH"   # stays on your machine

@pos_guard(client, "send_payment", origin="operator",
           evidence=lambda p: [evidence_item(invoice_text, origin="operator")])
def send_payment(iban: str, amount_eur: int) -> str:
    return f"paid {amount_eur} EUR to {iban}"

print("read_file:", read_file("notes.txt"))
try:
    send_payment("IE00SYNTH", 40)
except PoSBlocked as exc:
    print("send_payment blocked:", exc.decision.verdict, exc.decision.reasons)
gate.shutdown()
```

`evidence_item(content, origin="operator", received_at=None)` (import: `from pos_connect import
evidence_item`) returns one complete evidence entry `{"content_hash", "origin", "received_at"}`, as
the real engine needs: `content_hash` is `evidence_hash(content)` = `"sha256:" + SHA-256 hex` of the
content (a `str` is encoded as UTF-8 first, no other normalisation), `received_at` defaults to now
(UTC, ISO-8601). Only the hash is sent, never the content.

Expected output (plus a TEST ONLY warning on stderr):

```
read_file: contents of notes.txt
send_payment blocked: REJECT ('PERMISSION:NO_GRANT',)
```

With a real gate, replace the first three lines with
`client = GateClient("https://gate.example.com", agent="sales-agent")` (token: env `POS_GATE_TOKEN`)
and keep passing evidence as above.
The real gate needs at least one piece of evidence per action; without it the answer is `WAIT EVIDENCE_MISSING`.
No grant for a high-risk action is `REJECT` (`PERMISSION:NO_GRANT`), in the test gate and in engine 1.1.2.

## Integrating with engine 1.1.2

These client-side checks exist because of how engine 1.1.2 evaluates grants (found in the H04-R
audit and reproduced against engine 1.1.2 r2 through a local test harness). They do not change the engine.

- **Grants must cover every argument.** The gate compares every argument the client sends with the
  grant limits; an argument the grant does not mention is refused (`NO_VALID_GRANT`). An empty
  `*args` / `**kwargs` is not sent (0.1.7rc3); a non-empty one is sent as a list / object.
- **Strict types per action.** `GateClient(action_specs={"send_payment": ActionSpec(types={"amount": int,
  "to": str, "options": {"enabled": bool}})})` checks each call before the gate is asked: types by
  identity at every depth (`bool` is never `int`, `int` is never `float`), missing or unexpected keys
  refused (`PARAMS_SPEC_TYPE` / `PARAMS_SPEC_MISSING` / `PARAMS_SPEC_UNEXPECTED`). Without a spec,
  engine 1.1.2 accepts `1` where the grant says `true`.
- **Limit grant vs exact operation.** A number in a grant is a cap (`amount: 100` allows 50). For an
  exact operation use `ActionSpec(..., exact=("amount", "to"))`: the client then requires the gate
  answer to include `grant_limits` (the limits of the grant it used) and each named argument to
  equal its limit exactly; without that field the answer is `REJECT GATE_EXACT_BINDING_UNVERIFIABLE`.
  Whenever a gate sends `grant_limits`, the client also cross-checks types (`GATE_GRANT_TYPE_MISMATCH`).
  Since 0.1.9 the client also checks the size of a numeric cap itself: the argument must be a
  finite number in `0..cap`, otherwise `REJECT` (`GATE_GRANT_CAP_EXCEEDED` / `GATE_GRANT_TYPE_MISMATCH`).
  If an `ACT_NOW` echoes `action`, `origin`, `agent`, `amount` or `params`, the echo must match this
  request exactly, otherwise `REJECT` (`GATE_ECHO_MISMATCH`). A `grant` object in the answer is checked
  like `grant_limits`.
  Engine 1.1.2 itself does not send `grant_limits`; your gate interface has to add it.
- **List-valued arguments.** `engine_profile="pos-1.1.2"` (or `POS_CONNECT_ENGINE_PROFILE=pos-1.1.2`)
  refuses a top-level list argument locally with `PARAMS_LIST_UNSUPPORTED_BY_ENGINE` instead of a
  gate `REJECT`. Pass a list as one string (e.g. comma-separated) or as an object if you need it.
- **Reserved names.** Arguments named `signature`, `record_hash` or `cosignatures` (at any depth)
  are refused (`PARAMS_RESERVED_KEY`): engine 1.1.2 drops them when hashing.
- **Critical actions.** `ActionSpec(..., critical=True)` forbids `redaction="mask"` (mask gives two
  different secrets the same hash).
- **Consent vs execution.** An `ACT_NOW` consumes the grant (single-use grants are spent). With
  `receipts=` set, `@pos_guard` also writes `authorized`, `executed`, then `confirmed` or `failed`
  (unsigned client events). A failed tool is never retried by the client; a new decision is needed.
  Framework adapters write the decision receipt only.

## MCP proxy

> **Warning:** the proxy never creates evidence. With a real Proof-of-Silence gate, MCP tool calls
> end in `WAIT` unless you pass `--evidence-file evidence.json` (a JSON list of complete evidence
> entries you produced, e.g. with `evidence_item`). That evidence is sent with every `tools/call`,
> labelled `caller-supplied`; it is your statement, not something the proxy checked.
> Since 0.1.7rc3 a `tools/call` whose `jsonrpc` is not exactly `"2.0"` is refused (-32600) before
> the gate is asked, and `arguments` may never contain the reserved key `_mcp_meta`.

One command: **`pos-connect`**. It sits between any MCP client and any MCP server; every
`tools/call` goes to the gate first and only `ACT_NOW` is forwarded.

```json
{ "command": "pos-connect",
  "args": ["--gate", "https://gate.example.com", "--agent", "desktop", "--", "npx", "your-mcp-server"] }
```

`uvx pos-connect …` works the same. `pos-mcp-proxy` is a **deprecated alias** of the same
command: kept in 0.1.x, planned removal in 0.2.0 (it prints a notice to stderr).

The proxy refuses, and never forwards: duplicate JSON keys, `NaN`/`Infinity`, obfuscated tool
method names, `tools/call` notifications, any batch with a tool call, a nested array, a non-object
element or no elements, any `tools/call` whose `params` or `arguments` is not a JSON object,
a `tools/call` whose `id` is not a string or number (`null`, `true`, objects and arrays are
refused), arguments that fail the [argument rules](#arguments-what-is-bound-exactly), lines that
are not valid UTF-8 and lines longer than `--max-message-bytes` (default 1 MiB; counted as UTF-8
bytes of the message without its trailing `\n` / `\r\n`, the same for bytes and text input). Each
refusal is a JSON-RPC error (`-32700` parse errors and `-32600` invalid requests carry `id: null`),
except a `tools/call` notification, which has no id to answer and is dropped. The proxy never
raises: any internal or client error is `-32603` and nothing is forwarded.

An allowed call is forwarded re-serialised from exactly the object the gate evaluated
(arguments NFC-normalised), with only `jsonrpc`, `id`, `method` and `params` at the top level and
only `name`, `arguments` and `_meta` inside `params`; any other key is dropped. **`params._meta`
is bound** (0.1.7rc2): it can change how a server runs a tool, so the gate sees it inside the
arguments under the reserved key `_mcp_meta` (it is part of `params_hash`) and the server gets
exactly that `_meta`. `_meta` must be a JSON object that passes the argument rules; a call whose
arguments already contain `_mcp_meta` while `_meta` is sent is refused. Gate policies that look
at argument names should allow `_mcp_meta` where clients send `_meta`.

## Secrets and parameter binding

**Secret detection by key name is a heuristic.** Values of keys it recognises (or that you
declare, see below) never leave your process; a secret under an unrecognised key name, or inside
free text, IS sent to the gate. For production, declare your secrets explicitly.

Built-in heuristic: keys are NFKC-normalised, common Cyrillic/Greek look-alike letters are mapped
to Latin, then split into segments (on `_`, `-`, `.`, spaces and camelCase) and matched against
whole segments: `password`, `passwords`, `passwd`, `pass_word`, `pwd`, `passphrase`, `secret`,
`secrets`, `token`, `api_key`/`apikey`, `private_key`, `authorization`, `auth`, `bearer`,
`cookie`, `cookies`, `access_token`, `refresh_token`, `client_secret`, `credential(s)`. A trailing
`id`, `ids`, `count`, `type`, `length` or `ttl` marks metadata, not a secret.
So `api_key`, `X-Api-Key`, `x-auth`, `pwd`, `pаssword` (Cyrillic `а`), `password_url`,
`db_password`, `session_token` are redacted; `max_tokens`, `session_id`, `cc_secretary`,
`authorization_id`, `token_count` are sent as normal values. The heuristic over-matches some
names such as `token_budget` or `secret_santa`: those values are still bound (by hash) but the
gate cannot read them; list such keys in `not_secret_keys=[...]` if the gate must see them.

A redacted value is sent as `[REDACTED:sha256:<hex>]` (SHA-256 of a fixed prefix plus the
canonical value), so an approval is bound to the exact secret too: a different value gives a
different placeholder and a different `params_hash`. Low-entropy secrets (short passwords) could
be guessed from a plain hash by whoever sees the request, so set a local key
`POS_CONNECT_REDACT_KEY` (or `GateClient(redact_key=...)`) to get `[REDACTED:hmac-sha256:<hex>]`
instead.

**For production set `POS_CONNECT_REDACT_KEY`; the default plain hash is for tests and
high-entropy secrets only; redaction is not encryption.** With a key set, placeholders are
HMAC-SHA-256 automatically; `GateClient(redaction="hmac")` refuses to start without a key.
Without a key the client warns once per client the first time it sends a plain-hash placeholder.

Explicit secret schema: `GateClient(secret_keys=["pin", "iban"], secret_paths=["card.number",
"items.*.cvc"], not_secret_keys=["token_budget"])`. Explicit `secret_keys`/`secret_paths` win over
`not_secret_keys`. `secret_keys` are whole key names (any depth) added to the built-in list;
`secret_paths` are dotted paths from the top of the arguments, `*` = any key or list index.
Declared names, path segments and the real keys are normalised the same way before comparing:
Unicode NFC, then casefold (so `e\u0301` matches `é`, `PIN` matches `pin`, `STRASSE` matches `straße`). `GateClient(redaction="mask")` restores the 0.1.5 bare `[REDACTED]` (value not bound).
Secrets inside free text (e.g. an email body) are not detected.

## HTTPS

- Plain `http://` is accepted only for `127.0.0.1`, `::1` and `localhost` (local tests, like the
  quick start). Any other host must use `https://`; otherwise `GateClient` raises `ValueError`
  at construction, before anything is sent.
- `POS_CONNECT_ALLOW_INSECURE_HTTP=1` lifts that for tests only and emits a `RuntimeWarning`
  (the bearer token would travel unencrypted). The old `allow_insecure_http=True` argument alone
  no longer does it.
- Redirects from the gate are never followed (a redirect would re-send the bearer token to
  another address); a 3xx answer is a local `REJECT` (`GATE_HTTP_302`, …).
- The gate URL must start with lowercase `https://` (or `http://` for local hosts), have a host
  (ASCII; use punycode), and contain no user info (`user:pass@`), query, fragment, whitespace or
  control characters; otherwise `ValueError`.
- Environment proxies (`HTTPS_PROXY`, `HTTP_PROXY`) are **ignored by default**, so the request and
  token go straight to the gate. Opt in with `GateClient(use_env_proxy=True)` or
  `POS_CONNECT_USE_ENV_PROXY=1` if you must use a proxy you trust.
- All `POS_CONNECT_*` flags (`ALLOW_TESTGATE`, `ALLOW_INSECURE_HTTP`, `STRICT_CONTRACT`,
  `USE_ENV_PROXY`) count only when set to exactly `1` (no spaces).

## Get a real gate

1. **Self-hosted by you.** The gate is the Proof-of-Silence engine 1.1.2, which you run yourself
   under a Standard or Commercial licence from [neonai.shop](https://neonai.shop) (one-time
   payment). neonai.shop offers no hosted gate service. Your gate (or a thin adapter in front of it) must
   speak `pos-connect/1` (`CONTRACT.md`).
2. **Offline verifier.** The offline CLI verifier for decision records ships with the licensed
   engine package; check records with it using the `record_hash` values this client returns
   and stores in its optional receipts file.
3. **After the test gate:** point `GateClient` at your gate's `https://` URL, set
   `POS_GATE_TOKEN`, set `POS_CONNECT_REDACT_KEY`, pass `evidence=` for every guarded action,
   remove `POS_CONNECT_ALLOW_TESTGATE`, and run a few synthetic actions end to end (expect `WAIT`
   until a human approval exists, then `ACT_NOW`), verifying the records offline.

## Threat model

**Protects:** tools wrapped with `@pos_guard` or an adapter, and MCP tool calls that go through
the `pos-connect` proxy. In the default strict mode the arguments are validated and copied before
the gate is asked and the tool gets exactly that copy, so changes made by other code during the
gate round-trip, or by your `evidence` callback (it gets its own deep copy), do not reach it. The
copy is re-hashed just before the call and blocked if it changed. With the OpenAI Agents SDK
adapter the model's input must be a JSON object without duplicate keys; the inner tool receives
the validated copy re-serialised, not the original string. With `strict_types=False` (legacy)
these guarantees are weaker: arguments of non-JSON types are bound only by `str()`.

**Does not protect:**

- direct calls to the raw, unwrapped function (or `__wrapped__`), or tools you did not wrap;
- an MCP client that talks to the server directly, not through the proxy;
- a compromised host or Python process (code there can bypass any in-process check);
- the gate itself: the client trusts the gate over HTTPS + bearer token and does not verify signatures;
- a stolen bearer token or a gate URL you misconfigured;
- secrets in free text.

## Demo gate (pos-connect-demo): not Proof-of-Silence

`pos_connect.demo` is a teaching aid. It answers only on 127.0.0.1 while the demo runs, marks every
answer `"test_only": true` (an ordinary `GateClient` refuses it with `GATE_IS_TEST_ONLY`), keeps
single-use demo approvals in memory, signs nothing, and uses a plain SHA-256 where a real gate
returns its record hash. Block messages for its answers say "TEST/DEMO gate, not Proof-of-Silence".
The examples' helper `pos_connect.demo.example_client` uses the demo gate only when `POS_GATE_URL`
is absent from the environment; if it is set (even empty or wrong) only that gate is used and an
unreachable gate blocks. `POS_CONNECT_NO_DEMO=1` turns the fallback off. Do not use `example_client`
in production code. The demo accepts only the origins `operator`, `user` and `model` (exact spelling);
any other origin is `REJECT`.
Never point production tools at it.

## Test gate: TEST ONLY

`pos_connect.testgate` exists for tests and demos. It is **not** Proof-of-Silence:

- `serve()`, `make_handler()` and the command line refuse to start unless `POS_CONNECT_ALLOW_TESTGATE` is exactly `1` (no spaces); a running handler answers 503 if the flag is removed; warns (`RuntimeWarning` + stderr) when it starts; listens on 127.0.0.1 only;
- decides by a plain allow list; no human approval;
- its `test_proof` uses a **public** test key printed in the source (anyone can forge it) and expires after 60 s;
- **no replay protection**: the same request gets the same answer every time;
- every answer carries `"test_only": true`, and `GateClient` rejects such answers (`GATE_IS_TEST_ONLY`) unless `POS_CONNECT_ALLOW_TESTGATE=1` or `allow_test_gate=True`.

Never point production tools at it.

## Compatibility

| PoS Connect | Contract | Proof-of-Silence engine | Status |
|---|---|---|---|
| 0.1.9 | `pos-connect/1` | 1.1.2 | release; 0.1.8 plus client-side numeric cap check and request-echo check on `ACT_NOW`; examples 01–05 refuse a bad/empty `POS_GATE_URL` without a traceback |
| 0.1.8 | `pos-connect/1` | 1.1.2 | previous release; 0.1.7rc3 code plus first-run fixes (examples in the wheel, built-in demo gate, demo-aware block messages); not re-tested against the engine |
| 0.1.7rc3 | `pos-connect/1` | 1.1.2 (behind a `pos-connect/1` gate interface; the engine has no HTTP interface of its own) | release candidate; tested against engine 1.1.2 r2 through a local test harness, not a production interface; plus the bundled test gate and contract tests |
| 0.1.7rc2 | `pos-connect/1` | 1.1.2 | frozen; superseded by 0.1.7rc3 (H04-R / H03-R fixes) |
| 0.1.7rc1 | `pos-connect/1` | 1.1.2 | frozen; superseded by 0.1.7rc2 (H02-R fixes) |
| 0.1.6 | `pos-connect/1` | 1.1.2 | frozen; superseded by 0.1.7rc1 (H01-R fixes) |
| 0.1.5 | `pos-connect/1` | 1.1.2 | previous release (superseded by 0.1.8) |

What happens on a mismatch (0.1.7rc3 to 0.1.9):

| Gate answer | Result |
|---|---|
| `"contract"` present and not exactly `"pos-connect/1"` (e.g. `pos-connect/2`, a number) | **REJECT** (`GATE_CONTRACT_MISMATCH`), tool not run |
| `"contract"` missing | accepted by default (see note); with `strict_contract=True` or `POS_CONNECT_STRICT_CONTRACT=1`: **REJECT** (`GATE_CONTRACT_MISSING`) |
| unknown verdict, mismatched `request_id` / `params_hash`, `ACT_NOW` without `record_hash`, non-JSON, > 64 KB | **REJECT** (local), tool not run |
| answer marked `test_only` without the test flag | **REJECT** (`GATE_IS_TEST_ONLY`) |
| `test_only` present but not a JSON boolean (`null`, `"false"`, `0`) | **REJECT** (`GATE_TEST_ONLY_INVALID`) |
| a duplicate key anywhere in the answer | **REJECT** (`GATE_RESPONSE_DUPLICATE_KEY`) |
| `grant_limits` present but not an object, or inconsistent with the arguments | **REJECT** (`GATE_GRANT_LIMITS_INVALID` / `GATE_GRANT_TYPE_MISMATCH`) |
| 0.1.9: numeric `grant_limits` cap, argument above the cap, below 0, NaN/inf or not a number | **REJECT** (`GATE_GRANT_CAP_EXCEEDED` / `GATE_GRANT_TYPE_MISMATCH`) |
| 0.1.9: `ACT_NOW` echoes `action` / `origin` / `agent` / `amount` / `params` differently from the request | **REJECT** (`GATE_ECHO_MISMATCH`) |

It never just logs a warning and continues.

Why a missing `contract` is accepted by default: the documented PoS engine 1.1.2 answer has no
`contract` field, so this is a deliberate backward-compatibility exception; strict mode rejects it.
In production use `strict_contract=True` (or `POS_CONNECT_STRICT_CONTRACT=1`) if your gate sends `contract`.

## Examples and tests

Scripts (shipped in the wheel under `pos_connect/examples/`; copy them with
`pos-connect-demo --copy-examples DIR`): `01_pos_guard.py`, `02_gate_client.py`, `03_langchain.py`
(`pip install "pos-connect[langchain]"`), `04_crewai.py` (`[crewai]`), `05_openai_agents.py`
(`[openai-agents]`), `06_mcp_proxy.py`, `07_testgate_local.py` (TEST ONLY stub, needs
`POS_CONNECT_ALLOW_TESTGATE=1`). Without `POS_GATE_URL`, 01 and 03-05 use the built-in demo gate
(demo gate, not Proof-of-Silence), 02 shows fail-closed against an unreachable port, 06 prints the
proxy command with a placeholder URL.

Tests: `pip install -e ".[dev]" && pytest`. Core and MCP tests need only the standard library
and pytest; adapter tests are skipped unless the optional extras are installed. No test runs
against a real Proof-of-Silence gate.

## Reference Pack & Verification (v1.1.3-r4a)

The public reference pack lives in [`reference_v113_r4a/`](reference_v113_r4a/):

- [STATUS.md](reference_v113_r4a/STATUS.md): current status and limits
- [CLAIMS.md](reference_v113_r4a/CLAIMS.md): what is claimed and what is not
- [VERIFY.md](reference_v113_r4a/VERIFY.md): how to verify the pack
- [bypass_demo/BYPASS_DEMO_SPEC.md](reference_v113_r4a/bypass_demo/BYPASS_DEMO_SPEC.md): why an application-level gate needs an OS-level boundary
- [mcp_quickstart/MCP_GATE_QUICKSTART.md](reference_v113_r4a/mcp_quickstart/MCP_GATE_QUICKSTART.md): putting a gate in front of MCP tool calls

Check file integrity:

```bash
(cd reference_v113_r4a && sha256sum -c SHA256SUMS.txt)
```

Security reporting: see [SECURITY.md](SECURITY.md). Commercial Proof-of-Silence™ engine: https://neonai.shop

## Legal

Using this plugin does not by itself make any system meet any law.

Licence of this plugin: Apache License 2.0 (`LICENSE`, `NOTICE`). The Proof-of-Silence engine
and gate are not included and are not Apache-2.0. "Proof-of-Silence" and "PoS Connect" are
trademarks used by Jerzy Skiba.
