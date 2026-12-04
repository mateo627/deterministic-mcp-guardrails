# Failure Modes and Threat Model

This control plane is designed around a single core invariant: **every ambiguous, malformed, unverifiable, or unapproved condition fails closed**. No LLM is consulted on any decision path.

## 1. Quiet-Hours Compliance (`src/engine/quiet-hours.mjs`)

| Failure Mode | Trigger | Fail-Closed Behavior | Mitigation |
| --- | --- | --- | --- |
| Split-timezone area code | NANP area code spans multiple IANA zones (e.g., `208`, `423`, `850`) | Returns `allowed: false`, `reason: "AMBIGUOUS_AREA_CODE"`, lists `candidateTimezones` | Caller must supply a verified explicit IANA `timezone` override. |
| Unknown or unmapped area code | Non-existent or uncataloged 3-digit prefix (e.g., `999`) | Returns `allowed: false`, `reason: "UNKNOWN_AREA_CODE"` | Add explicit verified mapping or supply verified recipient IANA timezone. |
| Naive host-local timestamp | Timestamp omits trailing `Z` or `+/-HH:MM` offset | Returns `allowed: false`, `reason: "INVALID_TIMESTAMP"` | Prevents silent drift when server runs in non-UTC host timezone. |
| DST spring-forward / fall-back | Hardcoded UTC offsets fail twice per year (and break in AZ/HI/PR) | Uses `Intl.DateTimeFormat` with `hourCycle: "h23"` and IANA zone rules | Exact local wall-clock hour evaluated for every instant. |
| Exact cutoff boundary | Timestamp lands at `07:59:59` or `21:00:00` local time | Enforces half-open interval `[08:00:00, 21:00:00)` | `08:00:00` allowed; `21:00:00` blocked. |

## 2. Static Guardrails (`src/engine/static-guardrails.mjs`)

| Failure Mode | Trigger | Fail-Closed Behavior | Mitigation |
| --- | --- | --- | --- |
| Comment spoofing in SQL | `-- SET search_path = pg_catalog` inside a `SECURITY DEFINER` function | Comments and string literals are blanked before rule evaluation | Rule `SQL-001` still fires because real `SET search_path` is absent. |
| Unannotated destructive redefinition | `CREATE OR REPLACE FUNCTION` or `DO $$` without `-- @idempotent` | Rule `SQL-002` flags line and blocks verdict compilation | Requires explicit reviewer-visible idempotency annotation directly above or inline. |
| Wildcard column leakage | `SELECT *` or `SELECT DISTINCT alias.*` | Rule `SQL-003` flags wildcard while preserving `COUNT(*)` | Forces explicit column projection in production SQL. |
| Silent fail-open exception handler | `catch {}`, `catch (e) {}`, or comment-only `catch (e) { /* ok */ }` | Rule `JS-001` flags empty catch after stripping comments | Requires explicit error handling, logging, or rethrow. |
| Dynamic code execution | `eval(...)`, `(0, eval)(...)`, `globalThis.eval(...)`, `new Function(...)` | Rule `JS-002` flags executable occurrences while ignoring comments/strings | Eliminates runtime code-injection sinks. |
| Secret leakage into source | `ghp_...`, `sk-...`, `AKIA...`, `BEGIN ... PRIVATE KEY` | Rule `JS-003` scans raw source text (including string literals) | Catches credentials before commit or merge. |
| Broken iframe sandbox isolation | `<iframe sandbox="allow-scripts allow-same-origin">` | Rule `HTML-001` checks token sets in any order across HTML and JSX/JS templates | Prevents sandboxed script from removing its own `sandbox` attribute. |

## 3. PreToolUse HMAC Approval Gate (`src/gate/hmac-gate.mjs`)

| Failure Mode | Trigger | Fail-Closed Behavior | Mitigation |
| --- | --- | --- | --- |
| Timing side-channel on MAC check | Naive string equality (`===`) leaks prefix bytes | Uses `crypto.timingSafeEqual` on equal-length 32-byte digests | Eliminates timing oracle on signature verification. |
| Field delimiter concatenation attack | Adjacent fields shifting boundary (e.g. `action="ab", scope="c"` vs `action="a", scope="bc"`) | Domain-separated, byte-length-prefixed canonical payload | Guarantees injective serialization of the 6-tuple. |
| Replay attack | Re-submitting a previously valid token | `ReplayCache` consumes `nonce` atomically on first success; second use returns `TOKEN_REPLAYED` | Single-use enforcement per nonce until expiry. |
| Scope or artifact substitution | Reusing an approval signed for artifact A on artifact B | Strict equality check against `expectedAction`, `expectedScope`, `expectedArtifactSha256` | Fails with `ACTION_MISMATCH`, `SCOPE_MISMATCH`, or `ARTIFACT_HASH_MISMATCH`. |
| Stale approval reuse | Clock reaches or passes `expiresAtIso` | Strict `nowMs >= expiresAtMs` check returns `TOKEN_EXPIRED` | Bounded approval lifetime. |
| Missing ReplayCache | Caller omits `replayCache` | Fails closed with `MISSING_REPLAY_CACHE` | Never silently disables replay protection. |

## 4. Receipt Ledger and Verdict Compiler (`src/ledger/receipt-ledger.mjs`)

| Failure Mode | Trigger | Fail-Closed Behavior | Mitigation |
| --- | --- | --- | --- |
| Retrospective log editing | Modifying any field in a prior JSONL receipt | `verifyChain` recomputes canonical SHA-256 hash and fails with `ENTRY_HASH_MISMATCH` | Tamper-evident history from `GENESIS_HASH`. |
| Receipt deletion or reordering | Removing or swapping a JSONL line | Fails with `SEQUENCE_MISMATCH` and `PREV_HASH_MISMATCH` | Contiguous `seq` + `prevHash` chain detects any gap or reorder. |
| Appending onto corrupted log | Calling `appendReceipt` when file is already broken | Refuses to write and throws error | Prevents laundering tampered history behind valid tail entries. |
| Optimistic / hallucinated approval | Agent requests `"approved"` or `"ready_to_merge"` with failing check, violation, or missing token | `compileVerdict` mechanically downgrades to `verdict: "rejected", allowed: false` | Policy compliance is enforced by deterministic code, never prompt compliance. |
