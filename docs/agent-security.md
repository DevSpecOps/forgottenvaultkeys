# ForgottenVaultKeys Agent Security and Runtime Adapters (v1.4)

## Adapter contract

An adapter calls FVK before crossing a trust boundary. The same command works for model input, serialized tool arguments, tool responses and command output. Content is sent over stdin; do not place prompt text or credentials in argv, environment variables or shell history.

```bash
printf '%s' "$UNTRUSTED_CONTENT" | fvk agent-guard inspect \
  --stage tool_arguments --agent codex --session "$OPAQUE_SESSION_ID" --json
status=$?
case "$status" in
  0) : ;;                 # allowed, or warning mode
  1) exit 1 ;;            # blocked: do not invoke/continue the tool
  *) exit 2 ;;            # guard/audit failure: fail closed
esac
```

The core stage labels are `input_context`, `tool_arguments`, `tool_result` and `command_output`. The MCP stdio bridge also records `mcp_request` and `mcp_response` events for resource/prompt boundaries, catalogue content and upstream logging notifications. Agent and session labels are restricted to short ASCII identifiers; prefer random/opaque session IDs. The default policy is `block`. `warn` records a warning but returns success; `audit` records findings while allowing the flow. Both are explicit policy downgrades.

## Event schema

Each JSONL record uses schema `fvk.agent-guard.event.v1`; the portable JSON Schema is in [`fvk/schemas/fvk.agent-guard.event.v1.schema.json`](../fvk/schemas/fvk.agent-guard.event.v1.schema.json). The record contains:

- `schema_version`, `event_id`, `timestamp_utc`, and `event_type`.
- `agent_id`, `session_id`, `stage`, `mode`, and `decision`.
- `finding_count`, `finding_ids` (short deterministic IDs), and `rule_ids`.
- `payload_hmac_sha256`: HMAC-SHA256 of the exact UTF-8 payload under the local key. This is not a plain hash and does not expose the payload.
- `previous_event_hmac_sha256` and `event_hmac_sha256`: an ordered authentication chain over canonical JSON records.

The payload itself, finding snippets, full fingerprints and arbitrary adapter metadata are intentionally excluded from the audit record. The stage enum also includes `mcp_request` and `mcp_response` for the MCP stdio bridge; these additions do not change the event fields or HMAC construction. The HMAC permits same-installation correlation of repeated payloads, so treat the log and key as security-sensitive data.

## Local state and verification

FVK stores `agent-guard.key`, `agent-guard.jsonl` and its temporary lock directory in `.fvk-cache/`. The cache is Git-ignored. POSIX cache/key/log files are set to owner-only permissions where supported. The key is generated once and is never silently regenerated when an existing log has lost its key. `fvk agent-guard verify` validates the complete JSONL chain and detects modification, reordering or removal of an event from the middle of the chain. The surviving key makes deletion or truncation-to-empty of the log detectable, but a hash chain cannot detect truncation of valid trailing events or deletion of both the ledger and key; detecting those requires an independently stored external checkpoint (for example, a remote immutable log or separately backed-up final HMAC). The verifier reports this limitation rather than claiming to detect rollback. Each append currently verifies the existing ledger before writing, so append cost increases with ledger length; this is a deliberate integrity-first v1.2 trade-off. The current log is capped at 16 MiB; after a successful verification, archive the log and key together before starting a fresh ledger.

## Threat model

**In scope:** accidental or policy-relevant secret exposure across model/tool stages and the MCP proxy resource/prompt request/response stages; preserving a local record of decisions without storing sensitive prompt or tool content; detecting offline edits to the event log while the local key remains protected.

**Out of scope:** prompt injection, malicious tool behavior, code execution containment, host compromise, denial of service, and complete detection of every credential format. Detection inherits FVK's regular-expression, JWT and base entropy/Markov coverage. Agent Guard deliberately disables repository-trained adaptive Markov profiles so a user-trained false-positive suppressor cannot hide an untrusted agent secret. No detector result is a proof that content is safe.

**Trust boundary:** the calling adapter and FVK process must run in a context that an untrusted agent cannot modify. An attacker with the same OS-user privileges can often read the local key, modify FVK or bypass the adapter. Run hostile tools in a separate OS/container/VM identity with minimal filesystem and network permissions. Windows file ACLs are inherited from the parent cache directory; the standard-library implementation does not claim to provision a custom Windows DACL.

**Memory:** the scanner does not create a temporary file or persist raw payloads. Python may create in-memory copies; secure memory erasure is not guaranteed.

## Runtime adapter API (v1.3, extended in v1.4)

The framework-neutral `AgentGuardAdapter` wraps this inspection API for Python applications. It supports pre-model context checks, command-output checks, sync/async tool wrappers and bounded sync/async text/byte streams. Full streams are inspected before any chunk is released. Version 1.4 also adds signed external audit checkpoints and crash-recoverable ledger rotation without changing the v1.2 JSONL event schema. See [`agent-adapters.md`](agent-adapters.md) and [`agent-audit-integrity.md`](agent-audit-integrity.md) for the detailed contracts and limitations.

## API

```python
from pathlib import Path
from fvk import inspect_agent_payload, verify_agent_audit_log

result = inspect_agent_payload(
    tool_arguments_json,
    stage="tool_arguments",
    agent_id="codex",
    session_id="opaque-run-id",
    project_root=Path("."),
)
if result["blocked"]:
    raise RuntimeError("FVK blocked this tool call")

audit = verify_agent_audit_log(Path("."))
if not audit["valid"]:
    raise RuntimeError("FVK agent audit verification failed")
```

## Local overhead measurement

A reproducible comparison script is in `scripts/benchmark_agent_guard.py`. On the MacBook Pro i9-backed Linux container (Python 3.11.18, hyperfine 2.0.0), 10 runs of 25 harmless payloads measured:

| Path | Mean wall time per 25 payloads | Mean per payload |
|---|---:|---:|
| In-memory FVK scan | 108.8 ms | 4.35 ms |
| Agent Guard with atomic lock + HMAC ledger | 291.9 ms | 11.68 ms |

The complete guard path was approximately 2.7× the bare in-memory scan in this microbenchmark, adding about 7.3 ms per payload. The guard number includes local key initialization, atomic directory-lock acquisition, audit-chain verification and durable JSONL append. Variance is relatively high on the host-shared workspace filesystem; this is a local microbenchmark, not a production throughput guarantee. Results and variance are in `docs/benchmarks/fvk-agent-guard-hyperfine.json`.

Reproduce with:

```bash
hyperfine --env 'PYTHONPATH=.' --warmup 2 --runs 10 \
  'python scripts/benchmark_agent_guard.py scan --iterations 25' \
  'python scripts/benchmark_agent_guard.py guard --iterations 25'
```

All public entry points use only the Python standard library. Runtime package dependencies remain empty.
