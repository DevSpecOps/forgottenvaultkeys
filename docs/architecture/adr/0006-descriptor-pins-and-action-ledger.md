# ADR 0006 — Tool descriptor pins and two-phase action receipts

- **Status:** Proposed
- **Date:** 2026-12-29
- **Related:** [RFC 0001](../../rfcs/0001-agent-security-gateway-v2.md)

## Context

An MCP tool is partly defined by server-supplied descriptive metadata and an input schema. If that definition changes after review, a previously allowed tool name may represent different behavior. The current local policy ledger records decisions but does not provide the complete task-scoped, approval-bound action receipt required by the v2 contract.

An upstream side effect can happen before the local process discovers that it cannot persist the outcome. A single post-action audit append cannot safely represent that boundary.

## Decision

Pin a versioned canonical digest over the configured server identity and security-relevant tool descriptor (name, description, input schema and relevant metadata). Drift blocks invocation until an operator reviews and re-pins. Tool safety annotations are hints only and cannot override policy.

Add a new action-receipt schema; do not rewrite existing v1 Agent Guard or MCP policy event records. Append and verify an intent receipt before forwarding. After the upstream result, inspect it and append an outcome receipt before releasing success to the agent. If the upstream side effect occurred but outcome persistence fails, withhold success, record/report an unresolved intent and require reconciliation; never claim rollback.

Receipts contain identifiers, policy/lease/approval/descriptor digests, decision/reason, keyed request/response digests, timestamps and integrity links. They never contain raw prompts, credentials, arguments or result content. Local HMAC is described as tamper-evident relative to its protected key. Strict-mode independent verification requires an independently controlled checkpoint/archive sink and an operator-side verifier; local-only mode is explicitly degraded.

## Consequences

- Canonicalization rules and test vectors must be fixed before persistent pins ship.
- Tests cover descriptor drift, re-pin audit, concurrent append, crash between intent and outcome, chain corruption and independent checkpoint loss.
- A new schema version preserves historical ledger verification and avoids false reconstruction of unavailable v1 data.
- FVK must document that an outcome-ledger failure cannot reverse a completed upstream side effect.

## Alternatives rejected

- **Pin only a tool name:** does not detect changed instructions or argument schema.
- **Trust `readOnlyHint`/destructive annotations as authorization:** these are supplied metadata, not an enforcement boundary.
- **Write only after the tool returns:** loses the durable record that an action was about to execute.
- **Call the ledger immutable because it is HMAC-chained:** local shared-key integrity is not remote immutability.
