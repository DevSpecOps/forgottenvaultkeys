# ADR 0006 — Tool descriptor pins and two-phase action receipts

- **Status:** Accepted; two-phase action receipt ledger implemented in v1.15.0; canonical descriptor pinning staged for v1.16.0
- **Date:** 2026-12-29
- **Related:** [RFC 0001](../../rfcs/0001-agent-security-gateway-v2.md)

## Context

An MCP tool is partly defined by server-supplied descriptive metadata and an input schema. If that definition changes after review, a previously allowed tool name may represent different behavior. The existing local policy ledger records decisions but does not provide a separate task-scoped, approval-bound intent/outcome receipt or a pre-release outcome durability boundary. A tool descriptor pin and the receipt ledger are related but separable controls.

An upstream side effect can happen before the local process discovers that it cannot persist the outcome. A single post-action audit append cannot safely represent that boundary.

## Decision

Deliver the controls in stages:

- **v1.15 Action Receipt Ledger:** add a new versioned intent/outcome receipt and checkpoint schema; do not rewrite existing v1 Agent Guard or MCP policy event records. Append and durably checkpoint an intent before upstream forwarding. After the upstream result, inspect it and append/checkpoint the outcome before releasing the response to the agent. If the upstream side effect may have occurred but outcome persistence fails, withhold success and retain an unresolved intent; never claim rollback. Bind the receipt to policy, leaf and parent lease digests, approval provenance, matched-rule digest, decision/reason and purpose-separated keyed request/response digests. Do not retain raw prompts, credentials, arguments or result content. The operator service owns the HMAC key and files; the gateway communicates through a peer-credential-checked Unix socket.
- **v1.16 Descriptor pinning:** pin a versioned canonical digest over the configured server identity and security-relevant tool descriptor (name, description, input schema and relevant metadata). Drift blocks invocation until an operator reviews and re-pins. Tool safety annotations are hints only and cannot override policy.

The v1.15 local checkpoint directory is separately permissioned from gateway/agent identities but shares the operator-owned receipt store and key. It is not remote WORM storage and does not withstand operator/root/host compromise. Deployments requiring protection from that threat must replicate verified checkpoints to independently administered off-host append-only storage. Local HMAC is tamper-evident relative to its protected key, not public non-repudiation.

## Consequences

- Canonicalization rules and test vectors must be fixed before persistent descriptor pins ship in v1.16.
- Tests cover receipt schema/chain/checkpoint integrity, intent/outcome ordering, replay, crash recovery, concurrent service ownership and operator reconciliation; descriptor drift and re-pin audit remain v1.16 acceptance gates. Receipt capture is explicitly enabled by `--action-ledger-socket` in v1.15; capability-mode compatibility remains opt-out until a later policy decision makes it mandatory.
- New schemas preserve historical ledger verification and avoid false reconstruction of unavailable v1 data.
- FVK must document that an outcome-ledger failure cannot reverse a completed upstream side effect and that operator/root/host compromise is outside the local receipt trust boundary.

## Alternatives rejected

- **Pin only a tool name:** does not detect changed instructions or argument schema.
- **Trust `readOnlyHint`/destructive annotations as authorization:** these are supplied metadata, not an enforcement boundary.
- **Write only after the tool returns:** loses the durable record that an action was about to execute.
- **Call the ledger immutable because it is HMAC-chained:** local shared-key integrity is not remote immutability.
