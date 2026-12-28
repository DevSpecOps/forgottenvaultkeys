# ADR 0004 — Exact-action human approval

- **Status:** Proposed
- **Date:** 2026-12-29
- **Related:** [RFC 0001](../../rfcs/0001-agent-security-gateway-v2.md)

## Context

Approving a tool by name or relying on a chat conversation does not prove which arguments, resource, policy or tool definition the person approved. An agent must not be able to manufacture or replay consent.

## Decision

Approval is requested only after the full invocation envelope has been validated. It binds the trusted principal/task, upstream, method/target, canonical argument digest, derived HTTP custom-header values, descriptor digest, policy digest, one-time nonce and expiry. A single atomic consume operation prevents reuse. Any changed field, expired nonce, invalid provider response or uncertain provider state fails closed.

The approval provider is operator-configured and independent of agent-produced content. The first implementation must include a small provider interface. Strict mode requires an operator-controlled provider that is inaccessible to the agent principal. A controlling-TTY provider may be offered only as an explicitly enabled single-user development convenience; it is not a strong boundary when the agent shares that OS identity or terminal. It must not read approval from the agent's protocol stdin. External providers can be added without changing policy semantics.

The human summary is derived from validated data and deterministic policy metadata. It must not rely on model-authored rationales. Secret-bearing values are redacted unless a protected approval provider explicitly supports their display.

## Consequences

- Concurrency, replay, expiry, changed-argument and provider outage tests are release-blocking.
- The implementation must define safe behavior when the TTY is unavailable or shared.
- Approvals must be auditable without storing the approval secret or raw argument payload.

## Alternatives rejected

- **Approve a tool name for a whole session:** too broad and not bound to the executed invocation.
- **Accept `yes`/approval text from agent input:** the untrusted agent controls that channel.
- **Reuse one approval for retries or similar calls:** makes action substitution and replay possible.
