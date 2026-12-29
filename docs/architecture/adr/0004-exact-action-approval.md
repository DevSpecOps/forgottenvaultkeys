# ADR 0004 — Exact-action human approval

- **Status:** Accepted; implemented for strict MCP stdio capability leases in v1.14.0
- **Date:** 2026-12-29
- **Related:** [RFC 0001](../../rfcs/0001-agent-security-gateway-v2.md)

## Context

Approving a tool by name or relying on a chat conversation does not prove which arguments, resource, policy or tool definition the person approved. An agent must not be able to manufacture or replay consent.

## Decision

Approval is requested only after the full capability lease, exact MCP action, scalar arguments and launcher identity bindings have been validated. The challenge binds the lease ID and digest, trusted policy digest, principal, operator/gateway/agent/server UIDs, task/session/server, MCP method/target, canonical arguments, lease expiry, and a digest of the complete semantic MCP request context (excluding only the progress-correlation token). The operator decision binds the immutable request bytes, random one-time nonce, invocation digest, operator UID and decision time. A durable gateway-private atomic consumption marker prevents reuse. Changed context, expired challenge, invalid provider response, stale lease, revocation or uncertain provider state fails closed. HTTP custom headers remain part of the v1.17 transport milestone. v1.16 now adds a separate operator-owned canonical descriptor pin; its digest is bound into new action receipts but is not part of the v1.14 approval challenge. The approval grant still binds the exact invocation and is checked independently of descriptor integrity. v1.14 also derives the applicable profile rule from the pinned policy digest and exact action target rather than recording a separate matched-rule identifier; the full RFC 0001 approval-object contract is therefore staged, not claimed complete in this milestone.

The approval provider is configured independently of agent-produced content and implements a small `ApprovalProvider` interface. The first production provider is an operator-owned POSIX request/decision store: the gateway creates challenges in a sticky group-writable inbox, while only the trusted policy operator can create immutable decisions. The operator uses a separate interactive TTY CLI and types the complete invocation SHA-256; the gateway never reads the agent's protocol stdin for approval. The approval store binds the trusted policy digest, capability-store manifest digest, gateway UID and one persistent gateway runtime-state path. The invocation itself binds the transport and provider identity. Future external providers may implement the same provider contract without changing capability semantics.

The human summary is derived from validated data and deterministic policy metadata, never model-authored rationales. Common credential-bearing argument values are redacted. Raw `inputResponses`, opaque server `requestState` and vendor-specific semantic context are not displayed; their parameter keys and a full-context digest are shown and included in the decision binding. Operators must decline when undisplayed context could materially alter the operation or prevents an informed decision.

## Consequences

- Concurrency, replay, expiry, changed-argument and provider outage tests are release-blocking.
- Non-interactive approve/deny is refused; the operator TTY is separate from the agent stdio channel. The deployment must keep the operator UID/TTY separate from the gateway, agent and upstream-server identities.
- The decision store contains no approval secret and the summary does not copy raw opaque context values. One durable consumption marker is retained per successful approval in gateway-private state; the separate v1.15 operator-owned action receipt/checkpoint ledger now records outcome durability; v1.16 canonical descriptor pinning is now a separate active gate; independently administered off-host checkpoint retention remains later work.

## Alternatives rejected

- **Approve a tool name for a whole session:** too broad and not bound to the executed invocation.
- **Accept `yes`/approval text from agent input:** the untrusted agent controls that channel.
- **Reuse one approval for retries or similar calls:** makes action substitution and replay possible.
