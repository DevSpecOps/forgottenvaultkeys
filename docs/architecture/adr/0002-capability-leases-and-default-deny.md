# ADR 0002 — Capability leases and deny-by-default authorization

- **Status:** Proposed
- **Date:** 2026-12-29
- **Related:** [RFC 0001](../../rfcs/0001-agent-security-gateway-v2.md)

## Context

The v1 profiles primarily match agent labels and MCP target names using globs. This is useful filtering, but does not bind authority to a principal, task, server, argument constraints, expiry, budget, approval requirement or delegation chain.

## Decision

Use gateway-issued, opaque capability leases. A lease is bound to a trusted principal, task/session, server/audience, action/target, supported argument constraints, policy digest, descriptor digest, expiry and optional use/rate budget. The issuer's integrity key is unavailable to the agent. Leases are validated at every invocation and revoked/invalidated on task close, policy revocation or expiry.

Delegation is attenuation-only: child authority, lifetime and budgets may be narrower but never broader; a child cannot remove approval requirements or change trusted identity/provenance. v2 policy defaults to deny when no capability matches. Deny rules override allow rules.

The constraint language is deliberately limited and versioned; it rejects unknown operators rather than interpreting arbitrary code or claiming full JSON Schema coverage.

## Consequences

- A policy migration must explicitly surface broad v1 wildcard grants.
- Tests must cover expiry, replay, use budgets, revocation, task binding, wrong-principal use and every attenuation dimension.
- A same-OS-identity deployment that exposes issuer keys to the agent is not strict mode.
- Lease key provisioning, rotation and multi-process semantics must be closed before implementation freeze.

## Alternatives rejected

- **Long-lived role names only:** do not bind authority to the specific task or lifetime.
- **Agent-minted JWT/capabilities:** puts authority issuance in the untrusted agent context and creates a key-distribution problem.
- **Implicit wildcard compatibility as the v2 default:** preserves broad access without operator review.
