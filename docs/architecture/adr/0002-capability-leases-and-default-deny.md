# ADR 0002 — Capability leases and deny-by-default authorization

- **Status:** Accepted architecture baseline by ADRs 0008/0009; implementation remains pending
- **Date:** 2026-12-29
- **Related:** [RFC 0001](../../rfcs/0001-agent-security-gateway-v2.md)

## Context

The v1 profiles primarily match agent labels and MCP target names using globs. This is useful filtering, but does not bind authority to a principal, task, server, argument constraints, expiry, budget, approval requirement or delegation chain.

## Decision

Use gateway-issued, opaque capability leases. A lease is bound to a trusted principal, task/session, server/audience, action/target, supported argument constraints, policy digest, descriptor digest, expiry and optional use/rate budget. Leases are immutable operator-issued records in a protected store, digest-bound to the compiled policy and registry; v2 does not add a lease signing key or claim a public signature. The expected store/policy digest is supplied independently by the trusted launcher. Leases are validated at every invocation and revoked/invalidated on task close, policy revocation generation or expiry.

Delegation is attenuation-only: child authority, lifetime and budgets may be narrower but never broader; a child cannot remove approval requirements or change trusted identity/provenance. v2 policy defaults to deny when no capability matches. Deny rules override allow rules.

The constraint language is deliberately limited and versioned; it rejects unknown operators rather than interpreting arbitrary code or claiming full JSON Schema coverage.

## Consequences

- A policy migration must explicitly surface broad v1 wildcard grants.
- Tests must cover expiry, replay, use budgets, revocation, task binding, wrong-principal use and every attenuation dimension.
- An agent able to write lease records, registry or revocation state is not a strict deployment. Strict mode also requires independently administered external checkpoints and enforced agent egress isolation.
- Lease-store mutation is single-host and serialized by one operator-owned writer; multi-host strict mode is unsupported in v2.0. The independent action-receipt HMAC key lifecycle is specified by ADR 0008.

## Alternatives rejected

- **Long-lived role names only:** do not bind authority to the specific task or lifetime.
- **Agent-minted JWT/capabilities:** puts authority issuance in the untrusted agent context and creates a key-distribution problem.
- **Implicit wildcard compatibility as the v2 default:** preserves broad access without operator review.
