# ADR 0003 — Operator-controlled policy trust root and explicit v1 migration

- **Status:** Proposed
- **Date:** 2026-12-29
- **Related:** [RFC 0001](../../rfcs/0001-agent-security-gateway-v2.md)

## Context

A policy file inside a project workspace may be modified by the same agent whose actions it constrains. Existing v1 defaults can also include broad wildcard grants. Silently mapping those defaults into a new policy model would make a security-sensitive permission decision during package upgrade.

## Decision

Strict-mode policy lives outside the agent-writable workspace in an operator-controlled trust domain. FVK validates policy schema/version, path and symlink safety, available OS permission/identity evidence, and the expected canonical policy digest. If the platform cannot establish the configured strict trust boundary, strict mode fails closed rather than silently degrading.

v2 policy has deny-by-default semantics. A migration command first produces a dry-run report and a separate output file. Existing v1 decisions may be preserved only when an operator explicitly selects and accepts a visible legacy-semantics compatibility mode. The report calls out every wildcard, implicit default and missing argument/approval constraint. It never overwrites the source config by default.

Use standard-library HMAC only for local protected metadata unless a separately approved signature/key-management design is adopted. Do not advertise public signatures or non-repudiation from an HMAC.

## Consequences

- Documentation must describe how to run the gateway under a distinct OS/service principal and how to force tool traffic through it.
- Platform-specific ACL verification needs dedicated tests and may limit strict-mode support on some platforms until proven.
- Migration must be deterministic, dry-run-first and reversible; v1 ledgers remain readable.
- Legacy compatibility is a temporary explicit state, not the recommended v2 production posture.

## Alternatives rejected

- **Trust `.fvk.toml` from the repository root:** an agent able to edit the workspace can change its own policy.
- **Always translate old wildcard defaults silently:** can preserve dangerous access without informing the operator.
- **Claim local HMAC gives immutable public audit:** exceeds the assurance actually provided by a shared local key.
