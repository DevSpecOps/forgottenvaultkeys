# ADR 0003 — Operator-controlled policy trust root and explicit v1 migration

- **Status:** Accepted for the v1.12 Linux/macOS POSIX trust-store slice; Windows strict mode is deferred until native ACL verification is implemented.
- **Date:** 2026-12-29
- **Related:** [RFC 0001](../../rfcs/0001-agent-security-gateway-v2.md)

## Context

A policy file inside a project workspace may be modified by the same agent whose actions it constrains. Existing v1 defaults can also include broad wildcard grants. Silently mapping those defaults into a new policy model would make a security-sensitive permission decision during package upgrade.

## Decision

Strict-mode policy lives outside the agent-writable workspace in an operator-controlled trust domain. The v1.12 bundle must explicitly declare the agent-guard mode, default profile, profile table and each profile's agent/tool/resource/prompt allow-lists; legacy wildcard defaults are not inherited silently, though an explicitly written wildcard remains a v1 operator choice. FVK validates a versioned immutable bundle manifest, canonical SHA-256 content digest, path and symlink safety, read-only permissions, ancestor ownership/permissions, and available extended-ACL evidence. Linux POSIX ACL xattrs and macOS ACL entries are checked; any extended ACL, unknown POSIX platform, Windows runtime, root runtime identity, same-owner bundle or unverifiable metadata causes strict mode to fail closed. The expected digest is supplied independently by an operator-controlled launcher; the manifest is not a signature.

v2 policy has deny-by-default semantics. A migration command first produces a dry-run report and a separate output file. Existing v1 decisions may be preserved only when an operator explicitly selects and accepts a visible legacy-semantics compatibility mode. The report calls out every wildcard, implicit default and missing argument/approval constraint. It never overwrites the source config by default.

Use standard-library HMAC only for local protected metadata unless a separately approved signature/key-management design is adopted. Do not advertise public signatures or non-repudiation from an HMAC.

## Consequences

- Documentation must describe how to run the gateway under a distinct OS/service principal and how to force tool traffic through it.
- Windows native ACL verification remains deferred; strict startup rejects Windows rather than treating POSIX mode bits as equivalent to Windows ACLs.
- Migration must be deterministic, dry-run-first and reversible; v1 ledgers remain readable.
- Legacy compatibility is a temporary explicit state, not the recommended v2 production posture.

## Alternatives rejected

- **Trust `.fvk.toml` from the repository root:** an agent able to edit the workspace can change its own policy.
- **Always translate old wildcard defaults silently:** can preserve dangerous access without informing the operator.
- **Claim local HMAC gives immutable public audit:** exceeds the assurance actually provided by a shared local key.
