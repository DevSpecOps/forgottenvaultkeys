# ADR 0009 — Versioned v2 policy source and deterministic compiler

- **Status:** Accepted architecture baseline; implementation remains pending.
- **Date:** 2026-12-29
- **Related:** [RFC 0001](../../rfcs/0001-agent-security-gateway-v2.md), [ADR 0001](0001-transport-neutral-policy-engine.md), [ADR 0002](0002-capability-leases-and-default-deny.md), [ADR 0008](0008-v2-pre-rc-security-closure.md), [policy v2 contract](../../policy-v2-contract.md).

## Context

The v1 profile engine and `fvk.capability-lease.v1` are not a complete v2 policy language. A lease is a task-scoped grant, not the durable policy from which authority is derived. The v1.19 migration command intentionally emits a non-executable review plan because v1 glob profiles do not encode trusted identities, exact action scope, argument constraints, approval and lease budgets. v2 needs a closed, independently verifiable policy contract before implementation can be frozen.

## Decision

Adopt the JSON Schema Draft 2020-12 contract `fvk.policy.v2` and deterministic compilation envelope `fvk.compiled-policy.v2`, specified in `docs/policy-v2-contract.md` and `docs/schemas/`.

The source policy contains an immutable ID/revision, mandatory deny default, principal registry, server registry, exact allow/deny rules and grant ceilings. The source schema rejects unknown members. IDs and references are validated for uniqueness/resolution by semantic validation. No glob/wildcard target matching or implicit legacy profile inheritance is allowed.

The evaluator semantics are fixed:

1. Resolve principal and server from trusted transport/launcher evidence, not agent fields.
2. A matching deny rule overrides every allow.
3. No matching allow means deny.
4. More than one matching allow means deny as ambiguous; there is no rule-order or priority tie-break.
5. Exactly one matching allow can issue a task-specific lease whose scope, lifetime, use/rate/concurrency budgets, approval and delegation depth do not exceed that rule.
6. A lease is revalidated against the current policy digest/revision, descriptor pin, task/session, revocation generation and full invocation at every call.

The compiler sorts semantically unordered collections (principal/server/rule arrays, rule principal IDs, action pairs, allowed/required keys, property names and `one_of` values), rejects duplicate IDs/action pairs and unresolved references, validates path/URI semantics, normalizes numeric representations per RFC 8785, and emits reproducible output with no timestamp or random nonce. `source_sha256` identifies the exact input file bytes; `policy_sha256` identifies the normalized source policy under the domain-separated RFC 8785 JCS algorithm. The launcher provides an independent expected digest. This is integrity pinning, not a signature. A policy revision/digest change invalidates all existing leases bound to the old revision; they must not remain usable because an otherwise matching rule still exists.

The minimum CLI is `policy validate`, `policy test`, `policy compile`, `policy verify` and `policy explain`. All commands support a machine-readable report, are deterministic where applicable, do not contact upstream tools, and never print secret argument values. `policy compile` refuses overwrite and never modifies the source.

## Lease boundary

The compiled policy supplies authority ceilings; it does not itself become a lease. An operator-controlled issuance path binds the runtime principal, task/session, server/audience, exact actions, current policy digest, descriptor digest, expiry, budgets, approval and parent chain into immutable lease records. Delegation can only attenuate. The gateway cannot reinterpret a migration plan as executable policy or broaden a lease based on an agent request.

## Migration boundary

The v1.19 `fvk.policy-migration-plan.v1` remains review-only and non-executable. A future migration implementation may generate a `fvk.policy.v2` draft only after every missing identity, server, exact target, constraint, lease and approval choice has been supplied by an operator. Wildcards remain unexpanded; every candidate permission requires explicit review and testing.

## Consequences

- The schema files are design artifacts until the v2 compiler/runtime and full test suites exist; their presence does not imply support in the current v1.19 CLI.
- Any semantic change to matching, default effect, normalization or compiled-policy digest requires a new schema/algorithm version.
- Policy-to-lease conformance tests must prove deny precedence, ambiguity denial, least-privilege ceilings, attenuation, revoke/expiry and cross-transport parity.
- v1 policy/lease schemas and stored artifacts remain backward-verifiable and are never rewritten as v2.
