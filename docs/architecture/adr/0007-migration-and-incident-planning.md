# ADR 0007 — Non-destructive v1 migration and secret incident plans

- **Status:** Accepted and implemented in v1.19.0
- **Date:** 2026-12-29
- **Related:** [RFC 0001](../../rfcs/0001-agent-security-gateway-v2.md), [v1-to-v2 migration guide](../../migration-v1-to-v2.md), [operations and recovery runbook](../../operations-and-recovery.md)

## Context

The existing v1 `.fvk.toml` contract is a glob-selected Agent Guard policy with inherited wildcard defaults. A v2 capability lease binds exact principal, task/session, server, OS identities, MCP actions and argument constraints, along with expiry/budgets/approval/provenance. A v1 profile does not contain enough information to create such a lease. An automatic converter that expands globs or invents identities could broaden authority and misrepresent the result as least privilege.

Secret findings also need a safe next step. Existing scanner reports contain redacted snippets, fingerprints and detector context, but incident planning must not copy candidate values into output or invoke provider APIs, revocation, deletion or Git-history mutation by default.

## Decision

- `fvk policy migrate --from-v1 ... --dry-run` produces `fvk.policy-migration-plan.v1`, a deterministic review artifact marked `executable: false`. Exact targets are candidates only; wildcard patterns remain unexpanded and are explicitly warned. Missing identities, argument constraints, approval, budget and lease inputs are listed for operator resolution.
- Writing a standalone migration artifact requires explicit `--accept-legacy-semantics`, does not modify the source, uses a new mode-0600 path on POSIX and refuses overwrite. This acknowledgement is not a runtime compatibility switch.
- `.fvk.toml` remains the runtime contract during 1.x. A v2 runtime compatibility mode is not enabled by v1.19; any future compatibility mode requires separate design, visible degradation, explicit operator opt-in and a bounded deprecation plan.
- `fvk remediate plan` resolves one current or Git-history finding and returns `fvk.remediation-plan.v1`. It outputs only safe detector metadata, source/commit metadata where available and ordered manual-only actions. The scanner records only a recognized public provider prefix for deterministic hardcoded-credential findings; it never stores the candidate value in the plan.
- Current Git-history scan findings do not retain the original commit path/ID. The planner discloses this limitation instead of guessing. It does not call provider APIs, revoke/rotate credentials, delete evidence or rewrite Git history.
- Operational failures and recovery steps are documented with the trust boundary and non-rollback guarantees. A new microbenchmark measures policy, receipt and HTTP transport boundaries with explicit limitations and no invented SLA.

## Consequences

- Migration review cannot be mistaken for an executable policy or lease. Operators must complete identity, server, argument, approval and budget review before issuing v2 authority.
- Secret incident plans are safe to attach to an issue after normal access-control review, but still contain repository paths, finding IDs and provider category metadata.
- FVK preserves forensic evidence and places revocation/rotation before any Git-history cleanup.
- Performance evidence is reproducible and platform-specific; production budgets remain deployment decisions.
