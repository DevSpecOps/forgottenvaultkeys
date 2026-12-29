# ForgottenVaultKeys 2.0.0 — staged product roadmap

This roadmap decomposes [RFC 0001](rfcs/0001-agent-security-gateway-v2.md) into substantive implementation increments. The `1.10.0`–`1.19.0` entries are the current planned internal milestones, not public PyPI/GitHub releases; `1.19.0` is not a hard upper limit. If engineering evidence requires another substantive milestone, continue the `1.X.0` sequence (`1.20.0`, `1.21.0`, etc.) rather than forcing unfinished scope into the plan. Each milestone must end with a working, tested capability and operator documentation. Do not ship a version number bump with only refactoring or placeholders; merge coherent increments under the current intermediate-release policy. Preserve the product contract and acceptance gates.

| Milestone | Proposed product increment | User value and exit evidence |
|---|---|---|
| **1.10.0 — Policy Engine Core** | Extracted v1 agent/profile and tool/resource/prompt matching into a pure transport-neutral module; stdio decisions now use the shared engine. | Public `ProfilePolicyEngine` / `PolicyEvaluation` API; focused golden tests; existing MCP/ledger regression parity; no v2 capability behavior introduced. |
| **1.11.0 — Policy-as-Code Tooling** | Implemented: versioned profile/test schemas, `fvk policy validate`, `test`, `explain`, deterministic JSON reports and bounded declarative fixtures. `.fvk.toml` remains the single runtime source. | Operators can validate configuration, exercise allow/deny decisions before deployment and see the matched rule; tests never execute targets. Argument-constraint grammar is moved to 1.13 with capability leases. |
| **1.12.0 — Trusted Policy Store** | Implemented: immutable external policy bundle, versioned manifest, SHA-256 pin, no-symlink path checks, read-only permissions, owner separation, Linux/macOS ACL preflight and fail-closed MCP stdio startup flags. | Strict deployments load policy and audit-rotation settings only from the operator bundle; workspace `.fvk.toml` cannot widen runtime MCP policy. Windows remains fail-closed pending native ACL verification. |
| **1.13.0 — Capability Leases** | Implemented: operator-owned registry bound to the v1.12 policy digest, exact MCP action grants, scalar argument-constraint grammar, agent/server/task/session bindings, expiry, use/rate budgets, atomic runtime state, revocation and parent-chain attenuation. | Agents receive bounded authority rather than a reusable broad role; expiry, revocation, concurrent budget limits and child-agent restrictions are tested. Strict stdio deployments require separate operator/gateway/agent/MCP-server OS identities and a protected privilege-dropping launcher; the transport does not authenticate peers. |
| **1.14.0 — Exact-Action Approval** | Implemented: independent `ApprovalProvider` interface and strict POSIX file provider; operator-owned approval store bound to trusted policy/capability digests and gateway UID; immutable challenge/decision schemas, TTY-only operator CLI with full-digest confirmation, one-use anti-replay marker, bounded expiry and two-phase lease revalidation. | Sensitive MCP stdio actions pause until the exact validated invocation receives independent operator approval; denial, timeout, replay and revocation fail closed without burning use/rate budgets. Raw MRTR context values are not shown in the operator summary; the complete semantic context remains digest-bound. |
| **1.15.0 — Action Receipt Ledger** | Implemented for strict MCP stdio capability deployments: versioned intent/outcome receipt and checkpoint schemas, policy/leaf+parent lease/approval provenance, keyed request/response/target/rule digests, operator-owned peer-credential Unix-socket sink, per-record checkpoints, verifier, bounded crash recovery and TTY-only unresolved-action reconciliation. Historical Agent Guard/MCP policy events remain unchanged. | Intent is checkpointed before upstream forwarding and outcome before releasing a response; persistence failure fails closed without claiming rollback. Store/checkpoint is outside gateway/agent write access and detects post-commit alteration, but trusts the gateway to submit truthful events; it is not remote WORM or resilient to operator/root/host compromise. Descriptor identity is deferred to v1.16. |
| **1.16.0 — MCP Tool Integrity** | Implemented: operator-owned descriptor pin store bound to server identity, MCP 2026-07-28, trusted policy, capability manifest and four-identity OS tuple; canonical full-descriptor SHA-256; pin/review/re-pin/revoke/list/verify CLI; sequence-checked history; live paginated `tools/list` refresh before each `tools/call`; client catalogue filtering; action receipt digest binding and fail-closed drift handling. | Unpinned/revoked/changed descriptors are hidden from `tools/list` and blocked before capability budget reservation, action intent or upstream tool execution. Pins fingerprint metadata but do not attest the upstream binary or behavior; annotations remain untrusted hints. |
| **1.17.0 — Streamable HTTP Gateway** | Next: a separate stateless MCP 2026-07-28 HTTP ingress, with required protocol/method/name/content-negotiation headers, per-request metadata, request-scoped JSON/SSE, notifications, disconnect cancellation and `subscriptions/listen`; strict Origin validation and loopback default. | HTTP ingress reuses Agent Guard, capability, invocation approval, descriptor pin and action receipt boundaries. GET streams, protocol sessions, SSE replay/event IDs and arbitrary bearer forwarding are excluded. |
| **1.18.0 — HTTP Security & Credential Providers** | Origin/Host and listener hardening, audience-bound upstream credential provider, downstream/upstream auth separation, negative security tests. | Gateway can be deployed safely in documented local and explicitly configured remote topologies without arbitrary bearer-token forwarding. |
| **1.19.0 — Migration, Operations & RC Readiness** | v1 policy dry-run migration, legacy compatibility controls/deprecation plan, incident remediation planner, end-to-end operations/recovery docs, performance baselines and full internal integration. | A v1 operator can plan a safe upgrade; v2 workflows are end-to-end usable; release evidence is ready for the major audit. |
| **2.0.0 — Agent Security Gateway** | Freeze interoperable policy, capabilities, approvals, stdio/HTTP, descriptor pins, receipts, migration and remediation into one supported product. | All RFC acceptance criteria, full compatibility audit, internal gate and complete hosted platform/security matrix pass. |

## Milestone rules

1. Every milestone has a user-visible capability, tests, documentation and an explicit verification record.
2. Refactoring is allowed when it is necessary to deliver the next capability, but a refactor-only milestone is not sufficient product value.
3. Preserve Python `>=3.9`, zero runtime dependencies, old event-schema verification and current scanner/Agent Guard behavior unless a documented major-version migration explicitly changes it.
4. Keep the complete OS/CPU/Python/security matrix. A hosted runner allocation issue is infrastructure failure; diagnose/retry without dropping coverage.
5. Intermediate PRs use the full local/internal validation gate and do not receive tags, GitHub Releases or PyPI uploads.
6. The `2.0.0` PR receives the `major-release` label only after feature freeze, the full internal gate and the dedicated dated forward-compatibility audit. Then run the unchanged full hosted matrix.
7. No `v2.0.0` tag/publication before merge, post-merge validation and final release proof.

## Dependencies and critical path

The critical dependency chain is policy engine → policy schema/trust root → leases → approvals → action receipts → descriptor pins → HTTP adapter/hardening → migration and end-to-end freeze. The secret remediation planner can proceed in parallel after the existing finding/explain interfaces are stabilized, but it cannot delay or weaken the gateway security gates.

A milestone may split if the implementation is too large for a safe review. A split must still produce a working increment and must not change the stated security invariants. A milestone may be reordered only when its prerequisites and the RFC acceptance contract remain intact.

## Exit evidence per milestone

Each PR must provide:

- scope and threat-boundary summary;
- tests on Python 3.9/3.11/3.13 through the internal gate;
- relevant adversarial/negative tests and regression cases;
- compatibility implications and dated primary sources where the protocol/API changes;
- measured performance/memory evidence for new hot paths;
- updated examples, operational recovery and changelog notes;
- a `.workstate` checkpoint/log entry with exact commands and results.
