# ForgottenVaultKeys documentation index

## Product direction

- [ForgottenVaultKeys 2.0.0 Agent Security Gateway RFC](rfcs/0001-agent-security-gateway-v2.md) — accepted architecture baseline and release acceptance contract; implementation and deployment proof remain pending.
- [v2.0.0 staged roadmap](roadmap-v2.md) — planned internal milestones 1.10.0–1.19.0 (extensible if needed) and the 2.0.0 release checkpoint.

## Accepted v2 architecture baseline

- [Policy v2 contract](policy-v2-contract.md) — normative source/compiled-policy model, compiler digest, immutable operator trust root and migration boundary. Compiler, offline fixtures and Linux strict-mode trust-root install/verify/load are implemented in the unreleased v2 source tree; gateway enforcement remains pending.
- [v2 operator trust-root runbook](policy-trust-root-v2.md) — create-only install, independent pin provisioning, strict runtime verification, update/retirement lifecycle and fail-closed recovery.
- [Platform support v2](platform-support-v2.md) — Python 3.11–3.15 and functional/strict OS support matrix.
- [Policy v2 JSON Schema](schemas/fvk.policy.v2.schema.json), [compiled-policy schema](schemas/fvk.compiled-policy.v2.schema.json), [digest-bound offline fixture schema](schemas/fvk.policy-tests.v2.schema.json) and [closed trust-store manifest schema](schemas/fvk.policy-trust-manifest.v2.schema.json).

## Architecture decisions for v2

- [ADR 0001 — Transport-neutral policy engine](architecture/adr/0001-transport-neutral-policy-engine.md)
- [ADR 0002 — Capability leases and default deny](architecture/adr/0002-capability-leases-and-default-deny.md)
- [ADR 0003 — Policy trust root and v1 migration](architecture/adr/0003-policy-trust-root-and-migration.md)
- [ADR 0004 — Exact-action approval (implemented in v1.14)](architecture/adr/0004-exact-action-approval.md)
- [ADR 0005 — Streamable HTTP and credentials](architecture/adr/0005-streamable-http-and-credentials.md)
- [ADR 0006 — Descriptor pins and action ledger](architecture/adr/0006-descriptor-pins-and-action-ledger.md)
- [ADR 0007 — Migration and incident planning](architecture/adr/0007-migration-and-incident-planning.md)
- [ADR 0008 — v2 Pre-RC security architecture closure](architecture/adr/0008-v2-pre-rc-security-closure.md)
- [ADR 0009 — Versioned v2 policy source and deterministic compiler](architecture/adr/0009-versioned-v2-policy-contract.md)

## Existing implementation and operations

- [Agent Security and Event Protocol](agent-security.md)
- [Agent Runtime Adapters](agent-adapters.md)
- [Agent Audit Integrity](agent-audit-integrity.md)
- [Policy Engine Core](policy-engine.md) — pure transport-neutral v1 profile decision core and its compatibility guarantees.
- [Policy-as-Code Tooling](policy-as-code.md) — validate active configuration, test policy decisions and explain matched rules with versioned JSON contracts.
- [MCP stdio proxy, capability leases and invocation-bound operator approval](mcp-proxy.md)
- [Stateless MCP Streamable HTTP](streamable-http.md) — v1.17 POST ingress, request-scoped SSE, Origin/Host validation, pinned `Mcp-Param` bindings and capability-bound subscriptions.
- [HTTP Security and Credential Providers](http-security-credentials.md) — v1.18 TLS, RFC 9728 metadata, RFC 7662 downstream OAuth introspection, separate audience-bound upstream credentials and credential-safe action receipt provenance.
- [v1-to-v2 Migration and Compatibility](migration-v1-to-v2.md) — v1.19 review-only migration plan, implicit defaults, wildcard review and no runtime compatibility enablement.
- [Operator Operations and Recovery](operations-and-recovery.md) — v1.19 trust-domain runbook, failure/recovery matrix, receipt reconciliation, key/token rotation and incident workflow.
- [v1.19 Performance Baseline](benchmarks/fvk-v2-ops-microbench.md) — synthetic policy, action receipt and HTTP transport p50/p95/max plus traced allocation peaks with explicit scope/limitations.
- [MCP Tool Descriptor Integrity](tool-descriptor-integrity.md) — v1.16 operator-reviewed canonical descriptors, live drift checks, re-pin and revocation.
- [Operator Action Receipt Ledger](action-receipt-ledger.md) — v1.15 intent/outcome receipts, operator-owned socket sink, HMAC checkpoints, verification and unresolved-action reconciliation.
- [Policy ledger lifecycle](policy-ledger-lifecycle.md)
- [Release and CI policy](release-policy.md)
- [Pre-major forward-compatibility audit template](release-audits/TEMPLATE.md)
