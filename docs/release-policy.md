# Release and CI policy

ForgottenVaultKeys groups public releases around validated major checkpoints. Intermediate versions are development milestones, not individual PyPI/GitHub releases.

## Intermediate versions

Versions such as 1.2.0 through 1.19.0 may be merged into main after the internal validation gate passes. They are not tagged, published to PyPI or announced as GitHub Releases. Multiple intermediate changes accumulate until the next major release candidate, for example 2.0.0.

Run the internal gate from a clean checkout:

    bash scripts/validate-internal.sh

The gate runs the complete test suite on Python 3.9, 3.11 and 3.13, including Draft 2020-12 validation of the capability store/registry/lease/usage/clock and approval store/request/decision and action-ledger store/receipt/checkpoint schemas against positive and negative fixtures; Ruff, mypy, Bandit, compileall and actionlint; source/wheel builds; Twine and wheel-content checks; clean no-dependency wheel installs on Python 3.9 and 3.13; FVK self-scan/SARIF; synchronous/asynchronous Agent Guard adapter and HMAC checkpoint/archive smoke tests; and installed-wheel MCP stdio discovery, tools/call, resources/read, prompts/get, content filtering, policy-ledger checkpoint/archive/chain-verification, Policy-as-Code validate/test/explain, Trusted Policy Store install/verify, Capability Store init/issue/attenuate/verify/revoke and ancestor-revocation CLI smoke tests, approval CLI/store-schema/wheel-surface smoke checks, action-ledger store/receipt/checkpoint schema fixtures and CLI/wheel-surface smoke checks, legacy compatibility smoke tests, installed-wheel `mcp-http` CLI/import-surface checks, v1-to-v2 migration/remediation-plan schema and CLI safety tests, and operator performance benchmark smoke tests. Streamable HTTP protocol, framing, Origin/Host, CORS, descriptor/header binding, cancellation and subscription lifecycle tests remain part of the full source matrix.

The internal gate is not a claim that every OS/CPU combination has been tested. Keep local validation comprehensive, report the exact OS/architecture/Python environments used, and do not weaken source tests or security checks. The complete hosted OS/architecture matrix is reserved for major release candidates.

## Version numbering before 2.0.0

Use the existing `MAJOR.MINOR.PATCH` line; do not restart at `0.X.0`. The repository is already on the `1.x` compatibility line, and `2.0.0` is reserved for the supported Agent Security Gateway major transition.

- Each substantive internal product milestone advances the minor component: `1.10.0`, `1.11.0`, `1.12.0`, `1.13.0`, `1.14.0`, and so on. The minor component is an integer, not a decimal fraction (`1.9.0` is followed by `1.10.0`).
- `1.19.0` is the current planned final integration/RC-readiness milestone before `2.0.0`; it is a roadmap target, not a hard maximum. If engineering evidence reveals another independently valuable feature or required compatibility/security work, continue with `1.20.0`, `1.21.0`, etc. Do not force unfinished scope into `1.19.0` just to preserve a number.
- Keep patch versions (`1.11.1`, etc.) for necessary corrections to an already merged internal milestone when a separate correction is warranted. Do not create empty patch/minor bumps; if work can safely be included in the next planned milestone, do so.
- Intermediate `1.X.0` milestones are merged and fully validated internally but are not individually tagged, published to PyPI or announced as GitHub Releases. Only a fully validated `X.0.0` major checkpoint is public.

This convention keeps the public compatibility line understandable while allowing as many meaningful internal increments as the actual engineering work requires.

## Pre-major forward-compatibility and protocol audit

Before freezing any `X.0.0` release candidate, complete a dedicated forward-compatibility audit. This is a required release gate, separate from (and complementary to) the test/security matrix. Run it after the feature scope is stable but before applying `major-release` or starting the expensive hosted matrix. The purpose is to find compatibility changes that ordinary regression tests may not reveal because upstream standards, protocols, APIs or schemas have evolved.

The audit must look beyond the versions currently implemented. Review the latest stable specifications and, where authoritative roadmaps or dated drafts exist, changes expected to become effective during the planned support/release horizon. Check at least:

1. **Standards and protocols:** new revisions, changed negotiation/version selection, request versus notification semantics, new interaction patterns, required/optional fields, result discriminators, error semantics, defaults, deprecations and removed behavior.
2. **APIs and schemas:** schema/reference diffs, field types and constraints, enum/value additions, nullable/optional behavior, nested structures, extension points, serialization and validation rules.
3. **Compatibility:** old and new peers, mixed-version negotiation, downgrade/fallback behavior, wire compatibility, persisted data/event formats and migration requirements.
4. **Security:** relevant security advisories/CVEs, newly documented threats, trust-boundary changes, unsafe defaults, authentication/authorization changes and deprecated security mechanisms.
5. **Runtime and platform:** supported Python/runtime versions, OS and CPU/architecture changes, SDK/toolchain behavior, dependency lifecycle and packaging/install constraints.

Prefer primary sources: official specifications, schema repositories, release notes, deprecation notices, security advisories and vendor/platform support matrices. Record both the publication date and the effective/release date when they differ. Distinguish a published stable requirement from a draft or roadmap expectation; never present a draft as an implemented requirement. Record sources and the checked version/date so the audit can be reproduced.

Create `docs/release-audits/vX.0.0-compatibility.md` from [the audit template](release-audits/TEMPLATE.md). For each finding, record its source and version, changed behavior, affected FVK boundary/component, impact/severity, compatibility decision, implementation or explicit deferral, regression-test evidence and documentation impact. Record areas checked with no relevant changes too; an empty findings list must mean the review was performed, not that it was skipped.

Every applicable finding must be resolved before release-candidate freeze. A deferred item requires a written rationale, bounded impact, documented limitation and explicit release-owner acceptance; unresolved critical/high-impact compatibility or security findings are a no-go. Add regression tests for each fixed behavior, including valid and invalid wire shapes, old/new peer compatibility, negotiation/fallback and malformed inputs where relevant. Update user-facing docs and the changelog alongside the implementation.

After fixes, rerun the complete internal gate and then the full hosted OS/CPU/Python/security matrix described below. Revisit the audit if a relevant upstream specification changes or a late implementation change affects an audited boundary. Do not waive a compatibility finding by weakening tests, removing platform coverage or adding detector suppressions.

For intermediate versions, perform proportionate checks when a change touches a fast-moving or versioned standard, protocol, API, schema or runtime. Escalate to a focused source-backed compatibility review and add regression coverage, but do not trigger the expensive hosted major-release matrix solely for an intermediate version.

## Major release candidates

A PR that changes the package version to X.0.0 is the release checkpoint:

1. Finish the feature set and internal validation.
2. Set pyproject.toml and fvk.__version__ to the same X.0.0.
3. Add the GitHub label major-release to the PR targeting main.
4. For v2.0.0, GitHub Actions runs every supported combination: Linux x86_64, native Linux ARM64, Windows x86_64, macOS Intel x86_64 and native Apple Silicon ARM64 × Python 3.11, 3.12, 3.13, 3.14 and 3.15 (25 runtime cells), plus static quality/security/wheel/schema validation, workflow lint and self-scan/SARIF. The strict-mode adversarial integration suite runs on Linux with real separated UIDs and egress controls. v1 intermediate validation retains its current Python 3.9/3.11/3.13 internal lanes.
5. Merge only after every required job is successful. Infrastructure-only runner allocation cancellations are retried without dropping any OS/architecture gate.
6. Only after merge and final release validation, create and push tag vX.0.0. The release workflow rejects tags that are not X.0.0 or do not match package metadata.

An ordinary intermediate PR may produce a GitHub Actions run with the release-scope and dependent jobs marked skipped; no hosted runner is allocated and the full matrix is not dispatched. The workflow_dispatch entry remains available for an explicitly requested diagnostic full run; it does not authorize publishing an intermediate version.

## Current development line

The latest public package/GitHub release remains `v1.1.0`. Versions 1.2.0 through 1.19.0 are internal development milestones and remain unpublished. The next intended public release checkpoint is 2.0.0, subject to the major-release PR and full CI gate above. Public GitHub Action and pre-commit examples should continue to use `v1.1.0` until `v2.0.0` is published.
