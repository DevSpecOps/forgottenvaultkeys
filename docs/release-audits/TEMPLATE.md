# X.0.0 forward-compatibility audit

> Copy this file to `docs/release-audits/vX.0.0-compatibility.md` and replace all prompts. Do not mark the audit complete while required sections are blank.

## Audit metadata

- Target release: `X.0.0`
- Audit status: `NOT STARTED | IN PROGRESS | COMPLETE`
- Audit started/completed (UTC): `[dates]`
- Baseline commit / feature-scope freeze: `[commit]`
- Planned release/support horizon: `[dates or duration]`
- Reviewers: `[names/roles]`
- FVK components and boundaries in scope: `[list]`

## Sources and review coverage

Record authoritative sources, the exact specification/schema/runtime version reviewed, publication date, effective/release date (when different), access date and the areas checked. Include stable sources and clearly separated draft/roadmap sources.

| Area | Primary source and version | Published date | Effective/release date | Relevant change? | Notes |
|---|---|---|---|---|---|
| Standards / protocols | | | | | |
| API / schemas | | | | | |
| Compatibility / negotiation | | | | | |
| Security advisories | | | | | |
| Runtime / OS / CPU / toolchain | | | | | |
| Dependencies / packaging | | | | | |

## Findings register

Use one row per distinct behavior change. Add detail below the table for findings that need more context. Keep an explicit `No relevant change` result for reviewed areas without findings.

| ID | Source/version | Changed behavior | Affected component/boundary | Severity | Compatibility/security impact | Decision | Status |
|---|---|---|---|---|---|---|---|
| F-001 | | | | `CRITICAL / HIGH / MEDIUM / LOW / INFO` | | `FIX / ACCEPT / DEFER / NOT APPLICABLE` | `OPEN / FIXED / ACCEPTED / DEFERRED` |

### Finding details

For each finding:

- **Evidence:** exact source link, section/schema path and version.
- **Dates:** publication date and effective/release date, where they differ.
- **Old behavior → new behavior:** describe concrete wire/API/schema/runtime differences.
- **Impact:** affected users, peers, persisted formats, security boundaries and support commitments.
- **Decision:** fix, compatibility shim, migration, explicit acceptance or deferral, with rationale.
- **Implementation:** PR/commit/files, or why no code change is needed.
- **Regression evidence:** test names and commands covering positive, negative, malformed and compatibility cases as applicable.
- **Documentation:** changelog, operational docs, migration notes and known limitations updated.

## Compatibility scenarios

- [ ] Current supported peer/client behavior remains valid.
- [ ] New protocol/schema behavior is covered.
- [ ] Old/new version negotiation and fallback/downgrade are covered.
- [ ] Required versus optional fields, nullability and extension values are covered.
- [ ] Request/notification and client/server interaction boundaries are covered where applicable.
- [ ] Malformed and adversarial inputs fail safely without leaking payloads or secrets.
- [ ] Persisted data, event and policy-ledger compatibility is considered.
- [ ] Runtime, OS, CPU/architecture and packaging support are checked.
- [ ] Relevant security advisories and deprecations are dispositioned.

## Exit decision

- Critical findings open: `[count; must be 0]`
- High-impact findings open: `[count; must be 0 unless explicitly accepted by the release owner with rationale]`
- Medium/low findings accepted or deferred: `[IDs and rationale]`
- Regression tests added/updated: `[references]`
- Documentation/changelog updated: `[references]`
- Full internal gate log: `[path/result]`
- Full hosted major-release matrix run: `[run URL/result]`
- Release decision: `GO / NO-GO`
- Release-owner approval and date: `[approval]`

A `GO` decision requires all applicable findings to be fixed or explicitly accepted under the release policy, no unresolved critical/high-impact compatibility or security issues, passing regression evidence, and successful internal plus hosted major-release gates.
