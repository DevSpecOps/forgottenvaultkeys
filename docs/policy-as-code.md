# Policy-as-Code Tooling (v1.11)

**Introduced in:** 1.11.0 internal milestone
**Policy engine:** `fvk.policy_engine.ProfilePolicyEngine`
**Runtime dependencies:** none

v1.11 adds an operator workflow for validating and testing the existing v1 agent policy profiles. All commands use the same `.fvk.toml` file loaded by the MCP stdio proxy and the same `ProfilePolicyEngine` evaluator. No second runtime configuration format is introduced.

## Commands

### Validate the active policy

```bash
# Validate every profile and show a concise summary.
fvk policy validate .

# Validate the sample policy bundled with the docs.
fvk policy validate docs/examples/policy-project

# Validate the project and emit stable JSON, including the normalized policy projection.
fvk policy validate --json

# Focus the human/report summary on one profile; the complete .fvk.toml is still validated.
fvk policy validate --profile read_only --json
```

`validate` uses `fvk.config.load_config`, which remains authoritative for TOML parsing, unknown-key rejection, defaults, pattern syntax, duplicate entries, profile count, modes and payload limits. It then constructs the shared engine for every configured profile. A malformed or unknown setting is an error; the validator does not silently repair a profile.

The JSON report uses `fvk.policy-validation-report.v1`. Its `policy` member is a deterministic normalized projection with schema ID `fvk.agent-guard.profiles.v1`, described by [the versioned profile schema](../fvk/schemas/fvk.agent-guard.profiles.v1.schema.json). This JSON projection is for tooling/interchange; `.fvk.toml` remains the active runtime source. `--profile` narrows the summaries and warnings, but does not skip validation of other configured profiles. The normalized `policy` object intentionally contains the profile pattern values; protect validation JSON artifacts as you would the source `.fvk.toml`.

Warn/audit inspection modes are reported as warnings because they intentionally permit content that strict block mode would stop. They are not invalid configuration: operators may deliberately choose those modes.

### Test a policy before deployment

```bash
fvk policy test --root docs/examples/policy-project --tests docs/examples/policy-tests.json

# Stable JSON for CI and automation.
fvk policy test --root docs/examples/policy-project --tests docs/examples/policy-tests.json --json
```

A suite is JSON with schema marker `fvk.policy-tests.v1` and `schema_version: 1`. Each case has a unique ID, a configured profile, a subject kind (`agent`, `tool`, `resource` or `prompt`), a target identifier and an exact expected decision tuple:

```json
{
  "schema": "fvk.policy-tests.v1",
  "schema_version": 1,
  "tests": [
    {
      "id": "read-file-is-allowed",
      "profile": "read_only",
      "kind": "tool",
      "target": "read_file",
      "expect": {
        "decision": "allow",
        "reason": "profile_allow",
        "matched_pattern": "read_*"
      }
    }
  ]
}
```

The complete contract is [fvk.policy-tests.v1.schema.json](../fvk/schemas/fvk.policy-tests.v1.schema.json). A complete [sample `.fvk.toml`](examples/policy-project/.fvk.toml) and [sample suite](examples/policy-tests.json) are bundled together and can be run with the commands above. The CLI also enforces additional semantic constraints that JSON Schema cannot conveniently express, including reason/decision consistency, known profile references, per-kind identifier limits and unique test IDs.

Test suites are data only. FVK never executes a target, starts an MCP server, expands a glob against the filesystem, or sends a request. Files are limited to 1 MiB and 1,000 cases; duplicate JSON object keys, non-finite numbers, unknown fields, unsupported schema versions, symlinks and malformed identifiers are rejected. Test reports do not include a raw target field. They do include the expected and matched patterns as decision evidence; with an exact-match policy rule, a matched pattern can itself equal the target. Protect JSON artifacts accordingly.

Exit codes:

| Code | Meaning |
|---:|---|
| `0` | Every policy test matched its expected decision tuple |
| `1` | At least one valid test case produced an unexpected decision/reason/pattern |
| `2` | Configuration, suite format, schema version or input validation error |

A failed test is not a malformed suite: it is a useful policy regression result and returns `1`, while invalid input returns `2`.

### Explain an individual decision

```bash
# Explain the rule selected for a tool.
fvk policy explain --root docs/examples/policy-project --profile read_only --kind tool --target read_file

# Include the v1 agent/profile selection check and return JSON.
fvk policy explain \
  --root docs/examples/policy-project \
  --profile read_only \
  --kind resource \
  --target file:///workspace/README.md \
  --agent codex \
  --json
```

`--profile` is optional and defaults to `agent_guard.default_profile`. `--kind` is one of `agent`, `tool`, `resource` or `prompt`. The `--target` is interpreted as an identifier, not as a command or path to execute. For tool/resource/prompt explanations, `--agent` optionally adds the profile's agent-pattern check; if that agent does not match, the effective decision is deny even when the target itself is allowed. `kind=agent` evaluates the target as the agent identifier directly.

The JSON report uses `fvk.policy-explanation.v1` and contains the requested target and matched pattern. Treat it as operator-visible data: resource URIs and tool names may be sensitive in terminal recordings or CI artifacts. The report explicitly reminds operators that the legacy v1 `agent_id` is a profile-selection label, not authentication of the process or principal.

Exit code `0` means the effective decision is allow, `1` means deny, and `2` means invalid input/configuration.

## Deterministic output contract

All three commands support `--json`. Reports use stable schema markers, sorted JSON keys, stable array ordering, no timestamps, no absolute project paths and no environment-specific data. Test cases retain their authored order; profile summaries are sorted by profile name. Error reports use `fvk.policy-tool-error.v1` and omit tracebacks and input bytes.

The normalized `fvk.agent-guard.profiles.v1` projection and the `fvk.policy-tests.v1` suite schema are versioned independently. Breaking format changes require a new schema ID/version; tooling must reject an unknown version rather than guess or silently reinterpret it.

## Trusted policy distribution

v1.12 adds `fvk policy trust install` and `fvk policy trust verify`, plus strict MCP stdio startup options (`--trusted-policy-store`, `--trusted-policy-sha256`, `--require-trusted-policy`). This is an additive trust-root workflow; it does not change legacy workspace-policy behavior unless strict startup is requested. See [Trusted Policy Store](policy-trust-store.md) for OS identity, directory permission, independent digest pinning, platform support and fail-closed behavior.

## Responsibility and security boundaries

- `.fvk.toml` is still parsed and validated by `fvk.config`.
- `ProfilePolicyEngine` remains the only evaluator for v1 profile allow/deny decisions.
- CLI/report code does not perform authorization at runtime; the MCP proxy continues enforcing every relevant request and response boundary and durably recording decisions.
- The tools do not issue capability leases, validate argument constraints, obtain human approvals or claim a trusted identity. Those are later v2 milestones.
- `policy test` does not prove that an agent uses the gateway or cannot bypass it by launching the upstream server directly. Host isolation and launcher controls remain necessary.

Run the full `scripts/validate-internal.sh` gate for release validation. Policy tests complement the regression suite; they do not replace it or relax cross-platform/security gates.
