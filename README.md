# ForgottenVaultKeys (`fvk`)

[![CI](https://github.com/DevSpecOps/forgottenvaultkeys/actions/workflows/ci.yml/badge.svg)](https://github.com/DevSpecOps/forgottenvaultkeys/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/forgottenvaultkeys)](https://pypi.org/project/forgottenvaultkeys/)
[![Python](https://img.shields.io/pypi/pyversions/forgottenvaultkeys)](https://pypi.org/project/forgottenvaultkeys/)
[![License](https://img.shields.io/pypi/l/forgottenvaultkeys)](LICENSE)

**A zero-runtime-dependency secret scanner, explainable findings engine, policy governance toolkit, transport-neutral agent policy engine, AI-agent security guard and MCP stdio policy proxy for Python 3.9+.**

ForgottenVaultKeys scans source trees, staged Git changes and Git history; detects hardcoded credentials and high-entropy values; provides local policy governance, explainable finding evidence, secret-free finding baselines, SARIF output, pre-commit integration, a ready-to-use GitHub Action and a local HMAC-audited gate for AI-agent payloads.

> **Zero-Dependency is a release invariant:** `dependencies = []` in package metadata and the `fvk` runtime imports only the Python standard library. Build and development tools are separate from runtime requirements.

Project documentation and the accepted v2.0.0 Agent Security Gateway architecture baseline are indexed in [docs/README.md](docs/README.md). The unreleased v2 development source tree now contains an `fvk policy v2` source validator, deterministic compiler, digest verifier, offline decision explainer, digest-bound fixture runner and Linux strict-mode immutable compiled-policy trust root with independent semantic/store pins. This preview is not part of the published v1.19.0 package; it does not yet authenticate runtime identities, issue capability leases or enforce policy in the MCP gateway. The v1.19.0 release remains the supported Python 3.9+ line.

## Why FVK

- **No runtime dependency tree.** It does not install or import NumPy, PyYAML, Click, Pydantic, or other third-party runtime packages.
- **Fast feedback.** Scan a working tree, only staged additions, or additions against a chosen Git revision.
- **Two-stage statistical filter.** Deterministic noise filters run before token-payload entropy and bigram Markov scoring.
- **Policy without a framework.** `.fvk.toml`, inline suppressions and a SHA-256-only baseline use the standard library.
- **CI-friendly output.** JSON and SARIF 2.1.0 reports redact displayed credential values. Exit codes are stable: `0`, `1`, and `2`.
- **Scales to larger repositories.** Files can be scanned with a bounded `ProcessPoolExecutor` worker pool.

## Install

```bash
python -m pip install forgottenvaultkeys
fvk --version
```

FVK supports Python 3.9 and newer. The distribution declares an empty runtime dependency list. A normal installation does not need a third-party Python package to run FVK.

## Quick start

```bash
# Scan the current repository
fvk .

# Scan only staged additions (useful in pre-commit and CI)
fvk --staged

# Scan additions relative to a Git revision
fvk --diff origin/main

# Emit machine-readable JSON or SARIF
fvk . --json
fvk . --sarif fvk-results.sarif
```

A finding exits with status `1`; a clean scan exits with `0`. Invalid configuration, unreadable scan targets, or Git execution errors exit with `2`. `--quiet` suppresses human-readable output without changing the exit status.

## Project policy: `fvk init`

Run once from the repository root:

```bash
fvk init
```

The command creates `.fvk.toml`, adds `.fvk-cache/` to `.gitignore`, and adds the FVK hook to `.pre-commit-config.yaml`. Existing configuration is preserved; an existing `.fvk.toml` is never overwritten.

Example policy:

```toml
[scan]
entropy_threshold = 4.6
normalized_entropy_threshold = 0.72
ll_threshold = -4.45
workers = 0                 # 0 = automatic, bounded to 8 processes
parallel_threshold = 128
max_file_size = 2000000
exclude_dirs = [".git", ".mycodex", ".venv", "venv", "node_modules", ".fvk-cache"]
exclude_files = [".fvk-baseline.json"]

[baseline]
path = ".fvk-baseline.json"
```

Unknown sections and keys, incorrect types and invalid values are rejected rather than silently ignored. Python 3.11+ uses the standard-library `tomllib` parser. Python 3.9–3.10 use a small built-in parser for the documented FVK configuration subset (tables, strings, arrays, numbers and booleans); it is not intended to be a general-purpose TOML implementation.

### Inline suppression

Suppress a line with a visible source comment:

```python
TEST_API_TOKEN = "synthetic-fixture-value"  # fvk:ignore reason="non-production test fixture"
```

The directive is also recognized in common `//`, `--` and HTML comment forms. Include a short reason so code review can distinguish an intentional fixture from an accidental suppression. `fvk explain --why-not path/to/file.py` reports ignored line numbers and flags directives that do not provide a reason; it never echoes the comment text.

### Time-bounded policy suppressions

For exceptions that need to be shared and reviewed, add a `[[suppressions]]` entry to `.fvk.toml`:

```toml
[[suppressions]]
fingerprint = "<64 lowercase SHA-256 hex characters>"
reason = "Documented non-production integration fixture"
owner = "platform-security"
expires = "2027-03-01"
```

All four fields are mandatory. Copy the full fingerprint from `fvk . --json` or `fvk explain <finding-id> --json`; the normal human-readable output intentionally shows only the short ID. An exception remains active through its expiry date and stops suppressing findings the following day. Duplicate fingerprints, unknown keys and invalid dates are rejected. The Python 3.9–3.10 fallback parser supports these documented array tables without adding a TOML dependency.

Audit exceptions against the current repository:

```bash
fvk policy audit .
fvk policy audit . --strict --warning-days 30
fvk policy audit . --json
```

The audit reports expired, expiring and stale entries. Expired entries fail with exit code `1` and no longer hide their findings. By default, expiring and stale entries are warnings; `--strict` makes them fail too. Invalid policy or scan errors return `2`.

## Safe baseline for existing repositories

Legacy repositories may already contain findings. Create a baseline once:

```bash
fvk baseline .
```

The generated `.fvk-baseline.json` contains only unique SHA-256 fingerprints. It does **not** contain source snippets, token values, filenames or line numbers. Normal scans suppress findings whose fingerprint is already present; new findings still fail the scan.

FVK refuses to overwrite an existing baseline. Review a proposed replacement and explicitly use `--force` when regenerating it:

```bash
fvk baseline . --force
```

**Security note:** SHA-256 is a one-way hash, not encryption. A fingerprint derived from a weak, guessable value may still be vulnerable to offline guessing. Keep baselines in trusted repositories, protect access to them, and do not treat a baseline as a safe place to store secrets. The baseline intentionally records only hashes, but those hashes are still security metadata.

Use `--no-baseline` to show all findings, including existing baseline entries.

## Detection model

FVK runs deterministic noise reduction before its statistical filter:

1. UUIDv4 values and standalone 40-/64-character hexadecimal digests (including `sha256:` forms) are excluded from entropy scoring.
2. Known package-lock integrity/checksum fields are treated as build metadata rather than secret candidates. Common lockfiles include `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `Pipfile.lock`, `Cargo.lock` and `composer.lock`.
3. Known provider markers such as `ghp_`, `github_pat_`, `AKIA`, `sk-`, `sk-proj-`, `xoxb-`, `npm_`, `glpat-`, `hf_` and JWT's `eyJ` prefix are removed before payload entropy and bigram scoring. The detector still retains the complete source context for its fingerprint.
4. The payload is evaluated using Shannon entropy normalized by string length, (H/\log_2(L)), and a first-order bigram log-likelihood model. Names such as `secret`, `token`, `password`, `dsn`, `api_key` and `credential` strengthen the contextual score.

The default normalized-entropy gate applies to candidates of at least 12 characters. It is a heuristic filter, not a proof that a value is or is not a secret. The exact scoring gates and limitations are documented in [THEORY.md](THEORY.md).

FVK skips binary files (including files containing NUL bytes), known binary extensions and files above the configured size limit. An unreadable file or failed Git operation is an error (`2`), not a clean result.

## Explainable findings and scan coverage

Human-readable scan output includes a short deterministic finding ID. Explain the evidence and recommended action without printing the candidate value:

```bash
fvk .
fvk explain <finding-id>
fvk explain <finding-id> src/settings.py --root . --json
```

For a file where a value was expected to be detected, ask FVK why it was not reported:

```bash
fvk explain --why-not path/to/settings.py --root .
fvk explain --why-not path/to/settings.py --root . --json
```

Coverage explanations distinguish configured exclusions, known binary extensions, NUL bytes, invalid UTF-8, size limits, inline ignores, baseline matches and active policy suppressions. A clean result means only that the configured detectors did not report a finding; **it is not proof that a file or repository contains no secrets**. Statistical evidence includes entropy, normalized entropy, Markov likelihood and context indicators, but never includes the candidate payload. Confidence labels are qualitative triage signals, not calibrated probabilities or an accuracy guarantee. SHA-256 fingerprints remain security metadata and may be vulnerable to offline guessing when derived from weak values.

## Local AI-agent security guard and runtime adapters (v1.4)

FVK Agent Guard inspects untrusted agent content before it is passed to an agent or tool. It accepts UTF-8 text on stdin, scans it in memory with the existing FVK detectors, makes an `allow`, `warn` or `block` decision, and appends a tamper-evident event to a local JSONL ledger. The framework-neutral Python adapter introduced in v1.3 provides boundary enforcement and synchronous/asynchronous tool wrappers; v1.4 extends it with bounded stream inspection, signed audit checkpoints, and crash-recoverable ledger rotation.

```bash
# Inspect incoming prompt/context before the model receives it.
printf '%s' "$PROMPT" | fvk agent-guard inspect --stage input_context --agent codex --session "$SESSION_ID" --json

# Inspect serialized tool arguments before invoking the tool.
printf '%s' "$TOOL_ARGUMENTS_JSON" | fvk agent-guard inspect --stage tool_arguments --agent claude-code --session "$SESSION_ID"

# Inspect tool results or command output before returning them to the agent.
printf '%s' "$TOOL_RESULT" | fvk agent-guard inspect --stage tool_result --agent cursor --session "$SESSION_ID"
printf '%s' "$COMMAND_OUTPUT" | fvk agent-guard inspect --stage command_output --agent codex --session "$SESSION_ID"

# Verify the local HMAC-authenticated event chain.
fvk agent-guard verify --json
```

`inspect` exits `0` when allowed or warned, `1` when the default blocking policy finds a secret, and `2` on an inspection/policy/audit error. An adapter must stop the corresponding model/tool transition when the result is blocked or an error occurs. The default policy is `block`; select `warn` or `audit` only when the surrounding workflow explicitly accepts that trade-off:

```toml
[agent_guard]
mode = "block"           # block | warn | audit
max_payload_bytes = 1000000
```

The event schema is versioned as `fvk.agent-guard.event.v1`. The JSONL record stores stage, agent/session labels, decision, rule IDs, short finding IDs and a keyed HMAC of the inspected payload. It never stores the raw prompt, tool arguments or tool output. Records are chained by HMAC and can be checked with `fvk agent-guard verify`. The local 32-byte key is created in `.fvk-cache/agent-guard.key` with restrictive POSIX permissions; the log and temporary atomic lock directory are also kept in `.fvk-cache/`, which is Git-ignored. The cache is local to the host/user profile, not a shared or remote audit service.

### Framework-neutral Python adapter (v1.3 API, extended in v1.4)

```python
from pathlib import Path
from fvk import AgentGuardAdapter

guard = AgentGuardAdapter(Path("."), agent_id="codex", session_id="opaque-run-id")
guard.enforce("input_context", prompt)  # before the model receives context

@guard.guard_tool
def search_docs(query: str) -> dict:
    return {"matches": ["guide.md"]}

result = search_docs("deployment guide")  # arguments and result are audited
# Check command output before putting it back into agent context.
guard.enforce("command_output", command_output)
```

`guard_tool` supports synchronous functions, asynchronous functions and bound instance methods. It binds and checks named arguments (including defaults) before execution, and inspects returned values and exception output before they reach the caller. Version 1.4 adds synchronous and asynchronous text/byte generator handling: the complete bounded stream is buffered and inspected before the first chunk is released, so secrets split across chunk boundaries are detected. This is intentionally not low-latency token streaming. Audit checkpoints, ledger archival and crash-recoverable rotation are documented in [Agent Guard Streaming and Audit Integrity](docs/agent-audit-integrity.md). `AgentGuardBlockedError` contains only the stage and safe finding metadata; policy, serialization or audit errors fail closed. Structured data is flattened deterministically while preserving string contents verbatim. See [Agent Guard Runtime Adapters](docs/agent-adapters.md) for lifecycle and serialization details.

### Trust boundary and limitations

Agent Guard is a secret-leak detection gate, not a prompt-injection classifier, malware sandbox, tool permission system or guarantee that all credentials are detected. Its detection coverage is limited by the configured FVK patterns and entropy/Markov heuristics. Agent Guard deliberately does not load repository-trained adaptive Markov profiles at this trust boundary. Inline `fvk:ignore` directives, baselines and policy suppressions do not bypass Agent Guard inspection. The payload is inspected in process memory and is not written to a temporary file, but Python cannot guarantee secure erasure of memory copies.

The audit ledger detects modified events and internal gaps while its local HMAC key remains protected. The surviving key makes deletion or truncation-to-empty of the log detectable, but a local hash chain cannot detect truncation of a valid tail or deletion of both the log and key without an independently stored checkpoint. Appends re-verify the current ledger, so append cost increases with ledger length. A process or attacker running as the same OS user may be able to read that key, modify the guard, or bypass the adapter; use OS isolation and least privilege for adversarial agent execution. Back up the JSONL log and key together when preserving verifiability. If the key is lost, the existing log cannot be verified; do not silently replace a missing key. Keep session labels opaque and avoid embedding user-identifying values.

See [Agent Guard Streaming and Audit Integrity](docs/agent-audit-integrity.md) and [Agent Security and Event Protocol](docs/agent-security.md) for the [versioned JSON Schema](fvk/schemas/fvk.agent-guard.event.v1.schema.json), threat model, adapter contract and measured local overhead. The 25-payload microbenchmark measured about 11.7 ms per full guard inspection on the MacBook Pro i9-backed container; see [benchmark results](docs/benchmarks/fvk-agent-guard-hyperfine.json).

### MCP stdio bridge, capability leases and operator approval (v1.14)

```bash
fvk mcp-proxy --root . --agent codex --profile read_only -- python -m example_mcp_server

# Verify and summarize payload-free Agent Guard + MCP policy decisions.
fvk agent-guard verify --json
fvk agent-guard report --json
fvk agent-guard export --out /secure/audit/agent-guard.jsonl --policy-out /secure/audit/mcp-policy.jsonl
fvk agent-guard policy-verify-chain --root . \
  --segment /secure/audit/mcp-policy-000001.jsonl /secure/audit/mcp-policy-000001.checkpoint.json
```

The SDK-free stdio bridge checks MCP `tools/call`, `resources/read` and `prompts/get` requests before forwarding, then inspects their responses before release. v1.10 extracts the existing case-sensitive profile rules into the reusable, transport-neutral `ProfilePolicyEngine`; this is the v1 glob-policy core, not yet the v2 capability/lease authorization model. v1.11 adds `fvk policy validate`, `fvk policy test` and `fvk policy explain` with versioned profile/test schemas and deterministic JSON output; see [Policy-as-Code Tooling](docs/policy-as-code.md). v1.12 adds an immutable operator-controlled policy bundle with an independently pinned SHA-256 digest and fail-closed strict MCP startup; see [Trusted Policy Store](docs/policy-trust-store.md). v1.13 adds operator-issued task-scoped capability leases with exact MCP action grants, bounded argument constraints, expiry, use/rate budgets, revocation and attenuation-only delegation; see [Capability Leases](docs/capability-leases.md). v1.14 adds independent invocation-bound operator approval for leases marked `approval = "required"`: an operator-owned POSIX inbox, a separate TTY-only approve/deny CLI with full digest confirmation, one-use decisions, bounded wait and post-approval lease/revocation revalidation. Approval is never inferred from agent chat, MCP Elicitation or `inputResponses`; the full semantic MCP request context is cryptographically bound to the challenge. See [the approval operations guide](docs/capability-leases.md#invocation-bound-operator-approval-v114). v1.15 adds the operator-owned [Action Receipt Ledger](docs/action-receipt-ledger.md): intent and checkpoint before upstream forwarding, outcome and checkpoint before releasing a response, payload-free keyed request/response digests, operator verification and explicit unresolved-intent reconciliation. The local receipt/checkpoint store is not writable by the gateway or agent and detects post-commit tampering, but trusts the gateway to submit truthful events; it is not remote WORM storage and does not protect against operator/root/host compromise. v1.16 adds [operator-reviewed canonical MCP tool descriptor pins](docs/tool-descriptor-integrity.md): full descriptor/schema/extension fingerprints bound to server, protocol, trusted policy and capability registry; live `tools/list` refresh before each `tools/call`; list filtering, immediate operator revocation and descriptor-digest binding in new action receipts. Descriptor pins do not attest the upstream binary and remain an additional control beside capability constraints and human approval. v1.17 adds a stateless [MCP Streamable HTTP ingress](docs/streamable-http.md) reusing the same trusted-policy, capability lease, invocation approval, descriptor pin and action receipt gates. It is POST-only, supports request-scoped JSON/SSE and notifications, cancels upstream work on disconnect, validates Origin/Host and defaults to loopback. It does not create MCP sessions or support GET/SSE replay. v1.18 adds [TLS, OAuth resource authentication and audience-bound upstream credential providers](docs/http-security-credentials.md): remote binds require all three security boundaries; enabling OAuth on loopback also requires listener TLS, while plain HTTP is limited to unauthenticated loopback mode. Downstream tokens are never forwarded to upstream servers. v1.19 adds a dry-run-only [v1-to-v2 migration review plan](docs/migration-v1-to-v2.md), a secret-free [incident remediation planner](docs/operations-and-recovery.md#secret-incident-workflow), and [operator recovery procedures](docs/operations-and-recovery.md). Migration artifacts are non-executable and do not mint leases; wildcard grants require explicit operator review. `python scripts/benchmark_v2.py --json benchmark.json` measures policy, receipt and HTTP transport microbenchmarks with p50/p95/max and allocation peaks, without claiming a production SLA. For MCP 2026-07-28, per-request metadata is read from `params._meta`; MRTR `inputResponses` are scanned before forwarding, while server-owned `requestState` remains opaque and is passed through unchanged. `InputRequiredResult` and its `inputRequests` are validated against the originating method and the client capabilities declared for that request. The bridge also scans content-bearing catalogues and logging notifications, filters tool/resource/prompt listings by profile, enforces resource URI restrictions on embedded resource links in prompt/tool results, and supports separate MCP request/response enforcement modes. v1.9 adds request cancellation, active progress-token correlation, inspected/rate-limited progress notifications, and configurable idle plus hard request deadlines; long-lived `subscriptions/listen` streams are exempt from those deadlines. Policy records contain only keyed target digests and safe metadata, never raw URIs, prompt names, arguments or result content. v1.6 adds signed segment anchors/checkpoints, crash-recoverable archival, automatic fail-closed rotation to an operator-provisioned external directory and whole-history chain verification. Existing MCP event records remain unchanged; archives are never auto-deleted. See [MCP stdio Proxy and Policy Profiles](docs/mcp-proxy.md), [Policy Engine Core](docs/policy-engine.md) and [MCP Policy Ledger Lifecycle](docs/policy-ledger-lifecycle.md) for the operational and security contract.

## Incremental Git scanning

```bash
# Only index/staged additions
fvk --staged

# Added lines relative to a local or remote ref
fvk --diff origin/main
```

Deleted lines are not scanned by these incremental modes. Use `fvk . --git-history` when you need to search committed history for credentials that were later removed. Git must be installed and available on `PATH`.

## Parallel scanning

Repositories with at least `parallel_threshold` candidate files can use `ProcessPoolExecutor`. `workers = 0` selects an automatic worker count; FVK caps the pool at eight processes to avoid oversubscribing large CI runners. Set `workers = 1` for deterministic single-process execution or benchmark both modes for your repository.

## JSON and SARIF reporting

```bash
fvk . --json > fvk-results.json
fvk . --sarif fvk-results.sarif
```

SARIF uses version `2.1.0` and repository-relative artifact paths. Finding snippets in JSON/human output are redacted; SARIF messages contain rule descriptions rather than the matched secret. Do not publish scan reports indiscriminately: file paths, rule IDs and SHA-256 fingerprints are still security metadata.

## GitHub Action

The latest public action reference remains `v1.1.0`; intermediate versions `v1.2.0`–`v1.19.0` are internal milestones and are not published as separate tags. The public action reference advances at the next major checkpoint (`v2.0.0`).

```yaml
name: Secret Scan

on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  fvk:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: DevSpecOps/forgottenvaultkeys@v1.1.0
        with:
          scan-path: .
          sarif-file: fvk-results.sarif
          fail-on-findings: "true"
```

The composite action installs the checked-out package with `pip install --no-deps`, writes a SARIF report, uploads it to GitHub Code Scanning, and then enforces the FVK exit code. The calling workflow needs `security-events: write` for SARIF upload. Set `fail-on-findings: "false"` to publish findings without failing the job; configuration and execution errors still fail.

## pre-commit

`fvk init` adds the hook automatically. The equivalent manual configuration is:

```yaml
repos:
  - repo: https://github.com/DevSpecOps/forgottenvaultkeys
    rev: v1.1.0
    hooks:
      - id: forgotten-vault-keys
```

The hook scans staged additions, not every file in the worktree.

## Reproducible benchmark

Run the synthetic labelled benchmark with a fixed seed:

```bash
python scripts/benchmark.py --samples 1000 --seed 42 --runs 3 --workers 4 --json benchmark.json
```

A reference run in the development container (Python 3.11.18, Debian/Linux, seed `42`, three measured runs) produced:

| Mode | Labelled files | Precision | Recall | Median latency | Throughput |
|---|---:|---:|---:|---:|---:|
| Single process | 1,001 | 100.00% | 100.00% | 254.739 ms | 3,930 files/s |
| 4 processes | 1,001 | 100.00% | 100.00% | 103.537 ms | 9,668 files/s |

A second single-process run with seed `43` also measured 100.00% precision and 100.00% recall (240.856 ms median). The synthetic set contained 500 labelled positive files and 501 negatives, including natural-language text, UUIDs, SHA digests, lockfile integrity values and SVG geometry. These measurements are reproducible for a given seed and environment, but **they are not a representative real-world corpus and do not establish production-wide 100% precision or recall**. Benchmark your own labelled repository corpus before setting an accuracy SLA. Timings are machine-dependent.

## Python API

```python
from pathlib import Path
from fvk import (
    scan_directory,
    export_sarif,
    length_normalized_entropy,
    explain_finding,
    explain_why_not,
    audit_suppressions,
)

findings = scan_directory(Path("./service"))
if findings:
    export_sarif(findings, Path("fvk-results.sarif"))
```

The package also exposes the existing AST blast-radius analysis, local Markov profile training, runtime environment injection, workstation audit, cryptographic agility audit, canary generation and Git attestation helpers. See the `fvk` modules and [THEORY.md](THEORY.md) for details.

## Canary signing key

`fvk canary` generates an AWS-shaped decoy marker. Set `FVK_CANARY_SIGNING_KEY` to a persistent secret when canaries must be verified across runs. Without it, generation uses an ephemeral random key; `fvk canary --inspect` can still decode the marker and date but explicitly reports that the MAC was not verified. The short tag is an integrity hint, not an authentication mechanism.

## Remediation safety

`--remediate` modifies source files and can generate a separate Git-history purge script. Review every proposed edit and generated script before using it. Rotating a string in a repository does not rotate the corresponding credential at its provider; revoke/rotate the real credential independently. Git-history rewriting and force-pushing can disrupt collaborators and must be planned with repository owners.

## Development and release validation

The GitHub CI matrix exercises Python 3.9 and 3.13 on Linux, Windows, macOS Intel (`x86_64`) and macOS Apple Silicon (`arm64`). Native macOS jobs assert their CPU architecture before testing; both Apple Silicon Python versions run sequentially in one `macos-15` job on the same native M1 runner, requiring only one hosted ARM runner allocation per workflow run. The repository self-scan waits for this combined ARM64 gate, the general platform matrix and the static/wheel gate. CI also verifies that installed package metadata declares no runtime requirements, runs tests and static/security checks, builds wheel and source distributions, and installs the wheel with `--no-deps`. Build/test/lint tools are development dependencies only; the schema-contract tests use the development-only `jsonschema` validator and do not add a runtime dependency.

See [CHANGELOG.md](CHANGELOG.md) for release history. Released under the [MIT License](LICENSE).
