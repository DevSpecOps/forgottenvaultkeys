# Release and CI policy

ForgottenVaultKeys groups public releases around validated major checkpoints. Intermediate versions are development milestones, not individual PyPI/GitHub releases.

## Intermediate versions

Versions such as 1.2.0 through 1.7.0 may be merged into main after the internal validation gate passes. They are not tagged, published to PyPI or announced as GitHub Releases. Multiple intermediate changes accumulate until the next major release candidate, for example 2.0.0.

Run the internal gate from a clean checkout:

    bash scripts/validate-internal.sh

The gate runs the complete test suite on Python 3.9, 3.11 and 3.13; Ruff, mypy, Bandit, compileall and actionlint; source/wheel builds; Twine and wheel-content checks; clean no-dependency wheel installs on Python 3.9 and 3.13; FVK self-scan/SARIF; synchronous/asynchronous Agent Guard adapter and HMAC checkpoint/archive smoke tests; and an installed-wheel MCP stdio discovery, tools/call, resources/read, prompts/get, content filtering, policy-ledger checkpoint/archive/chain-verification and legacy compatibility smoke tests.

The internal gate is not a claim that every OS/CPU combination has been tested. Keep local validation comprehensive, report the exact OS/architecture/Python environments used, and do not weaken source tests or security checks. The complete hosted OS/architecture matrix is reserved for major release candidates.

## Major release candidates

A PR that changes the package version to X.0.0 is the release checkpoint:

1. Finish the feature set and internal validation.
2. Set pyproject.toml and fvk.__version__ to the same X.0.0.
3. Add the GitHub label major-release to the PR targeting main.
4. GitHub Actions runs the complete matrix: Ubuntu, Windows, macOS Intel x86_64, native Apple Silicon arm64, Python 3.9/3.13, static quality/security/wheel validation, workflow lint and self-scan/SARIF.
5. Merge only after every required job is successful. Infrastructure-only runner allocation cancellations are retried without dropping any OS/architecture gate.
6. Only after merge and final release validation, create and push tag vX.0.0. The release workflow rejects tags that are not X.0.0 or do not match package metadata.

An ordinary intermediate PR may produce a GitHub Actions run with the release-scope and dependent jobs marked skipped; no hosted runner is allocated and the full matrix is not dispatched. The workflow_dispatch entry remains available for an explicitly requested diagnostic full run; it does not authorize publishing an intermediate version.

## Current development line

The latest public package/GitHub release remains `v1.1.0`. Versions 1.2.0 through 1.7.0 are internal development milestones and remain unpublished. The next intended public release checkpoint is 2.0.0, subject to the major-release PR and full CI gate above. Public GitHub Action and pre-commit examples should continue to use `v1.1.0` until `v2.0.0` is published.
