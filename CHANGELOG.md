# Changelog

All notable changes to ForgottenVaultKeys are documented here.

## [1.0.0] — 2026-12-28

### Added

- Deterministic pre-filtering for UUIDv4 identifiers, Git/SHA digests, lockfile integrity metadata, and SVG path geometry.
- Provider-token prefix normalization before payload entropy and Markov bigram scoring.
- Length-normalized Shannon entropy and Python AST / assignment-context scoring.
- Dependency-free `.fvk.toml` configuration with native `tomllib` and a Python 3.9–3.10 fallback parser.
- `fvk init`, `fvk baseline`, inline `# fvk:ignore`, `--staged`, and `--diff` workflows.
- SHA-256-only, atomically written finding baselines.
- Bounded `ProcessPoolExecutor` scanning and binary / oversized file filtering.
- Stable CLI exit codes, JSON output, redacted SARIF 2.1.0, and a composite GitHub Action.
- Reproducible synthetic Precision / Recall / latency benchmark reports.
- Python 3.9, 3.11, and 3.13 local validation, multi-platform CI matrix, and release build workflow.

### Changed

- Package version is now `1.0.0`; runtime dependencies remain empty.
- Python 3.9+ compatibility is explicitly tested.
- SARIF uses repository-relative paths and does not include matched secret values.
- Repository-tracked Python bytecode artifacts are removed.

### Security and compatibility notes

- Baselines contain hashes only, but SHA-256 is not encryption and weak values may be guessable offline.
- Synthetic benchmark results are not a production-corpus accuracy guarantee.
- The Python 3.9–3.10 TOML fallback supports the documented FVK configuration subset, not the full TOML specification.
- GitHub Action and pre-commit examples target the `v1.0.0` tag; the tag and public PyPI publication are release operations performed after the PR is accepted.
