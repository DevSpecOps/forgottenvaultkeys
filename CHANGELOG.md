# Changelog

All notable changes to ForgottenVaultKeys are documented here.

## [1.1.0] — 2026-12-28

### Added

- Explainable finding records with stable short IDs, secret-safe detector evidence, statistical metrics and remediation guidance.
- `fvk explain <finding-id>` for detailed detection rationale without exposing candidate values.
- `fvk explain --why-not <file>` for scan coverage, binary/size/encoding exclusions, inline-ignore, baseline and policy suppression explanations.
- Owner-attributed, reasoned and expiring `[[suppressions]]` policy entries in `.fvk.toml`.
- `fvk policy audit` to report active, expiring, expired and stale policy exceptions; expired exceptions no longer suppress findings.
- Python 3.9–3.10 fallback parser support for the documented suppression array-table syntax.

### Changed

- Human-readable finding output includes a short finding ID, and SARIF reports the current package version.
- FVK-generated pre-commit configuration pins the current release version.
- Runtime dependencies remain empty; the new governance and explanation modules use only the Python standard library.

### Security notes

- Finding evidence does not include candidate payloads. Full SHA-256 fingerprints remain security metadata and can be subject to offline guessing when derived from weak values.
- `explain --why-not` reports detector coverage and exclusions; a clean scan is not proof that a file is secret-free.
- Policy suppressions expire inclusively on their configured date; they stop suppressing findings on the following day. Baselines are independent and can still suppress fingerprints separately.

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
- The `v1.0.0` tag was published to PyPI after all release validation jobs passed; see the GitHub v1.0.0 release page.
