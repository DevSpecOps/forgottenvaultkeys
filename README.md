# ForgottenVaultKeys (`fvk`)

[![CI (WinLinMac)](https://github.com)](https://github.com)
[![PyPI version](https://shields.io)](https://pypi.org)
[![Python versions](https://shields.io)](https://pypi.org)
[![Dependencies](https://shields.io)](https://github.com)
[![License: MIT](https://shields.io)](https://opensource.org)

**Zero-dependency secret scanner, 2D Markov false-positive suppressor, AST blast-radius analyzer, in-memory runtime vault injector, and cryptographic commit shield.**

**ForgottenVaultKeys** enforces deterministic secret hygiene across Linux, Windows, and macOS without introducing external dependencies. Full documentation and mathematical formulations are available in [THEORY.md](THEORY.md).

---

## Core Architecture

1. **2D Statistical Secret Detection (`ml_filter.py`):** Combines univariate Shannon entropy and a Laplace-smoothed Markov bigram model to suppress false positives on structured identifiers.
2. **AST Data-Flow Blast Radius (`blast_radius.py`):** Parses Python ASTs to build dependency graphs and distinguish unused keys from production-critical credentials.
3. **Out-of-Band Active Remediation (`scanner.py`):** Patches hardcoded secrets across `.py`, `.env`, and `.yml`/`.yaml` files, tightens file permissions, exports CSPRNG replacement secrets to `~/.fvk-vault/`, and generates history-purge scripts. <!-- fvk:ignore -->
4. **Zero-Disk Runtime Vault Injection (`runtime.py`):** Injects rotated credentials directly into child process RAM via `fvk run -- <command>`.
5. **Offline Cryptographic Hygiene Auditor (`auditor.py`):** Inspects JWT tokens and audits local developer keystores (`~/.ssh`, `~/.aws`).
6. **Merkle Commit Shield & Semantic Drift (`attestation.py`, `git_shield.py`):** Computes SHA-256 Merkle roots and embeds verifiable `FVK-Attested` trailers into Git commits.

---

## Installation & Quick Start

```bash
pip install forgottenvaultkeys
fvk --version
fvk --help
```

### Basic Scanning & CLI Usage
* **Scan working tree:** `fvk . --roast`
* **Audit Git history:** `fvk . --git-history --roast`
* **Inspect remote repository:** `fvk --remote https://github.com --roast`
* **Export SARIF v2.1.0:** `fvk . --sarif fvk-results.sarif`
* **AST Blast-Radius Analysis:** `fvk blast-radius .`
* **Active Remediation:** `fvk . --roast --remediate --secret-length 32`
* **Run with RAM Injection:** `fvk run -- python app.py`
* **Workstation Audit:** `fvk audit --max-age 90`
* **Git Commit Shield & Attestations:** `fvk shield --install`, `fvk attest . --out fvk-attestation.json`

---

## Programmatic Python Library API

**ForgottenVaultKeys** exposes a zero-dependency Python API (`fvk`) for CI/CD and custom tooling integration:

```python
from pathlib import Path
from fvk import (
    analyze_blast_radius,
    apply_remediation,
    export_sarif,
    generate_attestation,
    generate_strong_secret,
    scan_directory,
)

target = Path("./service")
findings = scan_directory(target, entropy_threshold=4.6, ll_threshold=-4.45)
if findings:
    export_sarif(findings, Path("fvk-results.sarif"))
    apply_remediation(findings, target, secret_len=32)
```

---

## Pre-Commit Integration

Add to your `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com
    rev: v0.2.0
    hooks:
      - id: forgotten-vault-keys
```

Run `pre-commit install` to activate.

---

## Citation & License

If you reference **ForgottenVaultKeys** in academic or engineering publications, please cite the software package as outlined in the repository. Released under the [MIT License](LICENSE).
