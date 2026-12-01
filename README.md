# ForgottenVaultKeys (`fvk`)

> **Stopping & remediating Idiot-in-the-Middle before and after push.**

While tech headlines speculate about frontier AI models or planetary-scale quantum computers breaking RSA-2048 and lattice-based cryptography, **over 99% of real-world breaches still occur via the *Idiot-in-the-Middle (IitM)* attack vector**:
* `.env` files and cloud credentials accidentally pushed to public repositories;
* Weak hardcoded passwords (`password`, `qwerty`, `123456`) left in staging configs;
* `chmod 777` applied "temporarily" to fix a deployment blocker; <!-- fvk:ignore -->
* Redis, PostgreSQL, or Elasticsearch instances bound to `0.0.0.0` without authentication.

**ForgottenVaultKeys** is a zero-dependency CLI scanner, `pre-commit` guardrail, and **active remediation engine** that not only detects leaks in local files and pushed Git histories, but immediately patches code, exports 4-class CSPRNG replacement secrets outside Git, and generates history-purge scripts.

*(For a formal analysis of why asymptotic cryptographic breakthroughs rarely translate into practical threat models—and why operational hygiene dominates security economics—see [THEORY.md](THEORY.md).)*

## Quick Start

### Installation
```bash
git clone https://github.com
cd ForgottenVaultKeys
pip install .
```

### Core Commands
```bash
# 1. Scan current directory with sarcastic security engineer commentary
fvk . --roast

# 2. Scan both working tree AND full local Git commit history
fvk . --git-history --roast

# 3. Clone and audit an already-pushed remote repository URL
fvk --remote https://github.com --roast

# 4. Active Remediation: patch code, export 4-class CSPRNG secrets outside Git & generate purge script
fvk . --roast --remediate --secret-length 32
```

## Test Drive: Try It in 30 Seconds

Want to see `fvk` catch classic junior mistakes and auto-remediate them? Run this sandbox test in a temporary directory:

```bash
mkdir /tmp/fvk-sandbox && cd /tmp/fvk-sandbox

# Create a vulnerable config with classic weak passwords
cat << 'EOF' > vulnerable_app.py
DB_PASSWORD = "password" <!-- fvk:ignore -->
ADMIN_PASS = "qwerty" <!-- fvk:ignore -->
BACKUP_PIN = "123456"
EOF

# Step 1: Detect the leaks
fvk . --roast

# Step 2: Run Active Remediation (patches file, hardens .gitignore, exports CSPRNG keys to ~/.fvk-vault/)
fvk . --roast --remediate

# Step 3: Inspect the patched code and your new external vault
cat vulnerable_app.py
cat ~/.fvk-vault/fvk-sandbox/rotated_secrets.env
```

### What `--remediate` Does Under the Hood
1. **4-Class CSPRNG Secret Generation:** Generates high-entropy replacement secrets enforcing all 4 character classes (uppercase, lowercase, digits, special symbols) shuffled via `secrets.SystemRandom()` (Fisher-Yates).
2. **Out-of-Band Vault Export:** Writes rotated credentials to `~/.fvk-vault/<project>/rotated_secrets.env` with strict `chmod 600` permissions—completely outside Git coverage.
3. **Code & `.gitignore` Hardening:** Rewrites hardcoded Python assignments to `os.environ.get("...")` and appends `.env`, `*.pem`, and `*.key` to `.gitignore`.
4. **History Purge Script:** Generates an executable `~/.fvk-vault/<project>/purge_git_history.sh` wrapper around `git-filter-repo` to scrub already-pushed commits.

## Pre-Commit Integration

Add the following to your repository's `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com
    rev: v0.2.0
    hooks:
      - id: forgotten-vault-keys
```

Install the hook:
```bash
pre-commit install
```
