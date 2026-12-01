"""
ForgottenVaultKeys (fvk) v0.4.0 — Zero-dependency secret scanner, ML bigram
false-positive suppressor, AST blast-radius analyzer, runtime vault injector,
and cryptographic commit shield.
"""

import argparse
import json
import math
import os
import re
import secrets
import string
import subprocess
import sys
import tempfile
from pathlib import Path

from fvk.auditor import JWT_PATTERN, audit_local_machine, inspect_jwt
from fvk.blast_radius import analyze_blast_radius
from fvk.ml_filter import is_likely_secret, markov_log_likelihood
from fvk.runtime import run_with_vault


IGNORED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".idea",
    ".vscode",
    "dist",
    "build",
}

IGNORED_EXTS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".ico",
    ".pdf",
    ".zip",
    ".gz",
    ".tar",
    ".exe",
    ".bin",
    ".woff",
    ".woff2",
}

RULES = [
    {
        "id": "FVK-001",
        "name": "AWS Access Key ID",
        "pattern": re.compile(r"AKIA[0-9A-Z]{16}"),
        "roast": "No Martian quantum cluster required — your AWS key is sitting right there in plaintext.",
    },
    {
        "id": "FVK-002",
        "name": "Private Key Header",
        "pattern": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
        "roast": "Why bother factoring RSA-2048 with frontier AI when you politely committed the private key?",
    },
    {
        "id": "FVK-003",
        "name": "Hardcoded Secret or Token Assignment",
        "pattern": re.compile(
            r"(?i)\b([A-Z0-9_]*(?:password|passwd|pass|secret|api_key|apikey|token|auth_token))\s*[:=]\s*['\"]([^'\"]{6,})['\"]"
        ),
        "roast": "Classic Idiot-in-the-Middle: cryptographic primitives are intact, credentials are hardcoded.",
    },
    {
        "id": "FVK-004",
        "name": "Permissive File Mode (chmod 777)",  # fvk:ignore
        "pattern": re.compile(r"chmod\s+(?:-R\s+)?777\b"),
        "roast": "Permissive 777 mode: the universal sign of donating a server to the internet.",
    },
    {
        "id": "FVK-005",
        "name": "Database Bound to All Interfaces (0.0.0.0)",
        "pattern": re.compile(
            r"(?i)(?:0\.0\.0\.0:(?:5432|3306|6379|27017|9200)|bind\s+0\.0\.0\.0)"
        ),
        "roast": "Database exposed on 0.0.0.0. Shodan crawlers will appreciate your generosity within minutes.",
    },
    {
        "id": "FVK-006",
        "name": "Forgotten Temporary Security Bypass",
        "pattern": re.compile(
            r"(?i)\b(?:TODO|FIXME|HACK|TEMP)\b.*(?:pass|key|token|secret|auth|disable)"  # fvk:ignore
        ),
        "roast": "Nothing is more permanent than a temporary workaround that disables authentication.",
    },
]


def shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy (in bits per character)."""
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    for char in set(data):
        p_x = data.count(char) / length
        entropy -= p_x * math.log2(p_x)
    return entropy


def generate_strong_secret(length: int = 32) -> str:
    """Generate a 4-class CSPRNG secret shuffled via secrets.SystemRandom()."""
    if length < 12:
        length = 12
    upper = string.ascii_uppercase
    lower = string.ascii_lowercase
    digits = string.digits
    specials = "!@#$%^&*_-+="
    full_alphabet = upper + lower + digits + specials

    chars = [
        secrets.choice(upper),
        secrets.choice(lower),
        secrets.choice(digits),
        secrets.choice(specials),
    ]
    chars.extend(secrets.choice(full_alphabet) for _ in range(length - 4))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def scan_file(
    filepath: Path, entropy_threshold: float = 4.6, ll_threshold: float = -4.45
) -> list[dict]:
    """Scan a file using regex rules, offline JWT inspection, and 2D (Entropy + Markov) scoring."""
    findings = []
    try:
        content = filepath.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return findings

    for line_num, line in enumerate(content.splitlines(), start=1):
        if "fvk:ignore" in line:
            continue

        for rule in RULES:
            match = rule["pattern"].search(line)
            if match:
                var_name = (
                    match.group(1)
                    if match.lastindex and match.lastindex >= 1
                    else "SECRET_VALUE"
                )
                findings.append(
                    {
                        "file": str(filepath),
                        "line": line_num,
                        "rule_id": rule["id"],
                        "name": rule["name"],
                        "roast": rule["roast"],
                        "snippet": line.strip()[:100],
                        "var_name": var_name.upper(),
                    }
                )

        for jwt_match in JWT_PATTERN.findall(line):
            for issue in inspect_jwt(jwt_match):
                findings.append(
                    {
                        "file": str(filepath),
                        "line": line_num,
                        "rule_id": "FVK-JWT",
                        "name": f"JWT Hygiene Anomaly ({issue})",
                        "roast": "Hardcoded JWT tokens age like milk — keep them out of source control.",
                        "snippet": line.strip()[:100],
                        "var_name": "JWT_TOKEN",
                    }
                )

        for token in re.findall(r"['\"]([A-Za-z0-9+/=_-]{24,64})['\"]", line):
            if token.startswith(("http", "eyJ")):
                continue
            entropy = shannon_entropy(token)
            if is_likely_secret(token, entropy, entropy_threshold, ll_threshold, project_root=filepath.parent):
                ll_score = markov_log_likelihood(token)
                findings.append(
                    {
                        "file": str(filepath),
                        "line": line_num,
                        "rule_id": "FVK-ENT",
                        "name": f"High-Entropy Secret (H={entropy:.2f}, Markov LL={ll_score:.2f})",
                        "roast": "Failed both randomness and natural-language bigram checks. Definitely a key.",
                        "snippet": line.strip()[:100],
                        "var_name": "RECOVERED_API_TOKEN",
                    }
                )

    return findings


def scan_directory(
    target: Path, entropy_threshold: float = 4.6, ll_threshold: float = -4.45
) -> list[dict]:
    """Recursively scan a file or directory."""
    findings = []
    if target.is_file():
        if target.suffix.lower() not in IGNORED_EXTS:
            findings.extend(scan_file(target, entropy_threshold, ll_threshold))
        return findings

    for root, dirs, files in os.walk(target):
        dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
        for file in files:
            file_path = Path(root) / file
            if file_path.suffix.lower() not in IGNORED_EXTS:
                findings.extend(scan_file(file_path, entropy_threshold, ll_threshold))
    return findings


def scan_git_history(
    repo_path: Path, entropy_threshold: float = 4.6, ll_threshold: float = -4.45
) -> list[dict]:
    """Scan full Git commit diffs to catch secrets deleted in later commits."""
    try:
        result = subprocess.run(
            ["git", "-C", str(repo_path), "log", "-p", "--all"],
            capture_output=True,
            text=True,
            check=True,
        )
    except (subprocess.CalledProcessError, FileNotFoundError):
        return []

    with tempfile.NamedTemporaryFile(
        "w", suffix=".patch", delete=False, encoding="utf-8"
    ) as tmp:
        tmp.write(result.stdout)
        tmp_path = Path(tmp.name)

    try:
        findings = scan_file(tmp_path, entropy_threshold, ll_threshold)
        for item in findings:
            item["file"] = f"git-history:{repo_path.name}"
        return findings
    finally:
        tmp_path.unlink(missing_ok=True)


def _lock_down_path(target: Path, is_dir: bool = False) -> None:
    """Enforce owner-only permissions across Linux, macOS, and Windows (NTFS ACLs)."""
    if os.name == "nt":
        username = os.environ.get("USERNAME", "")
        if username:
            subprocess.run(
                [
                    "icacls",
                    str(target),
                    "/inheritance:r",
                    "/grant:r",
                    f"{username}:(OI)(CI)F" if is_dir else f"{username}:F",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
    else:
        os.chmod(target, 0o700 if is_dir else 0o600)


def apply_remediation(
    findings: list[dict], project_root: Path, secret_len: int = 32
) -> None:
    """Cross-platform Active Remediation (Linux / macOS / Windows)."""
    vault_dir = Path.home() / ".fvk-vault" / project_root.resolve().name
    vault_dir.mkdir(parents=True, exist_ok=True)
    _lock_down_path(vault_dir, is_dir=True)

    env_vault_file = vault_dir / "rotated_secrets.env"
    is_windows = os.name == "nt"
    purge_script = vault_dir / (
        "purge_git_history.ps1" if is_windows else "purge_git_history.sh"
    )

    affected_files = sorted(
        {f["file"] for f in findings if not f["file"].startswith("git-history:")}
    )
    generated_vars: dict[str, str] = {}
    env_template_keys: set[str] = set()  # fvk:ignore

    for file_str in affected_files:
        fpath = Path(file_str)
        if not fpath.is_file():
            continue
        text = fpath.read_text(encoding="utf-8", errors="ignore")
        modified = False

        if any(f["file"] == file_str and f["rule_id"] == "FVK-004" for f in findings):
            new_text, count = re.subn(r"chmod\s+(-R\s+)?777\b", r"chmod \g<1>750", text)  # fvk:ignore
            if count > 0:
                text = new_text
                modified = True

        for item in [
            f for f in findings if f["file"] == file_str and f["rule_id"] == "FVK-003"
        ]:
            var_name = item["var_name"]
            if var_name not in generated_vars:
                generated_vars[var_name] = generate_strong_secret(secret_len)

            if fpath.suffix == ".py":
                new_text, count = re.subn(
                    rf"(?i)\b({re.escape(var_name)})\s*=\s*['\"][^'\"]+['\"]",
                    rf'\1 = os.environ.get("{var_name}")',
                    text,
                )
                if count > 0:
                    text = new_text
                    modified = True

            elif fpath.name.startswith(".env") or fpath.suffix == ".env":
                new_text, count = re.subn(
                    rf"(?i)\b({re.escape(var_name)})\s*=\s*['\"]?[^'\"\n]+['\"]?",
                    rf'\1="REDACTED_SEE_FVK_VAULT"',
                    text,
                )
                if count > 0:
                    text = new_text
                    modified = True
                    env_template_keys.add(var_name)

            elif fpath.suffix in {".yml", ".yaml"}:
                new_text, count = re.subn(
                    rf"(?i)\b({re.escape(var_name)})\s*:\s*['\"]?[^'\"\n]+['\"]?",
                    rf'\1: "${{{var_name}}}"',
                    text,
                )
                if count > 0:
                    text = new_text
                    modified = True

        if modified:
            fpath.write_text(text, encoding="utf-8")

    if env_template_keys:
        env_example = project_root / ".env.example"
        existing_tpl = (
            env_example.read_text(encoding="utf-8") if env_example.exists() else ""
        )
        new_tpl_lines = [
            f"{k}=" for k in sorted(env_template_keys) if f"{k}=" not in existing_tpl
        ]
        if new_tpl_lines:
            with env_example.open("a", encoding="utf-8") as tpl_f:
                tpl_f.write("\n".join(new_tpl_lines) + "\n")

    if generated_vars:
        with env_vault_file.open("a", encoding="utf-8") as ef:
            ef.write("# Generated by ForgottenVaultKeys Active Remediation (4-Class CSPRNG)\n")
            for k, v in generated_vars.items():
                ef.write(f'{k}="{v}"\n')
        _lock_down_path(env_vault_file, is_dir=False)

    gitignore = project_root / ".gitignore"
    existing_ignore = (
        gitignore.read_text(encoding="utf-8") if gitignore.exists() else ""
    )
    rules_to_add = [
        r
        for r in [".env", ".env.*", "!.env.example", "*.pem", "*.key"]
        if r not in existing_ignore
    ]
    if rules_to_add:
        with gitignore.open("a", encoding="utf-8") as gf:
            gf.write("\n# Added by ForgottenVaultKeys\n" + "\n".join(rules_to_add) + "\n")

    posix_files = (
        [Path(f).as_posix() for f in affected_files] if affected_files else [".env"]
    )
    target_list = " ".join(posix_files)
    paths_args = " ".join(f"--path {p}" for p in posix_files)

    if is_windows:
        purge_lines = [
            f"# Auto-generated by ForgottenVaultKeys — Run in PowerShell inside {project_root.resolve()}",
            '$ErrorActionPreference = "Stop"',
            f"git rm --cached --ignore-unmatch {target_list}",
            f"git filter-repo --invert-paths {paths_args} --force",
            'Write-Host "Done! Now run: git push origin --force --all"',
            "",
        ]
    else:
        purge_lines = [
            "#!/usr/bin/env bash",
            f"# Auto-generated by ForgottenVaultKeys — Run inside {project_root.resolve()}",
            "set -euo pipefail",
            f"git rm --cached --ignore-unmatch {target_list} || true",
            f"git filter-repo --invert-paths {paths_args} --force",
            'echo "Done! Now run: git push origin --force --all"',
            "",
        ]

    purge_script.write_text("\n".join(purge_lines), encoding="utf-8")
    if not is_windows:
        os.chmod(purge_script, 0o700)

    print("[REMEDIATE] ForgottenVaultKeys Cross-Platform Remediation Applied:")
    if generated_vars:
        print(f"  1. Rotated secrets locked down outside Git -> {env_vault_file}")
    print("  2. Hardcoded secrets & permissive modes patched; .gitignore hardened.")
    print(f"  3. OS-native Git purge script generated -> {purge_script}")
    print("  4. Run your app securely via: fvk run -- <your_command>")


def export_sarif(findings: list[dict], output_path: Path) -> None:
    """Export findings in SARIF v2.1.0 format for GitHub Code Scanning."""
    rules_metadata = [
        {
            "id": r["id"],
            "name": r["name"].replace(" ", ""),
            "shortDescription": {"text": r["name"]},
            "fullDescription": {"text": r["roast"]},
            "defaultConfiguration": {"level": "error"},
        }
        for r in RULES
    ]
    for extra_id, extra_name, extra_desc in [
        ("FVK-JWT", "JWTHygieneAnomaly", "JWT security or rotation policy violation."),
        ("FVK-ENT", "HighEntropySecret", "High-entropy string failing Markov bigram check."),
    ]:
        rules_metadata.append(
            {
                "id": extra_id,
                "name": extra_name,
                "shortDescription": {"text": extra_name},
                "fullDescription": {"text": extra_desc},
                "defaultConfiguration": {"level": "warning"},
            }
        )

    results = []
    for item in findings:
        raw_file = item["file"]
        uri = (
            raw_file.replace("\\", "/")
            if not raw_file.startswith("git-history:")
            else ".git"
        )
        results.append(
            {
                "ruleId": item["rule_id"],
                "level": "warning" if item["rule_id"] in {"FVK-ENT", "FVK-JWT"} else "error",
                "message": {"text": f"{item['name']}: {item['roast']}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": item["line"]},
                        }
                    }
                ],
            }
        )

    sarif_log = {
        "$schema": "https://schemastore.org",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ForgottenVaultKeys",
                        "version": "0.4.0",
                        "informationUri": "https://github.com",
                        "rules": rules_metadata,
                    }
                },
                "results": results,
            }
        ],
    }
    output_path.write_text(json.dumps(sarif_log, indent=2), encoding="utf-8")
    print(f"[SARIF] Report exported -> {output_path}")


def main() -> None:
    from fvk.diff_scanner import scan_git_diff
    from fvk.pqc_auditor import audit_crypto_agility
    from fvk.attestation import (
        detect_semantic_drift,
        generate_attestation,
        verify_attestation,
    )
    from fvk.git_shield import prepare_commit_msg, verify_head_commit
    from fvk.adaptive_ml import train_local_markov_profile
    from fvk.canary import generate_canary_token, inspect_canary_token

    subcmd = sys.argv[int(1)] if len(sys.argv) > 1 else ""

    if subcmd == "run":
        cmd = sys.argv[2:]
        if cmd and cmd[int(0)] == "--":
            cmd = cmd[1:]
        sys.exit(run_with_vault(cmd, Path.cwd()))

    if subcmd == "audit":
        audit_p = argparse.ArgumentParser(prog="fvk audit", description="Audit local SSH/AWS keys.")
        audit_p.add_argument("--max-age", type=int, default=90)
        audit_args = audit_p.parse_args(sys.argv[2:])
        stale = audit_local_machine(audit_args.max_age)
        if not stale:
            print(f"[OK] Local workstation audit clean (rotated within {audit_args.max_age} days).")
            sys.exit(0)
        print(f"[ALERT] Found {len(stale)} stale credential(s):")
        for item in stale:
            print(f"  - {item['target']}: {item['issue']}")
        sys.exit(1)

    if subcmd == "blast-radius":
        br_p = argparse.ArgumentParser(prog="fvk blast-radius", description="Trace AST secret blast radius.")
        br_p.add_argument("path", nargs="?", default=".")
        br_args = br_p.parse_args(sys.argv[2:])
        results = analyze_blast_radius(Path(br_args.path))
        if not results:
            print("[OK] No secret variables found in Python AST.")
            sys.exit(0)
        for entry in results:
            print(f"  * {entry['variable']} ({entry['defined_in']}) -> {entry['impact']}")
        sys.exit(0)

    if subcmd == "attest":
        att_p = argparse.ArgumentParser(prog="fvk attest", description="Generate Merkle attestation.")
        att_p.add_argument("path", nargs="?", default=".")
        att_p.add_argument("--out", default="fvk-attestation.json")
        att_p.add_argument("--key-env", default="FVK_ATTEST_KEY")
        att_args = att_p.parse_args(sys.argv[2:])
        att = generate_attestation(Path(att_args.path), os.environ.get(att_args.key_env), Path(att_args.out))
        print(f"[ATTEST] Status: {att['status']} | Merkle: {att['merkle_root_sha256'][:16]}...")
        sys.exit(0 if att["status"] == "PASS_ZERO_LEAK" else 1)

    if subcmd == "verify":
        ver_p = argparse.ArgumentParser(prog="fvk verify", description="Verify cryptographic attestation.")
        ver_p.add_argument("attestation_file")
        ver_p.add_argument("path", nargs="?", default=".")
        ver_p.add_argument("--key-env", default="FVK_ATTEST_KEY")
        ver_args = ver_p.parse_args(sys.argv[2:])
        att_data = json.loads(Path(ver_args.attestation_file).read_text(encoding="utf-8"))
        ok, errs = verify_attestation(att_data, Path(ver_args.path), os.environ.get(ver_args.key_env))
        if ok:
            print("[OK] Attestation & Merkle tree verified.")
            sys.exit(0)
        for e in errs:
            print(f"  - {e}")
        sys.exit(1)


    if subcmd == "drift":
        dr_p = argparse.ArgumentParser(prog="fvk drift", description="Detect semantic security posture drift.")
        dr_p.add_argument("baseline")
        dr_p.add_argument("candidate")
        dr_args = dr_p.parse_args(sys.argv[2:])
        drifts = detect_semantic_drift(
            json.loads(Path(dr_args.baseline).read_text(encoding="utf-8")),
            json.loads(Path(dr_args.candidate).read_text(encoding="utf-8")),
        )
        if not drifts:
            print("[OK] Zero negative security posture drift.")
            sys.exit(0)
        for d in drifts:
            print(f"  * {d}")
        sys.exit(1)

    if subcmd == "shield":
        sh_p = argparse.ArgumentParser(prog="fvk shield", description="Git commit Merkle shield.")
        sh_p.add_argument("--install", action="store_true")
        sh_p.add_argument("--prepare-msg", type=str)
        sh_p.add_argument("--verify-head", action="store_true")
        sh_args = sh_p.parse_args(sys.argv[2:])
        if sh_args.install:
            hooks_dir = Path.cwd() / ".git" / "hooks"
            if not hooks_dir.is_dir():
                print("[ERROR] .git/hooks not found.", file=sys.stderr)
                sys.exit(1)
            hook = hooks_dir / "prepare-commit-msg"
            hook.write_text('#!/bin/sh\nfvk shield --prepare-msg "$1"\n', encoding="utf-8")
            if os.name != "nt":
                os.chmod(hook, 0o755)
            print(f"[OK] FVK Shield hook installed -> {hook}")
            sys.exit(0)
        if sh_args.prepare_msg:
            sys.exit(prepare_commit_msg(Path(sh_args.prepare_msg), Path.cwd(), version="0.4.0"))
        if sh_args.verify_head:
            ok, msg = verify_head_commit(Path.cwd())
            print(f"[FVK SHIELD] {msg}")
            sys.exit(0 if ok else 1)
    
    if subcmd == "train":
        tr_p = argparse.ArgumentParser(
            prog="fvk train",
            description="Train local Dirichlet-Multinomial Markov profile to suppress domain false positives.",
        )
        tr_p.add_argument("path", nargs="?", default=".")
        tr_args = tr_p.parse_args(sys.argv[2:])
        profile_file = train_local_markov_profile(Path(tr_args.path))
        print(f"[OK] Local Bayesian Markov profile saved -> {profile_file}")
        sys.exit(0)

    if subcmd == "canary":
        cn_p = argparse.ArgumentParser(
            prog="fvk canary",
            description="Generate or inspect cryptographic honeytoken canary keys.",
        )
        cn_p.add_argument("--tag", default="default-repo", help="Repository tag embedded in canary")
        cn_p.add_argument("--inspect", type=str, help="Decode metadata from an existing canary token")
        cn_args = cn_p.parse_args(sys.argv[2:])
        if cn_args.inspect:
            info = inspect_canary_token(cn_args.inspect)
            for k, v in info.items():
                print(f"  {k}: {v}")
            sys.exit(0 if info.get("is_fvk_canary") else 1)
        token = generate_canary_token(cn_args.tag)
        print(f"[CANARY] Decoy token generated: {token}")
        sys.exit(0)
    
    if subcmd == "crypto-audit":
        ca_p = argparse.ArgumentParser(
        prog="fvk crypto-audit",
        description="Audit codebase for PQC readiness (NIST FIPS 203) and weak primitives.",
        )
        ca_p.add_argument("path", nargs="?", default=".")
        ca_args = ca_p.parse_args(sys.argv[2:])
        crypto_issues = audit_crypto_agility(Path(ca_args.path))
        if not crypto_issues:
            print("[OK] Cryptographic agility audit clean (no weak or Shor-vulnerable primitives).")
            sys.exit(0)
        print(f"[ALERT] Found {len(crypto_issues)} cryptographic hygiene issue(s):\n")
        for item in crypto_issues:
            print(f"  * [{item['primitive']}] {item['location']} -> {item['recommendation']}")
        sys.exit(1)



    parser = argparse.ArgumentParser(
        prog="fvk",
        description="ForgottenVaultKeys v0.4.0 — ML secret scanner, AST blast-radius & Merkle commit shield.",
    )
    parser.add_argument("--version", action="version", version="%(prog)s 0.4.0")
    parser.add_argument("paths", nargs="*", default=["."])
    parser.add_argument("--roast", action="store_true")
    parser.add_argument("--entropy", type=float, default=4.6)
    parser.add_argument("--ll-threshold", type=float, default=-4.45)
    parser.add_argument("--git-history", action="store_true")
    parser.add_argument("--remote", type=str)
    parser.add_argument("--remediate", action="store_true")
    parser.add_argument("--secret-length", type=int, default=32)
    parser.add_argument("--sarif", type=str)
    parser.add_argument("--staged", action="store_true", help="Scan only staged git diff lines")
    parser.add_argument("--diff", type=str, help="Scan only added lines compared to Git ref")

    args = parser.parse_args()

    all_findings: list[dict] = []
    first_path = next(iter(args.paths), ".")
    project_root = Path(first_path).resolve()

    if args.staged or args.diff:
        all_findings.extend(
            scan_git_diff(
                Path(first_path),
                staged=args.staged,
                diff_ref=args.diff,
                entropy_threshold=args.entropy,
                ll_threshold=args.ll_threshold,
            )
        )
    
    elif args.remote:
        with tempfile.TemporaryDirectory() as tmp_clone:
            clone_path = Path(tmp_clone) / "target_repo"
            subprocess.run(["git", "clone", args.remote, str(clone_path)], check=True)
            all_findings.extend(scan_directory(clone_path, args.entropy, args.ll_threshold))
            all_findings.extend(scan_git_history(clone_path, args.entropy, args.ll_threshold))
    else:
        for raw_path in args.paths:
            target = Path(raw_path)
            all_findings.extend(scan_directory(target, args.entropy, args.ll_threshold))
            if args.git_history and (target / ".git").exists():
                all_findings.extend(scan_git_history(target, args.entropy, args.ll_threshold))

    if args.sarif:
        export_sarif(all_findings, Path(args.sarif))

    if not all_findings:
        print("[OK] ForgottenVaultKeys: Clean scan. Zero Idiot-in-the-Middle vectors detected.")
        sys.exit(0)

    print(f"[ALERT] ForgottenVaultKeys: Detected {len(all_findings)} issue(s)\n")
    for item in all_findings:
        print(f"[{item['rule_id']}] {item['name']} -> {item['file']}:{item['line']}")
        print(f"    Snippet: {item['snippet']}")
        if args.roast:
            print(f"    Comment: {item['roast']}")
        print()

    if args.remediate and not args.remote:
        apply_remediation(all_findings, project_root, args.secret_length)

    sys.exit(1)


if __name__ == "__main__":
    main()



