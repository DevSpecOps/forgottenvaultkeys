#!/usr/bin/env python3
"""
ForgottenVaultKeys (fvk) — Lightweight zero-dependency secret scanner and
active remediation tool to stop Idiot-in-the-Middle (IitM) leaks before or after push.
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
        "name": "Permissive File Mode (chmod 777)", # fvk:ignore
        "pattern": re.compile(r"chmod\s+(?:-R\s+)?777\b"),
        "roast": "chmod 777: the universal sign of 'I donated my server to the internet.'", # fvk:ignore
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
            r"(?i)\b(?:TODO|FIXME|HACK|TEMP)\b.*(?:pass|key|token|secret|auth|disable)" # fvk:ignore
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
    """
    Generate a CSPRNG secret enforcing all 4 character classes
    (uppercase, lowercase, digits, special symbols) with Fisher-Yates
    cryptographic shuffling via secrets.SystemRandom().
    """
    if length < 12:
        length = 12

    upper = string.ascii_uppercase
    lower = string.ascii_lowercase
    digits = string.digits
    specials = "!@#$%^&*_-+="
    full_alphabet = upper + lower + digits + specials

    # Guarantee at least one character from each of the 4 classes
    password_chars = [
        secrets.choice(upper),
        secrets.choice(lower),
        secrets.choice(digits),
        secrets.choice(specials),
    ]

    # Fill remaining length from the combined pool
    password_chars.extend(secrets.choice(full_alphabet) for _ in range(length - 4))

    # Cryptographically shuffle to eliminate positional bias
    secrets.SystemRandom().shuffle(password_chars)
    return "".join(password_chars)


def scan_file(filepath: Path, entropy_threshold: float = 4.6) -> list[dict]:
    """Scan a single file against regex rules and Shannon entropy heuristics."""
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

        for token in re.findall(r"['\"]([A-Za-z0-9+/=_-]{24,64})['\"]", line):
            entropy = shannon_entropy(token)
            if entropy >= entropy_threshold and not token.startswith("http"):
                findings.append(
                    {
                        "file": str(filepath),
                        "line": line_num,
                        "rule_id": "FVK-ENT",
                        "name": f"High Entropy String ({entropy:.2f} bits/char)",
                        "roast": "Suspiciously uniform randomness detected. Looks like a forgotten vault key.",
                        "snippet": line.strip()[:100],
                        "var_name": "RECOVERED_API_TOKEN",
                    }
                )

    return findings


def scan_directory(target: Path, entropy_threshold: float) -> list[dict]:
    """Recursively scan a file or directory."""
    findings = []
    if target.is_file():
        if target.suffix.lower() not in IGNORED_EXTS:
            findings.extend(scan_file(target, entropy_threshold))
        return findings

    for root, dirs, files in os.walk(target):
        dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
        for file in files:
            file_path = Path(root) / file
            if file_path.suffix.lower() not in IGNORED_EXTS:
                findings.extend(scan_file(file_path, entropy_threshold))
    return findings


def scan_git_history(repo_path: Path, entropy_threshold: float) -> list[dict]:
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
        findings = scan_file(tmp_path, entropy_threshold)
        for item in findings:
            item["file"] = f"git-history:{repo_path.name}"
        return findings
    finally:
        tmp_path.unlink(missing_ok=True)

def _lock_down_path(target: Path, is_dir: bool = False) -> None:
    """
    Enforce owner-only permissions across Linux, macOS, and Windows (NTFS ACLs).
    """
    if os.name == "nt":
        # On Windows, restrict NTFS ACLs strictly to the current user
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
    """
    Cross-platform Active Remediation (Linux / macOS / Windows):
    1. Exports 4-class CSPRNG secrets outside Git (~/.fvk-vault/) with OS-native ACL lockdown.
    2. Patches hardcoded secrets (.py, .env, .yml) and replaces 'chmod 777' with 'chmod 750'. # fvk:ignore
    3. Generates .env.example, hardens .gitignore, and writes OS-native Git purge scripts (.sh / .ps1).
    """
    vault_dir = Path.home() / ".fvk-vault" / project_root.resolve().name
    vault_dir.mkdir(parents=True, exist_ok=True)
    _lock_down_path(vault_dir, is_dir=True)

    env_vault_file = vault_dir / "rotated_secrets.env"
    is_windows = os.name == "nt"
    purge_script = vault_dir / ("purge_git_history.ps1" if is_windows else "purge_git_history.sh")

    affected_files = sorted(
        {f["file"] for f in findings if not f["file"].startswith("git-history:")}
    )
    generated_vars: dict[str, str] = {}
    env_template_keys: set[str] = set()

    for file_str in affected_files:
        fpath = Path(file_str)
        if not fpath.is_file():
            continue
        text = fpath.read_text(encoding="utf-8", errors="ignore")
        modified = False

        # Patch FVK-004: Replace dangerous 'chmod 777' with least-privilege 'chmod 750' # fvk:ignore
        if any(f["file"] == file_str and f["rule_id"] == "FVK-004" for f in findings):
            new_text, count = re.subn(r"chmod\s+(-R\s+)?777\b", r"chmod \g<1>750", text)
            if count > 0:
                text = new_text
                modified = True

        # Patch FVK-003: Hardcoded credentials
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

    posix_files = [Path(f).as_posix() for f in affected_files] if affected_files else [".env"]
    target_list = " ".join(posix_files)
    paths_args = " ".join(f"--path {p}" for p in posix_files)

    if is_windows:
        purge_lines = [
            f"# Auto-generated by ForgottenVaultKeys — Run in PowerShell inside {project_root.resolve()}",
            "# STEP 1: REVOKE all leaked keys in your cloud/API dashboards BEFORE running this!",
            '$ErrorActionPreference = "Stop"',
            'Write-Host "[1/3] Removing leaked files from Git index..."',
            f"git rm --cached --ignore-unmatch {target_list}",
            'Write-Host "[2/3] Scrubbing leaked paths from entire Git commit history..."',
            f"git filter-repo --invert-paths {paths_args} --force",
            'Write-Host "[3/3] Done! Now force-push clean history: git push origin --force --all"',
            "",
        ]
    else:
        purge_lines = [
            "#!/usr/bin/env bash",
            f"# Auto-generated by ForgottenVaultKeys — Run inside {project_root.resolve()}",
            "# STEP 1: REVOKE all leaked keys in your cloud/API dashboards BEFORE running this!",
            "set -euo pipefail",
            'echo "[1/3] Removing leaked files from Git index (keeping local copies)..."',
            f"git rm --cached --ignore-unmatch {target_list} || true",
            'echo "[2/3] Scrubbing leaked paths from entire Git commit history..."',
            f"git filter-repo --invert-paths {paths_args} --force",
            'echo "[3/3] Done! Now force-push clean history: git push origin --force --all"',
            "",
        ]

    purge_script.write_text("\n".join(purge_lines), encoding="utf-8")
    if not is_windows:
        os.chmod(purge_script, 0o700)

    print("[REMEDIATE] ForgottenVaultKeys Cross-Platform Remediation Applied:")
    if generated_vars:
        print(f"  1. New {secret_len}-char 4-class CSPRNG secrets locked down outside Git -> {env_vault_file}")
    print("  2. Hardcoded secrets & 'chmod 777' patched; .gitignore hardened.") # fvk:ignore
    print(f"  3. OS-native Git history scrub script generated -> {purge_script}")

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
    rules_metadata.append(
        {
            "id": "FVK-ENT",
            "name": "HighEntropyString",
            "shortDescription": {"text": "High Entropy Secret Detected"},
            "fullDescription": {
                "text": "Cryptographically uniform random string detected; likely an unprefixed API token."
            },
            "defaultConfiguration": {"level": "warning"},
        }
    )

    results = []
    for item in findings:
        # Normalize file path for SARIF URI (skip synthetic git-history prefixes)
        raw_file = item["file"]
        uri = raw_file.replace("\\", "/") if not raw_file.startswith("git-history:") else ".git"
        results.append(
            {
                "ruleId": item["rule_id"],
                "level": "warning" if item["rule_id"] == "FVK-ENT" else "error",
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
                        "version": "0.2.0",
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
    parser = argparse.ArgumentParser(
        description="ForgottenVaultKeys — Stopping & remediating Idiot-in-the-Middle before and after push."
    )
    parser.add_argument(
        "paths", nargs="*", default=["."], help="Files or directories to scan"
    )
    parser.add_argument(
        "--roast", action="store_true", help="Enable sarcastic security commentary"
    )
    parser.add_argument(
        "--entropy",
        type=float,
        default=4.6,
        help="Shannon entropy threshold (default: 4.6)",
    )
    parser.add_argument(
        "--git-history",
        action="store_true",
        help="Also scan full local Git commit history",
    )
    parser.add_argument(
        "--remote",
        type=str,
        help="Clone and scan an already-pushed remote Git repository URL",
    )
    parser.add_argument(
        "--remediate",
        action="store_true",
        help="Auto-patch weak secrets, export 4-class CSPRNG keys outside Git, and generate history purge script",
    )
    parser.add_argument(
        "--secret-length",
        type=int,
        default=32,
        help="Length of generated replacement secrets (default: 32)",
    )
    parser.add_argument(
        "--sarif",
        type=str,
        help="Export scan results to a SARIF v2.1.0 file (e.g., results.sarif)",
    )

    
    args = parser.parse_args()

    all_findings: list[dict] = []
    project_root = Path(args.paths[0]).resolve() if args.paths else Path.cwd()

    if args.remote:
        with tempfile.TemporaryDirectory() as tmp_clone:
            clone_path = Path(tmp_clone) / "target_repo"
            print(f"[INFO] Cloning remote repository {args.remote} for full inspection...")
            subprocess.run(["git", "clone", args.remote, str(clone_path)], check=True)
            all_findings.extend(scan_directory(clone_path, args.entropy))
            all_findings.extend(scan_git_history(clone_path, args.entropy))
    else:
        for raw_path in args.paths:
            target = Path(raw_path)
            all_findings.extend(scan_directory(target, args.entropy))
            if args.git_history and (target / ".git").exists():
                all_findings.extend(scan_git_history(target, args.entropy))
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
