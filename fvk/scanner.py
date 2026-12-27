"""
ForgottenVaultKeys (fvk) v1.0.0 — Zero-dependency secret scanner, ML bigram
false-positive suppressor, AST blast-radius analyzer, runtime vault injector,
and cryptographic commit shield.
"""

import argparse
import ast
import hashlib
import json
import math
import os
import re
import secrets
import shutil
import string

# Git and Windows ACL commands use argv lists; no shell is invoked.
import subprocess  # nosec B404
import sys
import tempfile
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from fvk.auditor import JWT_PATTERN, audit_local_machine, inspect_jwt
from fvk.baseline import filter_baseline, load_baseline, write_baseline
from fvk.blast_radius import analyze_blast_radius
from fvk.config import DEFAULT_CONFIG, FVKConfigError, initialize_project, load_config
from fvk.ml_filter import (
    is_likely_secret,
    length_normalized_entropy,
    markov_log_likelihood,
)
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
    ".fvk-cache",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    ".nox",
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
    ".pyc",
    ".pyo",
    ".class",
    ".so",
    ".dylib",
    ".dll",
}

RULES: List[Dict[str, Any]] = [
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
            r"(?i)\b([A-Z0-9_]*(?:password|passwd|pass|secret|api_key|apikey|token|auth_token))['\"]?\s*(?::\s*[^=]+)?\s*[:=]\s*['\"]([^'\"]{6,})['\"]"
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



LOCK_FILE_NAMES = {
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "pipfile.lock",
    "cargo.lock",
    "composer.lock",
}

IGNORE_DIRECTIVE_RE = re.compile(r"(?:#|//|--|<!--)\s*fvk:ignore\b", re.IGNORECASE)
LOCK_INTEGRITY_RE = re.compile(
    r"(?i)\b(?:integrity|checksum|hash)\b[\"']?\s*(?::|=|\s)\s*[\"']?(?:sha(?:1|256|384|512)[-:]?)?[A-Za-z0-9+/=_-]{20,}"
)
SVG_PATH_DATA_RE = re.compile(r"(?is)(<path\b[^>]*?\bd\s*=\s*)([\"']).*?\2")
SENSITIVE_CONTEXT_RE = re.compile(
    r"(?i)\b([A-Za-z_][A-Za-z0-9_]*)[\"']?\s*(?::\s*[^=]+)?(?:=|:)\s*[\"']?\s*$"
)
SENSITIVE_CONTEXT_WORDS = ("secret", "token", "password", "passwd", "dsn", "api_key", "apikey", "credential")
TOKEN_RE = re.compile(r"[\"']([A-Za-z0-9+/=_-]{12,128})[\"']")
UNQUOTED_TOKEN_RE = re.compile(
    r"(?i)\b([A-Za-z_][A-Za-z0-9_]*(?:password|passwd|pass|secret|api[-_]?key|apikey|token|auth_token|credential|dsn)[A-Za-z0-9_]*)\s*[:=]\s*([A-Za-z0-9+/=_-]{12,128})(?![A-Za-z0-9+/=_-])"
)


def shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy in bits per character."""
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    for char in set(data):
        probability = data.count(char) / length
        entropy -= probability * math.log2(probability)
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
    chars = [secrets.choice(upper), secrets.choice(lower), secrets.choice(digits), secrets.choice(specials)]
    chars.extend(secrets.choice(full_alphabet) for _ in range(length - 4))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def _redact_snippet(line: str) -> str:
    """Remove credential material from persisted/output snippets while retaining context."""
    sensitive_name = (
        r"[A-Za-z0-9_]*(?:password|passwd|pass|secret|api_key|apikey|token|auth_token|credential|dsn)[A-Za-z0-9_]*"
    )
    quoted_assignment = re.compile(
        r"(?i)(\b" + sensitive_name + r"[\"']?(?:\s*:\s*[^=]+)?\s*[:=]\s*)([\"'])([^\"']+)([\"'])"
    )
    unquoted_assignment = re.compile(
        r"(?i)(\b" + sensitive_name + r"[\"']?\s*[:=]\s*)([A-Za-z0-9+/=_-]{6,128})(?![A-Za-z0-9+/=_-])"
    )
    redacted = quoted_assignment.sub(r"\1\2[REDACTED]\4", line)
    redacted = unquoted_assignment.sub(r"\1[REDACTED]", redacted)
    redacted = re.sub(r"AKIA[0-9A-Z]{16}", "[REDACTED_AWS_KEY]", redacted)
    redacted = JWT_PATTERN.sub("[REDACTED_JWT]", redacted)
    redacted = TOKEN_RE.sub(
        lambda match: match.group(0)[0] + "[REDACTED_TOKEN]" + match.group(0)[-1],
        redacted,
    )
    return redacted.strip()[:100]


def _finding_fingerprint(path_label: str, rule_id: str, line: str, discriminator: str = "") -> str:
    """Hash finding context; raw line and candidate are never written to baseline files."""
    material = "\0".join((path_label.replace("\\", "/"), rule_id, discriminator, line.strip()))
    return hashlib.sha256(material.encode("utf-8", errors="replace")).hexdigest()


def _is_lock_integrity_line(filepath: Path, line: str) -> bool:
    is_lock_file = filepath.name.lower() in LOCK_FILE_NAMES or filepath.suffix.lower() == ".lock"
    return is_lock_file and bool(LOCK_INTEGRITY_RE.search(line))


def _context_for_candidate(line: str, token: str) -> Tuple[str, bool]:
    start = line.find(token)
    match = SENSITIVE_CONTEXT_RE.search(line[:start]) if start >= 0 else None
    if not match:
        return "RECOVERED_API_TOKEN", False
    variable = match.group(1)
    lowered = variable.lower()
    sensitive = any(word in lowered for word in SENSITIVE_CONTEXT_WORDS)
    return variable.upper(), sensitive


def _ast_target_name(target: ast.AST) -> Optional[str]:
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute):
        return target.attr
    if isinstance(target, ast.Subscript):
        slice_node = target.slice
        if isinstance(slice_node, ast.Constant) and isinstance(slice_node.value, str):
            return slice_node.value
    return None


def _collect_python_context(content: str) -> Dict[int, List[Tuple[str, str]]]:
    """Map Python string literals to their assignment/keyword/dict-key context."""
    contexts: Dict[int, List[Tuple[str, str]]] = {}
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError, TypeError):
        return contexts

    def add_context(name: Optional[str], value_node: ast.AST) -> None:
        if not name or not isinstance(value_node, ast.Constant) or not isinstance(value_node.value, str):
            return
        contexts.setdefault(value_node.lineno, []).append((name, value_node.value))

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            names = [_ast_target_name(target) for target in node.targets]
            for name in names:
                add_context(name, node.value)
        elif isinstance(node, ast.AnnAssign):
            add_context(_ast_target_name(node.target), node.value) if node.value is not None else None
        elif isinstance(node, ast.NamedExpr):
            add_context(_ast_target_name(node.target), node.value)
        elif isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                if isinstance(key, ast.Constant) and isinstance(key.value, str):
                    add_context(key.value, value)
        elif isinstance(node, ast.keyword) and node.arg:
            add_context(node.arg, node.value)
    return contexts


def _context_from_ast(
    contexts: Dict[int, List[Tuple[str, str]]], line_number: int, token: str
) -> Optional[Tuple[str, bool]]:
    for name, value in contexts.get(line_number, []):
        if token in value:
            lowered = name.lower()
            sensitive = any(word in lowered for word in SENSITIVE_CONTEXT_WORDS)
            return name.upper(), sensitive
    return None


def _relative_label(filepath: Path, project_root: Optional[Path], display_path: Optional[str]) -> str:
    if display_path:
        return display_path.replace("\\", "/")
    if project_root is not None:
        try:
            return filepath.resolve().relative_to(project_root.resolve()).as_posix()
        except (OSError, ValueError):
            pass
    return filepath.name


def scan_file(
    filepath: Path,
    entropy_threshold: float = 4.6,
    ll_threshold: float = -4.45,
    config: Optional[Dict[str, Any]] = None,
    project_root: Optional[Path] = None,
    display_path: Optional[str] = None,
    start_line: int = 1,
) -> List[Dict[str, Any]]:
    """Scan a UTF-8 text file; binary, oversized and ignored content is skipped safely."""
    findings: List[Dict[str, Any]] = []
    scan_config = (config or {}).get("scan", config or {})
    max_file_size = int(scan_config.get("max_file_size", DEFAULT_CONFIG["scan"]["max_file_size"]))
    try:
        raw = filepath.read_bytes()
    except OSError as exc:
        raise OSError("Unable to read scan target {0}: {1}".format(filepath, exc)) from exc
    if not raw or len(raw) > max_file_size or b"\x00" in raw:
        return findings
    try:
        content = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return findings

    if project_root is None:
        project_root = filepath.parent
    path_label = _relative_label(filepath, project_root, display_path)
    from fvk.adaptive_ml import load_local_markov_profile
    custom_profile = load_local_markov_profile(project_root) if project_root is not None else None
    python_context = _collect_python_context(content) if filepath.suffix.lower() in {".py", ".pyw"} else {}

    for offset, line in enumerate(content.splitlines()):
        line_num = start_line + offset
        if IGNORE_DIRECTIVE_RE.search(line):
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
                        "uri": path_label,
                        "line": line_num,
                        "rule_id": rule["id"],
                        "name": rule["name"],
                        "roast": rule["roast"],
                        "snippet": _redact_snippet(line),
                        "var_name": var_name.upper(),
                        "fingerprint": _finding_fingerprint(path_label, rule["id"], line),
                    }
                )

        for jwt_match in JWT_PATTERN.findall(line):
            for issue in inspect_jwt(jwt_match):
                rule_id = "FVK-JWT"
                findings.append(
                    {
                        "file": str(filepath),
                        "uri": path_label,
                        "line": line_num,
                        "rule_id": rule_id,
                        "name": "JWT Hygiene Anomaly ({0})".format(issue),
                        "roast": "Hardcoded JWT tokens age like milk — keep them out of source control.",
                        "snippet": _redact_snippet(line),
                        "var_name": "JWT_TOKEN",
                        "fingerprint": _finding_fingerprint(path_label, rule_id, line, issue),
                    }
                )

        # Remove only deterministic build metadata, not the whole source line:
        # a real credential may share a minified lockfile/SVG line with harmless data.
        source_path = Path(display_path) if display_path else filepath
        candidate_line = line
        if _is_lock_integrity_line(source_path, line):
            candidate_line = LOCK_INTEGRITY_RE.sub("", candidate_line)
        if source_path.suffix.lower() == ".svg":
            candidate_line = SVG_PATH_DATA_RE.sub(r"\1\2\2", candidate_line)

        candidate_tokens = [match.group(1) for match in TOKEN_RE.finditer(candidate_line)]
        candidate_tokens.extend(match.group(2) for match in UNQUOTED_TOKEN_RE.finditer(candidate_line))
        from fvk.ml_filter import is_noise_token, strip_known_prefix
        for token in dict.fromkeys(candidate_tokens):
            if is_noise_token(token):
                continue
            payload = strip_known_prefix(token)
            ast_context = _context_from_ast(python_context, line_num, token)
            variable_name, context_hint = ast_context or _context_for_candidate(candidate_line, token)
            entropy = shannon_entropy(payload)
            if is_likely_secret(
                token,
                entropy,
                entropy_threshold=entropy_threshold,
                ll_threshold=ll_threshold,
                project_root=None,
                custom_profile=custom_profile,
                normalized_entropy_threshold=float(
                    scan_config.get("normalized_entropy_threshold", DEFAULT_CONFIG["scan"]["normalized_entropy_threshold"])
                ),
                context_hint=context_hint,
            ):
                ll_score = markov_log_likelihood(token, custom_profile=custom_profile)
                normalized = length_normalized_entropy(payload, entropy)
                findings.append(
                    {
                        "file": str(filepath),
                        "uri": path_label,
                        "line": line_num,
                        "rule_id": "FVK-ENT",
                        "name": "High-Entropy Secret (H={0:.2f}, Hnorm={1:.2f}, Markov LL={2:.2f})".format(
                            entropy, normalized, ll_score
                        ),
                        "roast": "The candidate has high normalized entropy and an unlikely bigram sequence.",
                        "snippet": _redact_snippet(line),
                        "var_name": variable_name,
                        "fingerprint": _finding_fingerprint(path_label, "FVK-ENT", line, token),
                    }
                )

    return findings


def _scan_file_worker(task: Tuple[str, float, float, Dict[str, Any], str]) -> List[Dict[str, Any]]:
    filename, entropy_threshold, ll_threshold, config, root = task
    return scan_file(
        Path(filename),
        entropy_threshold=entropy_threshold,
        ll_threshold=ll_threshold,
        config=config,
        project_root=Path(root),
    )


def scan_directory(
    target: Path,
    entropy_threshold: float = 4.6,
    ll_threshold: float = -4.45,
    workers: Optional[int] = None,
    config: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """Recursively scan a path, using processes for sufficiently large repositories."""
    target = target.resolve()
    if not target.exists():
        raise FileNotFoundError("Scan target does not exist: {0}".format(target))
    project_root = target if target.is_dir() else target.parent
    settings = config or load_config(project_root)
    scan_config = settings.get("scan", {})
    excluded_dirs = set(IGNORED_DIRS) | set(scan_config.get("exclude_dirs", []))
    excluded_files = set(scan_config.get("exclude_files", []))

    if target.is_file():
        if target.name in excluded_files or target.suffix.lower() in IGNORED_EXTS:
            return []
        return scan_file(target, entropy_threshold, ll_threshold, settings, project_root)

    files_to_scan: List[Path] = []

    def raise_walk_error(error: OSError) -> None:
        raise error

    for root, dirs, filenames in os.walk(target, onerror=raise_walk_error):
        dirs[:] = sorted(directory for directory in dirs if directory not in excluded_dirs)
        for filename in sorted(filenames):
            if filename in excluded_files:
                continue
            file_path = Path(root) / filename
            if file_path.suffix.lower() not in IGNORED_EXTS:
                files_to_scan.append(file_path)

    if not files_to_scan:
        return []

    worker_count = workers if workers is not None else int(scan_config.get("workers", 0))
    parallel_threshold = int(scan_config.get("parallel_threshold", 128))
    if worker_count == 0:
        worker_count = os.cpu_count() or 1
    worker_count = max(1, min(worker_count, len(files_to_scan), 8))

    if len(files_to_scan) < parallel_threshold or worker_count == 1:
        findings: List[Dict[str, Any]] = []
        for file_path in files_to_scan:
            findings.extend(
                scan_file(
                    file_path,
                    entropy_threshold,
                    ll_threshold,
                    settings,
                    project_root,
                )
            )
        return findings

    tasks = [
        (str(file_path), entropy_threshold, ll_threshold, settings, str(project_root))
        for file_path in files_to_scan
    ]
    with ProcessPoolExecutor(max_workers=worker_count) as executor:
        result_groups = executor.map(_scan_file_worker, tasks, chunksize=max(1, len(tasks) // (worker_count * 4)))
        findings = [finding for group in result_groups for finding in group]
    return findings

def scan_git_history(
    repo_path: Path, entropy_threshold: float = 4.6, ll_threshold: float = -4.45
) -> list[dict]:
    """Scan full Git commit diffs to catch secrets deleted in later commits."""
    try:
        git_binary = shutil.which("git")
        if not git_binary:
            raise RuntimeError("Git executable was not found on PATH")
        result = subprocess.run(
            [git_binary, "-C", str(repo_path), "log", "-p", "--all"],
            capture_output=True,
            text=True,
            check=True,
        )  # nosec B603
    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        raise RuntimeError("Unable to scan Git history: {0}".format(exc)) from exc

    with tempfile.NamedTemporaryFile(
        "w", suffix=".patch", delete=False, encoding="utf-8"
    ) as tmp:
        tmp.write(result.stdout)
        tmp_path = Path(tmp.name)

    try:
        findings = scan_file(
            tmp_path,
            entropy_threshold,
            ll_threshold,
            config={"scan": {"max_file_size": len(result.stdout.encode("utf-8")) + 1}},
            project_root=repo_path,
            display_path=".git-history",
        )
        for item in findings:
            item["file"] = "git-history:{0}".format(repo_path.name)
            item["uri"] = ".git"
        return findings
    finally:
        tmp_path.unlink(missing_ok=True)


def _lock_down_path(target: Path, is_dir: bool = False) -> None:
    """Enforce owner-only permissions across Linux, macOS, and Windows (NTFS ACLs)."""
    if os.name == "nt":
        username = os.environ.get("USERNAME", "")
        if username:
            icacls_binary = shutil.which("icacls")
            if not icacls_binary:
                return
            subprocess.run(
                [
                    icacls_binary,
                    str(target),
                    "/inheritance:r",
                    "/grant:r",
                    f"{username}:(OI)(CI)F" if is_dir else f"{username}:F",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )  # nosec B603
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
                    r'\1="REDACTED_SEE_FVK_VAULT"',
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
        uri = item.get("uri", raw_file.replace("\\", "/"))
        if raw_file.startswith("git-history:"):
            uri = ".git"
        results.append(
            {
                "ruleId": item["rule_id"],
                "level": "warning" if item["rule_id"] in {"FVK-ENT", "FVK-JWT"} else "error",
                "message": {"text": "{0}: {1}".format(item["name"], item["roast"])},
                "partialFingerprints": {"primaryLocationLineHash": item.get("fingerprint", "")},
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
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ForgottenVaultKeys",
                        "version": "1.0.0",
                        "informationUri": "https://github.com/DevSpecOps/forgottenvaultkeys",
                        "rules": rules_metadata,
                    }
                },
                "results": results,
            }
        ],
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8", newline="\n") as stream:
        stream.write(json.dumps(sarif_log, indent=2) + "\n")



def _configured_baseline_path(project_root: Path, config: Dict[str, Any]) -> Path:
    configured = Path(str(config["baseline"]["path"]))
    resolved = configured.resolve() if configured.is_absolute() else (project_root / configured).resolve()
    try:
        resolved.relative_to(project_root.resolve())
    except ValueError as exc:
        raise FVKConfigError("baseline.path must stay inside the project directory") from exc
    return resolved


def main(argv: Optional[List[str]] = None) -> None:
    from fvk import __version__
    from fvk.adaptive_ml import train_local_markov_profile
    from fvk.attestation import (
        detect_semantic_drift,
        generate_attestation,
        verify_attestation,
    )
    from fvk.canary import generate_canary_token, inspect_canary_token
    from fvk.diff_scanner import scan_git_diff
    from fvk.git_shield import prepare_commit_msg, verify_head_commit
    from fvk.pqc_auditor import audit_crypto_agility

    arguments = list(sys.argv[1:] if argv is None else argv)
    subcmd = arguments[0] if arguments else ""

    if subcmd == "init":
        init_parser = argparse.ArgumentParser(prog="fvk init", description="Initialize FVK policy and integrations.")
        init_parser.add_argument("path", nargs="?", default=".")
        init_args = init_parser.parse_args(arguments[1:])
        try:
            created = initialize_project(Path(init_args.path))
        except (FVKConfigError, OSError) as exc:
            print("[FVK ERROR] {0}".format(exc), file=sys.stderr)
            sys.exit(2)
        if created:
            for filename in created:
                print("[OK] Created/updated {0}".format(filename))
        else:
            print("[OK] FVK project policy already initialized; no files changed.")
        sys.exit(0)

    if subcmd == "baseline":
        baseline_parser = argparse.ArgumentParser(
            prog="fvk baseline",
            description="Create a secret-free baseline containing SHA-256 fingerprints only.",
        )
        baseline_parser.add_argument("path", nargs="?", default=".")
        baseline_parser.add_argument("--output", type=str)
        baseline_parser.add_argument("--force", action="store_true", help="Replace an existing baseline atomically")
        baseline_args = baseline_parser.parse_args(arguments[1:])
        target = Path(baseline_args.path).resolve()
        project_root = target if target.is_dir() else target.parent
        try:
            config = load_config(project_root)
            output_path = Path(baseline_args.output).resolve() if baseline_args.output else _configured_baseline_path(project_root, config)
            findings = scan_directory(
                target,
                entropy_threshold=float(config["scan"]["entropy_threshold"]),
                ll_threshold=float(config["scan"]["ll_threshold"]),
                config=config,
            )
            count = write_baseline(findings, output_path, force=baseline_args.force)
        except (FVKConfigError, OSError, RuntimeError, ValueError) as exc:
            print("[FVK ERROR] {0}".format(exc), file=sys.stderr)
            sys.exit(2)
        print("[OK] Baseline saved: {0} SHA-256 fingerprints; no secret values were written.".format(count))
        sys.exit(0)

    if subcmd == "run":
        command = arguments[1:]
        if command and command[0] == "--":
            command = command[1:]
        sys.exit(run_with_vault(command, Path.cwd()))

    if subcmd == "audit":
        audit_parser = argparse.ArgumentParser(prog="fvk audit", description="Audit local SSH/AWS keys.")
        audit_parser.add_argument("--max-age", type=int, default=90)
        audit_args = audit_parser.parse_args(arguments[1:])
        stale = audit_local_machine(audit_args.max_age)
        if not stale:
            print("[OK] Local workstation audit clean (rotated within {0} days).".format(audit_args.max_age))
            sys.exit(0)
        print("[ALERT] Found {0} stale credential(s):".format(len(stale)))
        for item in stale:
            print("  - {0}: {1}".format(item["target"], item["issue"]))
        sys.exit(1)

    if subcmd == "blast-radius":
        parser = argparse.ArgumentParser(prog="fvk blast-radius", description="Trace AST secret blast radius.")
        parser.add_argument("path", nargs="?", default=".")
        args = parser.parse_args(arguments[1:])
        results = analyze_blast_radius(Path(args.path))
        if not results:
            print("[OK] No secret variables found in Python AST.")
            sys.exit(0)
        for entry in results:
            print("  * {0} ({1}) -> {2}".format(entry["variable"], entry["defined_in"], entry["impact"]))
        sys.exit(0)

    if subcmd == "attest":
        parser = argparse.ArgumentParser(prog="fvk attest", description="Generate Merkle attestation.")
        parser.add_argument("path", nargs="?", default=".")
        parser.add_argument("--out", default="fvk-attestation.json")
        parser.add_argument("--key-env", default="FVK_ATTEST_KEY")
        args = parser.parse_args(arguments[1:])
        attestation = generate_attestation(Path(args.path), os.environ.get(args.key_env), Path(args.out))
        print("[ATTEST] Status: {0} | Merkle: {1}...".format(attestation["status"], attestation["merkle_root_sha256"][:16]))
        sys.exit(0 if attestation["status"] == "PASS_ZERO_LEAK" else 1)

    if subcmd == "verify":
        parser = argparse.ArgumentParser(prog="fvk verify", description="Verify cryptographic attestation.")
        parser.add_argument("attestation_file")
        parser.add_argument("path", nargs="?", default=".")
        parser.add_argument("--key-env", default="FVK_ATTEST_KEY")
        args = parser.parse_args(arguments[1:])
        try:
            data = json.loads(Path(args.attestation_file).read_text(encoding="utf-8"))
            ok, errors = verify_attestation(data, Path(args.path), os.environ.get(args.key_env))
        except (OSError, json.JSONDecodeError) as exc:
            print("[FVK ERROR] {0}".format(exc), file=sys.stderr)
            sys.exit(2)
        if ok:
            print("[OK] Attestation & Merkle tree verified.")
            sys.exit(0)
        for error in errors:
            print("  - {0}".format(error))
        sys.exit(1)

    if subcmd == "drift":
        parser = argparse.ArgumentParser(prog="fvk drift", description="Detect semantic security posture drift.")
        parser.add_argument("baseline")
        parser.add_argument("candidate")
        args = parser.parse_args(arguments[1:])
        drifts = detect_semantic_drift(
            json.loads(Path(args.baseline).read_text(encoding="utf-8")),
            json.loads(Path(args.candidate).read_text(encoding="utf-8")),
        )
        if not drifts:
            print("[OK] Zero negative security posture drift.")
            sys.exit(0)
        for drift in drifts:
            print("  * {0}".format(drift))
        sys.exit(1)

    if subcmd == "shield":
        parser = argparse.ArgumentParser(prog="fvk shield", description="Git commit Merkle shield.")
        parser.add_argument("--install", action="store_true")
        parser.add_argument("--prepare-msg", type=str)
        parser.add_argument("--verify-head", action="store_true")
        args = parser.parse_args(arguments[1:])
        if args.install:
            hooks_dir = Path.cwd() / ".git" / "hooks"
            if not hooks_dir.is_dir():
                print("[ERROR] .git/hooks not found.", file=sys.stderr)
                sys.exit(2)
            hook = hooks_dir / "prepare-commit-msg"
            with hook.open("w", encoding="utf-8", newline="\n") as hook_stream:
                hook_stream.write('#!/bin/sh\nfvk shield --prepare-msg "$1"\n')
            if os.name != "nt":
                os.chmod(hook, 0o700)
            print("[OK] FVK Shield hook installed -> {0}".format(hook))
            sys.exit(0)
        if args.prepare_msg:
            sys.exit(prepare_commit_msg(Path(args.prepare_msg), Path.cwd(), version=__version__))
        if args.verify_head:
            ok, message = verify_head_commit(Path.cwd())
            print("[FVK SHIELD] {0}".format(message))
            sys.exit(0 if ok else 1)
        sys.exit(2)

    if subcmd == "train":
        parser = argparse.ArgumentParser(
            prog="fvk train",
            description="Train a local Dirichlet-Multinomial Markov profile to suppress domain false positives.",
        )
        parser.add_argument("path", nargs="?", default=".")
        args = parser.parse_args(arguments[1:])
        profile_file = train_local_markov_profile(Path(args.path))
        print("[OK] Local Bayesian Markov profile saved -> {0}".format(profile_file))
        sys.exit(0)

    if subcmd == "canary":
        parser = argparse.ArgumentParser(prog="fvk canary", description="Generate or inspect cryptographic honeytoken keys.")
        parser.add_argument("--tag", default="default-repo", help="Repository tag embedded in canary")
        parser.add_argument("--inspect", type=str, help="Decode metadata from an existing canary token")
        args = parser.parse_args(arguments[1:])
        if args.inspect:
            info = inspect_canary_token(args.inspect)
            for key, value in info.items():
                print("  {0}: {1}".format(key, value))
            sys.exit(0 if info.get("is_fvk_canary") else 1)
        print("[CANARY] Decoy token generated: {0}".format(generate_canary_token(args.tag)))
        sys.exit(0)

    if subcmd == "crypto-audit":
        parser = argparse.ArgumentParser(
            prog="fvk crypto-audit",
            description="Audit codebase for PQC readiness (NIST FIPS 203) and weak primitives.",
        )
        parser.add_argument("path", nargs="?", default=".")
        args = parser.parse_args(arguments[1:])
        crypto_issues = audit_crypto_agility(Path(args.path))
        if not crypto_issues:
            print("[OK] Cryptographic agility audit clean (no weak or Shor-vulnerable primitives).")
            sys.exit(0)
        print("[ALERT] Found {0} cryptographic hygiene issue(s):\n".format(len(crypto_issues)))
        for item in crypto_issues:
            print("  * [{0}] {1} -> {2}".format(item["primitive"], item["location"], item["recommendation"]))
        sys.exit(1)

    parser = argparse.ArgumentParser(
        prog="fvk",
        description="ForgottenVaultKeys {0} — zero-dependency secret scanner and developer security toolkit.".format(__version__),
    )
    parser.add_argument("paths", nargs="*", default=["."])
    parser.add_argument("--version", action="version", version="%(prog)s {0}".format(__version__))
    parser.add_argument("--roast", action="store_true")
    parser.add_argument("--entropy", type=float, default=None)
    parser.add_argument("--normalized-entropy", type=float, default=None)
    parser.add_argument("--ll-threshold", type=float, default=None)
    parser.add_argument("--workers", type=int, default=None)
    parser.add_argument("--git-history", action="store_true")
    parser.add_argument("--remote", type=str)
    parser.add_argument("--remediate", action="store_true")
    parser.add_argument("--secret-length", type=int, default=32)
    parser.add_argument("--sarif", type=str)
    parser.add_argument("--json", action="store_true", help="Write machine-readable JSON findings to stdout")
    parser.add_argument("--quiet", action="store_true", help="Suppress human-readable status output")
    parser.add_argument("--no-baseline", action="store_true", help="Do not suppress known baseline findings")
    parser.add_argument("--staged", action="store_true", help="Scan only staged Git diff additions")
    parser.add_argument("--diff", type=str, help="Scan only added lines compared to a Git revision")
    args = parser.parse_args(arguments)
    if args.staged and args.diff:
        parser.error("--staged and --diff cannot be used together")

    paths = args.paths or ["."]
    first_target = Path(paths[0]).resolve()
    project_root = first_target if first_target.is_dir() else first_target.parent
    try:
        config = load_config(project_root)
        scan_config = config["scan"]
        entropy_threshold = float(args.entropy if args.entropy is not None else scan_config["entropy_threshold"])
        ll_threshold = float(args.ll_threshold if args.ll_threshold is not None else scan_config["ll_threshold"])
        if args.entropy is not None and (not math.isfinite(args.entropy) or args.entropy < 0.0):
            raise FVKConfigError("--entropy must be a finite non-negative number")
        if args.ll_threshold is not None and not math.isfinite(args.ll_threshold):
            raise FVKConfigError("--ll-threshold must be finite")
        if args.normalized_entropy is not None:
            if not math.isfinite(args.normalized_entropy) or not 0.0 <= args.normalized_entropy <= 1.0:
                raise FVKConfigError("--normalized-entropy must be between 0 and 1")
            config["scan"]["normalized_entropy_threshold"] = args.normalized_entropy
        if args.workers is not None:
            if args.workers < 0:
                raise FVKConfigError("--workers must be zero (auto) or a positive integer")
            config["scan"]["workers"] = args.workers

        all_findings: List[Dict[str, Any]] = []
        if args.staged or args.diff:
            all_findings.extend(
                scan_git_diff(
                    project_root,
                    staged=args.staged,
                    diff_ref=args.diff,
                    entropy_threshold=entropy_threshold,
                    ll_threshold=ll_threshold,
                    config=config,
                )
            )
        elif args.remote:
            with tempfile.TemporaryDirectory(prefix="fvk-remote-") as temporary_dir:
                clone_path = Path(temporary_dir) / "target_repo"
                git_binary = shutil.which("git")
                if not git_binary:
                    raise RuntimeError("Git executable was not found on PATH")
                if args.remote.startswith("-"):
                    raise ValueError("Remote URL must not begin with an option prefix")
                subprocess.run(  # nosec B603
                    [git_binary, "clone", "--depth", "1", "--", args.remote, str(clone_path)],
                    check=True,
                )
                remote_config = load_config(clone_path)
                all_findings.extend(scan_directory(clone_path, entropy_threshold, ll_threshold, config=remote_config))
                all_findings.extend(scan_git_history(clone_path, entropy_threshold, ll_threshold))
        else:
            for raw_path in paths:
                target = Path(raw_path).resolve()
                all_findings.extend(
                    scan_directory(
                        target,
                        entropy_threshold,
                        ll_threshold,
                        workers=args.workers,
                        config=config,
                    )
                )
                if args.git_history and target.is_dir() and (target / ".git").exists():
                    all_findings.extend(scan_git_history(target, entropy_threshold, ll_threshold))

        if not args.no_baseline:
            baseline_path = _configured_baseline_path(project_root, config)
            all_findings = filter_baseline(all_findings, load_baseline(baseline_path))

        if args.sarif:
            export_sarif(all_findings, Path(args.sarif))

        if args.remediate and all_findings and not args.remote and not (args.staged or args.diff):
            apply_remediation(all_findings, project_root, args.secret_length)

    except (FVKConfigError, OSError, RuntimeError, ValueError, subprocess.CalledProcessError) as exc:
        print("[FVK ERROR] {0}".format(exc), file=sys.stderr)
        sys.exit(2)

    if args.json:
        print(json.dumps(all_findings, indent=2, sort_keys=True))
    elif all_findings:
        if not args.quiet:
            print("[ALERT] ForgottenVaultKeys: Detected {0} new issue(s)\n".format(len(all_findings)))
            for item in all_findings:
                print("[{0}] {1} -> {2}:{3}".format(item["rule_id"], item["name"], item["file"], item["line"]))
                print("    Snippet: {0}".format(item["snippet"]))
                if args.roast:
                    print("    Comment: {0}".format(item["roast"]))
                print()
    elif not args.quiet:
        print("[OK] ForgottenVaultKeys: clean scan; no new findings.")

    sys.exit(1 if all_findings else 0)


if __name__ == "__main__":
    main()



