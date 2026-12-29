"""
ForgottenVaultKeys (fvk) v1.19.0 — Zero-dependency secret scanner, ML bigram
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
    known_token_prefix,
    length_normalized_entropy,
    markov_log_likelihood,
)
from fvk.runtime import run_with_vault

IGNORED_DIRS = {
    ".git",
    ".mycodex",
    ".workstate",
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
    scan_config = (config or {}).get("scan", config or {})
    max_file_size = int(scan_config.get("max_file_size", DEFAULT_CONFIG["scan"]["max_file_size"]))
    try:
        raw = filepath.read_bytes()
    except OSError as exc:
        raise OSError("Unable to read scan target {0}: {1}".format(filepath, exc)) from exc
    if not raw or len(raw) > max_file_size or b"\x00" in raw:
        return []
    try:
        content = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return []
    if project_root is None:
        project_root = filepath.parent
    return _scan_text_content(
        content,
        filepath=filepath,
        entropy_threshold=entropy_threshold,
        ll_threshold=ll_threshold,
        config=config,
        project_root=project_root,
        display_path=display_path,
        start_line=start_line,
        honor_inline_ignores=True,
        use_adaptive_profile=True,
    )


def scan_content(
    content: str,
    display_path: str = "memory.txt",
    entropy_threshold: float = 4.6,
    ll_threshold: float = -4.45,
    config: Optional[Dict[str, Any]] = None,
    project_root: Optional[Path] = None,
    honor_inline_ignores: bool = True,
    use_adaptive_profile: bool = True,
) -> List[Dict[str, Any]]:
    """Scan in-memory UTF-8 text without creating a temporary file on disk."""
    if not isinstance(content, str):
        raise TypeError("content must be a string")
    scan_config = (config or {}).get("scan", config or {})
    max_file_size = int(scan_config.get("max_file_size", DEFAULT_CONFIG["scan"]["max_file_size"]))
    if not content or len(content) > max_file_size:
        return []
    raw = content.encode("utf-8")
    if len(raw) > max_file_size or b"\x00" in raw:
        return []
    if project_root is None:
        project_root = Path.cwd()
    return _scan_text_content(
        content,
        filepath=Path(display_path),
        entropy_threshold=entropy_threshold,
        ll_threshold=ll_threshold,
        config=config,
        project_root=project_root,
        display_path=display_path,
        start_line=1,
        honor_inline_ignores=honor_inline_ignores,
        use_adaptive_profile=use_adaptive_profile,
    )


def _scan_text_content(
    content: str,
    filepath: Path,
    entropy_threshold: float,
    ll_threshold: float,
    config: Optional[Dict[str, Any]],
    project_root: Optional[Path],
    display_path: Optional[str],
    start_line: int,
    honor_inline_ignores: bool,
    use_adaptive_profile: bool,
) -> List[Dict[str, Any]]:
    """Shared detection core for file-backed and in-memory content."""
    findings: List[Dict[str, Any]] = []
    scan_config = (config or {}).get("scan", config or {})
    if project_root is None:
        project_root = filepath.parent
    path_label = _relative_label(filepath, project_root, display_path)
    custom_profile = None
    if use_adaptive_profile and project_root is not None:
        from fvk.adaptive_ml import load_local_markov_profile

        custom_profile = load_local_markov_profile(project_root)
    python_context = _collect_python_context(content) if filepath.suffix.lower() in {".py", ".pyw"} else {}

    for offset, line in enumerate(content.splitlines()):
        line_num = start_line + offset
        if honor_inline_ignores and IGNORE_DIRECTIVE_RE.search(line):
            continue

        for rule in RULES:
            match = rule["pattern"].search(line)
            if match:
                var_name = (
                    match.group(1)
                    if match.lastindex and match.lastindex >= 1
                    else "SECRET_VALUE"
                )
                fingerprint = _finding_fingerprint(path_label, rule["id"], line)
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
                        "finding_id": fingerprint[:12],
                        "evidence": {
                            "kind": "deterministic_pattern",
                            "confidence": "high",
                            "provider_prefix": known_token_prefix(match.group(2)) if match.lastindex and match.lastindex >= 2 else None,
                            "signals": ["Matched the built-in detector: {0}.".format(rule["name"])],
                        },
                        "fingerprint": fingerprint,
                    }
                )

        for jwt_match in JWT_PATTERN.findall(line):
            for issue in inspect_jwt(jwt_match):
                rule_id = "FVK-JWT"
                fingerprint = _finding_fingerprint(path_label, rule_id, line, issue)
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
                        "finding_id": fingerprint[:12],
                        "evidence": {
                            "kind": "jwt_hygiene",
                            "confidence": "high",
                            "signals": [issue],
                        },
                        "fingerprint": fingerprint,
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
                ll_score = markov_log_likelihood(payload, custom_profile=custom_profile)
                normalized = length_normalized_entropy(payload, entropy)
                fingerprint = _finding_fingerprint(path_label, "FVK-ENT", line, token)
                normalized_threshold = float(
                    scan_config.get("normalized_entropy_threshold", DEFAULT_CONFIG["scan"]["normalized_entropy_threshold"])
                )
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
                        "finding_id": fingerprint[:12],
                        "evidence": {
                            "kind": "statistical_entropy_markov",
                            "confidence": "medium",
                            "payload_length": len(payload),
                            "provider_prefix": known_token_prefix(token),
                            "signals": {
                                "shannon_entropy_bits_per_char": round(entropy, 4),
                                "length_normalized_entropy": round(normalized, 4),
                                "normalized_entropy_threshold": normalized_threshold,
                                "markov_bigram_log_likelihood": round(ll_score, 4),
                                "effective_markov_ll_max": round(ll_threshold + (0.25 if context_hint else 0.0), 4),
                                "sensitive_variable_context": context_hint,
                                "variable_name": variable_name,
                            },
                        },
                        "fingerprint": fingerprint,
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

    from fvk import __version__

    sarif_log = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ForgottenVaultKeys",
                        "version": __version__,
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

    if subcmd == "approval":
        from fvk.approval import (
            ApprovalError,
            decide_approval_request,
            initialize_approval_store,
            list_approval_requests,
            prune_approval_requests,
            redact_approval_arguments,
        )

        approval_parser = argparse.ArgumentParser(
            prog="fvk approval",
            description="Review and decide invocation-bound MCP capability approval requests as the trusted operator.",
        )
        approval_commands = approval_parser.add_subparsers(dest="approval_command")
        init_parser = approval_commands.add_parser("store-init", help="Create a gateway-writable/operator-readable approval inbox.")
        init_parser.add_argument("--store", required=True, type=Path)
        init_parser.add_argument("--root", required=True, type=Path)
        init_parser.add_argument("--trusted-policy-store", required=True, type=Path)
        init_parser.add_argument("--trusted-policy-sha256", required=True)
        init_parser.add_argument("--capability-store", required=True, type=Path)
        init_parser.add_argument("--gateway-uid", required=True, type=int)
        init_parser.add_argument("--state-dir", required=True, type=Path, help="Persistent gateway-owned mode-0700 budget and replay state directory")
        init_parser.add_argument("--json", action="store_true")

        list_parser = approval_commands.add_parser("list", help="List pending and completed approval challenges.")
        list_parser.add_argument("--store", required=True, type=Path)
        list_parser.add_argument("--root", required=True, type=Path)
        list_parser.add_argument("--json", action="store_true")

        for command_name, description in (
            ("approve", "Approve one exact invocation after interactive digest confirmation."),
            ("deny", "Deny one exact invocation after interactive digest confirmation."),
        ):
            decision_parser = approval_commands.add_parser(command_name, help=description)
            decision_parser.add_argument("--store", required=True, type=Path)
            decision_parser.add_argument("--root", required=True, type=Path)
            decision_parser.add_argument("--request-id", required=True)

        prune_parser = approval_commands.add_parser("prune", help="Remove old approval request/decision records.")
        prune_parser.add_argument("--store", required=True, type=Path)
        prune_parser.add_argument("--root", required=True, type=Path)
        prune_parser.add_argument("--older-than", type=int, default=86400, help="Retention age in seconds (default: 86400)")
        prune_parser.add_argument("--json", action="store_true")

        approval_args = approval_parser.parse_args(arguments[1:])
        if approval_args.approval_command is None:
            approval_parser.error("choose a command: store-init, list, approve, deny or prune")
        try:
            if approval_args.approval_command == "store-init":
                report = initialize_approval_store(
                    approval_args.store, approval_args.root, approval_args.trusted_policy_store,
                    approval_args.trusted_policy_sha256, approval_args.capability_store,
                    approval_args.gateway_uid,
                    approval_args.state_dir,
                )
            elif approval_args.approval_command == "list":
                requests = list_approval_requests(approval_args.store, approval_args.root)
                report = {
                    "schema": "fvk.approval-list.v1",
                    "requests": [
                        {
                            **item,
                            "invocation": {
                                **item["invocation"],
                                "arguments": redact_approval_arguments(item["invocation"]["arguments"]),
                            },
                        }
                        for item in requests
                    ],
                }
            elif approval_args.approval_command == "prune":
                report = {"schema": "fvk.approval-prune.v1", **prune_approval_requests(
                    approval_args.store, approval_args.root, approval_args.older_than
                )}
            else:
                if not sys.stdin.isatty() or not sys.stdout.isatty():
                    raise ApprovalError("approve/deny requires an interactive TTY; non-interactive approval is refused")
                request_id = approval_args.request_id
                matches = [
                    item for item in list_approval_requests(approval_args.store, approval_args.root)
                    if item["request_id"] == request_id
                ]
                if not matches or matches[0]["status"] != "pending":
                    raise ApprovalError("approval request is missing, expired or already decided")
                request = matches[0]
                invocation = request["invocation"]
                print("FVK OPERATOR APPROVAL — review the exact MCP invocation before deciding")
                print("Request ID: {0}".format(request_id))
                print("Principal: {0} | Task: {1} | Session: {2}".format(
                    invocation["principal"], invocation["task_id"], invocation["session_id"]
                ))
                print("OS identities: operator={0} gateway={1} agent={2} upstream-server={3}".format(
                    invocation["operator_uid"], invocation["gateway_uid"],
                    invocation["agent_uid"], invocation["server_uid"],
                ))
                print("MCP server: {0} | Transport: {1}".format(invocation["server_id"], invocation["transport"]))
                print("Approval provider: {0} | Lease: {1}".format(invocation["approval_provider_id"], invocation["lease_id"]))
                print("Action: {0} {1}".format(invocation["method"], invocation["target"]))
                print("Arguments (sensitive values redacted for display; digest covers the exact originals):")
                print(json.dumps(redact_approval_arguments(invocation["arguments"]), indent=2, sort_keys=True, ensure_ascii=False))
                print("Additional MCP parameter keys bound: {0}".format(", ".join(invocation["mcp_context_keys"]) or "(none)"))
                print("Full MCP request context SHA-256: {0}".format(invocation["mcp_context_sha256"]))
                print("Opaque MRTR requestState/inputResponses values are digest-bound but not displayed as approval instructions.")
                print("Lease SHA-256: {0}".format(invocation["lease_sha256"]))
                print("Trusted policy SHA-256: {0}".format(invocation["policy_sha256"]))
                print("Lease expires at: {0} | Approval request expires at: {1}".format(
                    invocation["lease_expires_at"], request["expires_at"]
                ))
                print("Invocation SHA-256: {0}".format(request["invocation_sha256"]))
                confirmed = input("Type the full invocation SHA-256 to {0}: ".format(approval_args.approval_command)).strip()
                report = decide_approval_request(
                    approval_args.store, approval_args.root, request_id,
                    approval_args.approval_command, confirmed,
                )
        except (ApprovalError, EOFError, OSError, RuntimeError, ValueError) as exc:
            print("[FVK APPROVAL ERROR] {0}".format(exc), file=sys.stderr)
            sys.exit(2)
        if getattr(approval_args, "json", False):
            print(json.dumps(report, indent=2, sort_keys=True))
        elif approval_args.approval_command in {"approve", "deny"}:
            print("[FVK APPROVAL] {0} request {1} as operator UID {2}".format(
                report["decision"], report["request_id"], report["approver_uid"]
            ))
        else:
            print("[FVK APPROVAL] {0}".format(approval_args.approval_command))
            for key in ("store", "gateway_uid", "store_mode", "requests_mode", "decisions_mode", "requests_removed", "decisions_removed"):
                if key in report:
                    print("  {0}: {1}".format(key, report[key]))
            if approval_args.approval_command == "list":
                for item in report["requests"]:
                    inv = item["invocation"]
                    print("  {0} {1}: {2} {3} ({4})".format(
                        item["request_id"], item["status"], inv["method"], inv["target"], inv["principal"]
                    ))
        sys.exit(0)

    if subcmd == "capability":
        from fvk.capability_leases import (
            CapabilityLeaseError,
            attenuate_capability_lease,
            initialize_capability_store,
            issue_capability_lease,
            load_capability_spec,
            revoke_capability_lease,
            verify_capability_lease,
        )

        capability_parser = argparse.ArgumentParser(
            prog="fvk capability",
            description="Issue, attenuate, verify and revoke operator-controlled task-scoped MCP capability leases.",
        )
        capability_commands = capability_parser.add_subparsers(dest="capability_command")
        init_parser = capability_commands.add_parser(
            "store-init", help="Create an operator-owned lease registry bound to a trusted policy digest."
        )
        init_parser.add_argument("--store", required=True, type=Path)
        init_parser.add_argument("--root", required=True, type=Path, help="Full agent-writable project root")
        init_parser.add_argument("--trusted-policy-store", required=True, type=Path)
        init_parser.add_argument("--trusted-policy-sha256", required=True)
        init_parser.add_argument("--json", action="store_true")

        issue_parser = capability_commands.add_parser("issue", help="Issue a new operator-owned root lease.")
        issue_parser.add_argument("--store", required=True, type=Path)
        issue_parser.add_argument("--root", required=True, type=Path)
        issue_parser.add_argument("--spec", required=True, type=Path, help="Bounded fvk.capability-lease.v1 JSON specification")
        issue_parser.add_argument("--json", action="store_true")

        attenuate_parser = capability_commands.add_parser(
            "attenuate", help="Issue a child lease whose authority is strictly narrower than its parent."
        )
        attenuate_parser.add_argument("--store", required=True, type=Path)
        attenuate_parser.add_argument("--root", required=True, type=Path)
        attenuate_parser.add_argument("--parent", required=True, help="Parent lease ID")
        attenuate_parser.add_argument("--spec", required=True, type=Path)
        attenuate_parser.add_argument("--json", action="store_true")

        verify_parser = capability_commands.add_parser(
            "verify", help="Verify an active lease, every ancestor and trusted launcher bindings."
        )
        verify_parser.add_argument("--store", required=True, type=Path)
        verify_parser.add_argument("--root", required=True, type=Path)
        verify_parser.add_argument("--lease", required=True)
        verify_parser.add_argument("--policy-sha256", required=True)
        verify_parser.add_argument("--principal")
        verify_parser.add_argument("--agent-uid", type=int)
        verify_parser.add_argument("--server-uid", type=int)
        verify_parser.add_argument("--task")
        verify_parser.add_argument("--session")
        verify_parser.add_argument("--server-id")
        verify_parser.add_argument("--json", action="store_true")

        revoke_parser = capability_commands.add_parser("revoke", help="Revoke a lease and all descendant leases.")
        revoke_parser.add_argument("--store", required=True, type=Path)
        revoke_parser.add_argument("--root", required=True, type=Path)
        revoke_parser.add_argument("--lease", required=True)
        revoke_parser.add_argument("--json", action="store_true")

        capability_args = capability_parser.parse_args(arguments[1:])
        if capability_args.capability_command is None:
            capability_parser.error("choose a command: store-init, issue, attenuate, verify or revoke")
        try:
            if capability_args.capability_command == "store-init":
                report = initialize_capability_store(
                    capability_args.store,
                    capability_args.trusted_policy_store,
                    capability_args.trusted_policy_sha256,
                    capability_args.root,
                )
            elif capability_args.capability_command == "issue":
                report = issue_capability_lease(
                    capability_args.store,
                    capability_args.root,
                    load_capability_spec(capability_args.spec),
                )
            elif capability_args.capability_command == "attenuate":
                report = attenuate_capability_lease(
                    capability_args.store,
                    capability_args.root,
                    capability_args.parent,
                    load_capability_spec(capability_args.spec),
                )
            elif capability_args.capability_command == "verify":
                report = verify_capability_lease(
                    capability_args.store,
                    capability_args.root,
                    capability_args.lease,
                    capability_args.policy_sha256,
                    principal=capability_args.principal,
                    agent_uid=capability_args.agent_uid,
                    server_uid=capability_args.server_uid,
                    task_id=capability_args.task,
                    session_id=capability_args.session,
                    server_id=capability_args.server_id,
                )
            else:
                report = revoke_capability_lease(
                    capability_args.store,
                    capability_args.root,
                    capability_args.lease,
                )
        except (CapabilityLeaseError, OSError, RuntimeError, ValueError) as exc:
            if capability_args.json:
                print(json.dumps({"schema": "fvk.capability-report.v1", "valid": False, "error": str(exc)}, indent=2, sort_keys=True))
            else:
                print("[FVK CAPABILITY ERROR] {0}".format(exc), file=sys.stderr)
            sys.exit(2)
        if capability_args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            print("[FVK CAPABILITY] {0}".format(capability_args.capability_command))
            for key in ("store", "lease_id", "policy_sha256", "expires_at", "max_uses", "action_count", "revoked"):
                if key in report:
                    print("  {0}: {1}".format(key, report[key]))
            if report.get("next_step"):
                print("  Next: {0}".format(report["next_step"]))
        sys.exit(0)

    if subcmd == "action-ledger":
        from fvk.action_ledger import (
            ActionLedgerError,
            initialize_action_ledger_store,
            reconcile_action,
            serve_action_ledger,
            verify_action_ledger,
        )
        from fvk.policy_store import PolicyStoreError

        ledger_parser = argparse.ArgumentParser(
            prog="fvk action-ledger",
            description="Operate the independent operator-owned MCP action receipt sink.",
        )
        ledger_commands = ledger_parser.add_subparsers(dest="ledger_command")
        init_parser = ledger_commands.add_parser(
            "store-init", help="Create a private receipt store bound to trusted policy, capability registry and OS identities."
        )
        init_parser.add_argument("--store", required=True, type=Path)
        init_parser.add_argument("--root", required=True, type=Path)
        init_parser.add_argument("--trusted-policy-store", required=True, type=Path)
        init_parser.add_argument("--trusted-policy-sha256", required=True)
        init_parser.add_argument("--capability-store", required=True, type=Path)
        init_parser.add_argument("--gateway-uid", required=True, type=int)
        init_parser.add_argument("--agent-uid", required=True, type=int)
        init_parser.add_argument("--server-uid", required=True, type=int)
        init_parser.add_argument("--json", action="store_true")

        serve_parser = ledger_commands.add_parser(
            "serve", help="Run the operator-owned peer-credential-authenticated Unix socket sink."
        )
        serve_parser.add_argument("--store", required=True, type=Path)
        serve_parser.add_argument("--root", required=True, type=Path)
        serve_parser.add_argument("--socket", required=True, type=Path)

        verify_parser = ledger_commands.add_parser(
            "verify", help="Verify the complete receipt and checkpoint chains and enumerate unresolved intents."
        )
        verify_parser.add_argument("--store", required=True, type=Path)
        verify_parser.add_argument("--root", required=True, type=Path)
        verify_parser.add_argument("--json", action="store_true")

        reconcile_parser = ledger_commands.add_parser(
            "reconcile", help="Append an operator-asserted outcome for an unresolved intent after an interactive confirmation."
        )
        reconcile_parser.add_argument("--store", required=True, type=Path)
        reconcile_parser.add_argument("--root", required=True, type=Path)
        reconcile_parser.add_argument("--action-id", required=True)
        reconcile_parser.add_argument("--outcome", required=True, choices=("completed", "not-executed", "unknown"))
        reconcile_parser.add_argument("--json", action="store_true")

        ledger_args = ledger_parser.parse_args(arguments[1:])
        if ledger_args.ledger_command is None:
            ledger_parser.error("choose a command: store-init, serve, verify or reconcile")
        try:
            if ledger_args.ledger_command == "store-init":
                report = initialize_action_ledger_store(
                    ledger_args.store, ledger_args.root, ledger_args.trusted_policy_store,
                    ledger_args.trusted_policy_sha256, ledger_args.capability_store,
                    ledger_args.gateway_uid, ledger_args.agent_uid, ledger_args.server_uid,
                )
            elif ledger_args.ledger_command == "serve":
                serve_action_ledger(ledger_args.store, ledger_args.root, ledger_args.socket)
                return
            elif ledger_args.ledger_command == "verify":
                report = verify_action_ledger(ledger_args.store, ledger_args.root)
            else:
                if not sys.stdin.isatty() or not sys.stdout.isatty():
                    raise ActionLedgerError("action reconciliation requires an interactive operator TTY")
                print("FVK ACTION RECONCILIATION — inspect the original intent and upstream state first")
                print("Action ID: {0}".format(ledger_args.action_id))
                print("Requested operator assertion: {0}".format(ledger_args.outcome))
                confirmed_action_id = input("Type the complete action ID to append this reconciliation: ").strip()
                report = reconcile_action(
                    ledger_args.store, ledger_args.root, ledger_args.action_id,
                    ledger_args.outcome, confirmed_action_id, True,
                )
        except (ActionLedgerError, PolicyStoreError, OSError, RuntimeError, ValueError, TypeError, KeyError, EOFError) as exc:
            if getattr(ledger_args, "json", False):
                print(json.dumps({"schema": "fvk.action-ledger-report.v1", "valid": False, "error": str(exc)}, indent=2, sort_keys=True))
            else:
                print("[FVK ACTION LEDGER ERROR] {0}".format(exc), file=sys.stderr)
            sys.exit(2)
        if getattr(ledger_args, "json", False):
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            print("[FVK ACTION LEDGER] {0}".format(ledger_args.ledger_command))
            for key in (
                "store", "records", "checkpoints", "actions", "intents", "completed_outcomes",
                "unresolved_intents", "operator_uid", "gateway_uid", "policy_sha256",
                "capability_manifest_sha256", "action_id", "outcome_class",
            ):
                if key in report:
                    print("  {0}: {1}".format(key, report[key]))
            if report.get("message"):
                print("  {0}".format(report["message"]))
        if ledger_args.ledger_command == "verify":
            sys.exit(0 if report.get("valid") and report.get("unresolved_intents") == 0 else 1)
        sys.exit(0)

    if subcmd == "tool-descriptor":
        from fvk.tool_descriptors import (
            ToolDescriptorError,
            initialize_tool_descriptor_store,
            list_tool_descriptor_pins,
            load_tool_descriptor_file,
            pin_tool_descriptor,
            review_tool_descriptor,
            revoke_tool_descriptor,
            verify_tool_descriptor_store,
        )

        descriptor_parser = argparse.ArgumentParser(
            prog="fvk tool-descriptor",
            description="Provision and operate operator-reviewed canonical MCP tool descriptor pins.",
        )
        descriptor_commands = descriptor_parser.add_subparsers(dest="descriptor_command")

        init_parser = descriptor_commands.add_parser(
            "store-init", help="Create an operator-owned descriptor pin store bound to policy, lease registry and OS identities."
        )
        init_parser.add_argument("--store", required=True, type=Path)
        init_parser.add_argument("--root", required=True, type=Path)
        init_parser.add_argument("--trusted-policy-store", required=True, type=Path)
        init_parser.add_argument("--trusted-policy-sha256", required=True)
        init_parser.add_argument("--capability-store", required=True, type=Path)
        init_parser.add_argument("--gateway-uid", required=True, type=int)
        init_parser.add_argument("--agent-uid", required=True, type=int)
        init_parser.add_argument("--server-uid", required=True, type=int)
        init_parser.add_argument("--server-id", required=True)
        init_parser.add_argument("--json", action="store_true")

        pin_parser = descriptor_commands.add_parser(
            "pin", help="Approve and pin the complete descriptor in an operator-reviewed snapshot."
        )
        pin_parser.add_argument("--store", required=True, type=Path)
        pin_parser.add_argument("--root", required=True, type=Path)
        pin_parser.add_argument("--server-id", required=True)
        pin_parser.add_argument("--descriptor", required=True, type=Path, help="JSON file captured from trusted upstream tools/list")
        pin_parser.add_argument("--reason", required=True, help="Operator review rationale, 1..512 printable characters")
        pin_parser.add_argument("--json", action="store_true")

        revoke_parser = descriptor_commands.add_parser(
            "revoke", help="Immediately revoke a pinned tool; gateways fail closed on their next invocation."
        )
        revoke_parser.add_argument("--store", required=True, type=Path)
        revoke_parser.add_argument("--root", required=True, type=Path)
        revoke_parser.add_argument("--server-id", required=True)
        revoke_parser.add_argument("--tool-name", required=True)
        revoke_parser.add_argument("--reason", required=True)
        revoke_parser.add_argument("--json", action="store_true")

        review_parser = descriptor_commands.add_parser(
            "review", help="Compare a newly captured descriptor with the active operator pin without mutating it."
        )
        review_parser.add_argument("--store", required=True, type=Path)
        review_parser.add_argument("--root", required=True, type=Path)
        review_parser.add_argument("--server-id", required=True)
        review_parser.add_argument("--descriptor", required=True, type=Path)
        review_parser.add_argument("--json", action="store_true")

        list_parser = descriptor_commands.add_parser("list", help="List active/revoked pins and review history.")
        list_parser.add_argument("--store", required=True, type=Path)
        list_parser.add_argument("--root", required=True, type=Path)
        list_parser.add_argument("--server-id", required=True)
        list_parser.add_argument("--json", action="store_true")

        verify_parser = descriptor_commands.add_parser("verify", help="Verify the complete store binding, pin registry and operator review history.")
        verify_parser.add_argument("--store", required=True, type=Path)
        verify_parser.add_argument("--root", required=True, type=Path)
        verify_parser.add_argument("--server-id", required=True)
        verify_parser.add_argument("--json", action="store_true")

        descriptor_args = descriptor_parser.parse_args(arguments[1:])
        if descriptor_args.descriptor_command is None:
            descriptor_parser.error("choose a command: store-init, pin, revoke, review, list or verify")
        try:
            if descriptor_args.descriptor_command == "store-init":
                report = initialize_tool_descriptor_store(
                    descriptor_args.store, descriptor_args.root,
                    descriptor_args.trusted_policy_store, descriptor_args.trusted_policy_sha256,
                    descriptor_args.capability_store, descriptor_args.gateway_uid,
                    descriptor_args.agent_uid, descriptor_args.server_uid, descriptor_args.server_id,
                )
            elif descriptor_args.descriptor_command == "pin":
                descriptor = load_tool_descriptor_file(descriptor_args.descriptor)
                report = pin_tool_descriptor(
                    descriptor_args.store, descriptor_args.root, descriptor_args.server_id,
                    descriptor, descriptor_args.reason,
                )
            elif descriptor_args.descriptor_command == "revoke":
                report = revoke_tool_descriptor(
                    descriptor_args.store, descriptor_args.root, descriptor_args.server_id,
                    descriptor_args.tool_name, descriptor_args.reason,
                )
            elif descriptor_args.descriptor_command == "review":
                descriptor = load_tool_descriptor_file(descriptor_args.descriptor)
                report = review_tool_descriptor(
                    descriptor_args.store, descriptor_args.root, descriptor_args.server_id, descriptor,
                )
            elif descriptor_args.descriptor_command == "list":
                report = list_tool_descriptor_pins(
                    descriptor_args.store, descriptor_args.root, descriptor_args.server_id,
                )
            else:
                report = verify_tool_descriptor_store(
                    descriptor_args.store, descriptor_args.root, descriptor_args.server_id,
                )
        except (ToolDescriptorError, OSError, RuntimeError, ValueError, TypeError, KeyError) as exc:
            if getattr(descriptor_args, "json", False):
                print(json.dumps({"schema": "fvk.tool-descriptor-report.v1", "valid": False, "error": str(exc)}, indent=2, sort_keys=True))
            else:
                print("[FVK TOOL DESCRIPTOR ERROR] {0}".format(exc), file=sys.stderr)
            sys.exit(2)
        if getattr(descriptor_args, "json", False):
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            print("[FVK TOOL DESCRIPTOR] {0}".format(descriptor_args.descriptor_command))
            if descriptor_args.descriptor_command == "list":
                for name, entry in sorted(report["pins"].items()):
                    print("  {0}: {1} {2}".format(name, entry["status"], entry["descriptor_sha256"]))
                print("  operator review history entries: {0}".format(report["history_count"]))
            else:
                for key in (
                    "store", "server_id", "policy_sha256", "capability_manifest_sha256",
                    "gateway_uid", "agent_uid", "server_uid", "tool_name", "status",
                    "descriptor_sha256", "previous_descriptor_sha256", "matches_pin",
                    "active_pins", "revoked_tools", "history_count",
                ):
                    if key in report:
                        print("  {0}: {1}".format(key, report[key]))
                if report.get("message"):
                    print("  {0}".format(report["message"]))
        if descriptor_args.descriptor_command == "verify":
            sys.exit(0 if report.get("valid") else 1)
        if descriptor_args.descriptor_command == "review":
            sys.exit(0 if report.get("matches_pin") else 1)
        sys.exit(0)

    if subcmd == "mcp-http":
        from fvk.streamable_http import (
            HTTP_BODY_LIMIT,
            StreamableHTTPConfig,
            StreamableHTTPError,
            serve_streamable_http,
        )

        http_parser = argparse.ArgumentParser(
            prog="fvk mcp-http",
            description="Run stateless MCP 2026-07-28 Streamable HTTP ingress over the shared strict stdio security gateway.",
        )
        http_parser.add_argument("--root", required=True, type=Path, help="Untrusted project root")
        http_parser.add_argument("--agent", required=True, help="Configured Agent Guard principal")
        http_parser.add_argument("--profile", help="Strict trusted-policy profile name")
        http_parser.add_argument("--session", required=True, help="Stable gateway session binding")
        http_parser.add_argument("--trusted-policy-store", required=True, type=Path)
        http_parser.add_argument("--trusted-policy-sha256", required=True)
        http_parser.add_argument("--capability-store", required=True, type=Path)
        http_parser.add_argument("--capability-lease", required=True, help="Opaque operator-issued capability lease ID")
        http_parser.add_argument("--capability-state-dir", required=True, type=Path)
        http_parser.add_argument("--task", required=True)
        http_parser.add_argument("--server-id", required=True)
        http_parser.add_argument("--agent-uid", required=True, type=int)
        http_parser.add_argument("--server-uid", required=True, type=int)
        http_parser.add_argument("--approval-store", type=Path)
        http_parser.add_argument("--approval-timeout", type=int, default=120)
        http_parser.add_argument("--action-ledger-socket", required=True, type=Path)
        http_parser.add_argument("--tool-descriptor-store", required=True, type=Path)
        http_parser.add_argument("--bind", default="127.0.0.1", help="Numeric IP; loopback by default")
        http_parser.add_argument("--port", type=int, default=8765)
        http_parser.add_argument("--endpoint", default="/mcp")
        http_parser.add_argument("--allowed-origin", action="append", default=[], help="Exact allowed browser Origin; repeatable")
        http_parser.add_argument("--allowed-host", action="append", default=["localhost", "127.0.0.1", "::1"], help="Host header allowlist; repeatable")
        http_parser.add_argument("--allow-notification", action="append", default=[], help="Explicit extension notification method; repeatable")
        http_parser.add_argument("--request-timeout", type=float, default=300.0)
        http_parser.add_argument("--max-request-timeout", type=float, default=1800.0)
        http_parser.add_argument("--shutdown-timeout", type=float, default=5.0)
        http_parser.add_argument("--max-" + "body-bytes", type=int, default=HTTP_BODY_LIMIT)
        http_parser.add_argument("--max-workers", type=int, default=16)
        http_parser.add_argument("--socket-timeout", type=float, default=30.0, help="HTTP read/write timeout in seconds (1..300)")
        http_parser.add_argument("--tls-certfile", type=Path, help="TLS server certificate chain PEM; required for non-loopback bind")
        http_parser.add_argument("--tls-keyfile", type=Path, help="Private TLS server key PEM; owned by gateway identity and mode 0600")
        http_parser.add_argument("--downstream-introspection-endpoint", help="HTTPS RFC 7662 token introspection endpoint")
        http_parser.add_argument("--downstream-issuer", help="Exact OAuth access-token issuer URI")
        http_parser.add_argument("--downstream-authorization-server", help="OAuth authorization server URI advertised in RFC 9728 metadata")
        http_parser.add_argument("--downstream-resource-uri", help="Exact protected-resource URI, matching listener scheme/host/port/path")
        http_parser.add_argument("--downstream-introspection-client-id", help="OAuth client ID used by FVK to authenticate to introspection")
        http_parser.add_argument("--downstream-introspection-client-secret-file", type=Path, help="Operator-owned 0600 OAuth introspection client secret file")
        http_parser.add_argument("--downstream-" + "subject", help="Exact OAuth subject mapped to this configured FVK principal")
        http_parser.add_argument("--downstream-allowed-client-id", action="append", default=[], help="OAuth client_id allowlist entry; repeat for each accepted client")
        http_parser.add_argument("--downstream-required-scope", action="append", default=[], help="Required incoming OAuth scope; repeatable")
        http_parser.add_argument("--downstream-introspection-timeout", type=float, default=5.0, help="OAuth introspection HTTPS timeout (0.1..10 seconds)")
        http_parser.add_argument("--upstream-credential-provider", type=Path, help="Absolute executable provider command; receives bounded JSON on stdin, no shell")
        http_parser.add_argument("--upstream-credential-provider-id", help="Stable operator-assigned provider identity")
        http_parser.add_argument("--upstream-credential-provider-timeout", type=float, default=5.0, help="Credential provider timeout (0.1..30 seconds)")
        http_parser.add_argument("--upstream-audience", help="Exact HTTPS resource URI requested from the upstream credential provider")
        http_parser.add_argument("--upstream-required-scope", action="append", default=[], help="Required upstream token scope; repeatable")
        http_parser.add_argument("--upstream-token-env", default="FVK_UPSTREAM_ACCESS_TOKEN", help="The sole reserved child environment variable carrying the upstream token")
        http_parser.add_argument("--upstream-env", action="append", default=None, help="Explicitly allow one parent environment variable into the isolated MCP child; repeat for each required setting")
        http_parser.add_argument("--allow-remote-bind", action="store_true", help="Permit non-loopback bind only with TLS, OAuth resource auth, upstream provider and explicit Host/Origin allowlists")
        http_parser.add_argument("command", nargs=argparse.REMAINDER, help="Upstream MCP stdio server command after --")
        http_args = http_parser.parse_args(arguments[1:])
        command = list(http_args.command)
        if command and command[0] == "--":
            command = command[1:]
        if not command:
            http_parser.error("an upstream stdio server command is required after --")
        try:
            from fvk.credentials import (
                CommandCredentialProvider,
                CredentialError,
                OAuthIntrospectionAuthenticator,
            )
            from fvk.mcp_proxy import DEFAULT_UPSTREAM_ENV_ALLOWLIST

            downstream_values = (
                http_args.downstream_introspection_endpoint,
                http_args.downstream_issuer,
                http_args.downstream_authorization_server,
                http_args.downstream_resource_uri,
                http_args.downstream_introspection_client_id,
                http_args.downstream_introspection_client_secret_file,
                http_args.downstream_subject,
            )
            downstream_authenticator = None
            if any(value is not None for value in downstream_values) or http_args.downstream_allowed_client_id or http_args.downstream_required_scope:
                if any(value is None for value in downstream_values) or not http_args.downstream_allowed_client_id:
                    http_parser.error("downstream OAuth requires introspection endpoint, issuer, authorization server, resource URI, client ID, secret file, exact subject and at least one allowed client ID")
                downstream_authenticator = OAuthIntrospectionAuthenticator(
                    introspection_endpoint=http_args.downstream_introspection_endpoint,
                    issuer=http_args.downstream_issuer,
                    authorization_server=http_args.downstream_authorization_server,
                    resource_uri=http_args.downstream_resource_uri,
                    client_id=http_args.downstream_introspection_client_id,
                    client_secret_file=http_args.downstream_introspection_client_secret_file,
                    expected_subject=http_args.downstream_subject,
                    allowed_client_ids=tuple(http_args.downstream_allowed_client_id),
                    required_scopes=tuple(http_args.downstream_required_scope),
                    timeout_seconds=http_args.downstream_introspection_timeout,
                )

            upstream_provider = None
            if http_args.upstream_credential_provider is not None or http_args.upstream_credential_provider_id is not None or http_args.upstream_audience is not None or http_args.upstream_required_scope:
                if http_args.upstream_credential_provider is None or not http_args.upstream_credential_provider_id or not http_args.upstream_audience:
                    http_parser.error("upstream credentials require --upstream-credential-provider, --upstream-credential-provider-id and --upstream-audience")
                upstream_provider = CommandCredentialProvider(
                    (str(http_args.upstream_credential_provider),),
                    http_args.upstream_credential_provider_id,
                    timeout_seconds=http_args.upstream_credential_provider_timeout,
                )

            http_config = StreamableHTTPConfig(
                command=tuple(command), project_root=http_args.root, agent_id=http_args.agent,
                profile_name=http_args.profile, session_id=http_args.session,
                trusted_policy_store=http_args.trusted_policy_store,
                trusted_policy_sha256=http_args.trusted_policy_sha256,
                capability_store=http_args.capability_store, capability_lease_id=http_args.capability_lease,
                capability_state_dir=http_args.capability_state_dir, task_id=http_args.task,
                server_id=http_args.server_id, agent_uid=http_args.agent_uid, server_uid=http_args.server_uid,
                approval_store=http_args.approval_store, approval_timeout_seconds=http_args.approval_timeout,
                action_ledger_socket=http_args.action_ledger_socket,
                tool_descriptor_store=http_args.tool_descriptor_store,
                bind=http_args.bind, port=http_args.port, endpoint=http_args.endpoint,
                allowed_origins=tuple(http_args.allowed_origin), allowed_hosts=tuple(http_args.allowed_host),
                allowed_notifications=tuple(http_args.allow_notification),
                request_timeout=http_args.request_timeout, max_request_timeout=http_args.max_request_timeout,
                shutdown_timeout=http_args.shutdown_timeout, max_body_bytes=http_args.max_body_bytes,
                max_workers=http_args.max_workers, socket_timeout_seconds=http_args.socket_timeout,
                allow_remote_bind=http_args.allow_remote_bind,
                downstream_authenticator=downstream_authenticator,
                upstream_credential_provider=upstream_provider,
                upstream_audience=http_args.upstream_audience,
                upstream_required_scopes=tuple(http_args.upstream_required_scope),
                upstream_token_env=http_args.upstream_token_env,
                upstream_environment_allowlist=(
                    tuple(DEFAULT_UPSTREAM_ENV_ALLOWLIST) if http_args.upstream_env is None
                    else tuple(dict.fromkeys(tuple(DEFAULT_UPSTREAM_ENV_ALLOWLIST) + tuple(http_args.upstream_env)))
                ),
                tls_certfile=http_args.tls_certfile,
                tls_keyfile=http_args.tls_keyfile,
            )
            serve_streamable_http(http_config)
        except (StreamableHTTPError, CredentialError, OSError, RuntimeError, ValueError, TypeError) as exc:
            print("[FVK MCP HTTP ERROR] {0}".format(exc), file=sys.stderr)
            sys.exit(2)
        sys.exit(0)

    if subcmd == "mcp-proxy":
        from fvk.mcp_proxy import (
            DEFAULT_MCP_MAX_REQUEST_TIMEOUT_SECONDS,
            DEFAULT_MCP_REQUEST_TIMEOUT_SECONDS,
            run_stdio_proxy,
        )

        proxy_parser = argparse.ArgumentParser(
            prog="fvk mcp-proxy",
            description="Guard MCP stdio tools/call arguments and results before forwarding them.",
        )
        proxy_parser.add_argument("--root", default=".", help="Project root containing .fvk.toml and the audit ledger")
        proxy_parser.add_argument("--agent", default="generic", help="Stable ASCII agent identifier for audit events")
        proxy_parser.add_argument("--profile", help="Named [agent_guard.profiles.NAME] policy; defaults to agent_guard.default_profile")
        proxy_parser.add_argument("--session", help="Opaque session label for audit correlation")
        proxy_parser.add_argument(
            "--trusted-policy-store", type=Path,
            help="Operator-owned immutable policy bundle directory outside the project workspace",
        )
        proxy_parser.add_argument(
            "--trusted-policy-sha256",
            help="Independently pinned SHA-256 of the trusted policy; required with --trusted-policy-store",
        )
        proxy_parser.add_argument(
            "--require-trusted-policy", action="store_true",
            help="Refuse startup unless an externally pinned trusted policy bundle is supplied",
        )
        proxy_parser.add_argument("--capability-store", type=Path, help="Operator-owned capability registry")
        proxy_parser.add_argument("--capability-lease", help="Opaque lease ID held only by the protected launcher")
        proxy_parser.add_argument("--capability-state-dir", type=Path, help="Runtime-owned mode-0700 budget state directory")
        proxy_parser.add_argument("--task", help="Trusted opaque task ID bound to the lease")
        proxy_parser.add_argument("--server-id", help="Trusted configured MCP upstream identity bound to the lease")
        proxy_parser.add_argument("--agent-uid", type=int, help="Supervisor-attested downstream agent OS UID; stdio itself does not authenticate peers")
        proxy_parser.add_argument("--server-uid", type=int, help="Supervisor-attested upstream MCP server OS UID; use a privilege-dropping command wrapper")
        proxy_parser.add_argument("--approval-store", type=Path, help="Operator-owned invocation approval inbox for approval=required leases")
        proxy_parser.add_argument("--approval-timeout", type=int, default=120, help="Maximum operator approval wait in seconds (1..600; default: 120)")
        proxy_parser.add_argument("--action-ledger-socket", type=Path, help="Required operator-owned receipt socket for durable pre-call intent and pre-release outcome checkpoints")
        proxy_parser.add_argument("--tool-descriptor-store", type=Path, help="Operator-owned canonical MCP tool descriptor pin store")
        proxy_parser.add_argument("--require-tool-descriptors", action="store_true", help="Fail closed unless every tools/call descriptor is freshly fetched and matches an active operator pin")
        proxy_parser.add_argument("--shutdown-timeout", type=float, default=5.0)
        proxy_parser.add_argument(
            "--request-timeout", type=float, default=DEFAULT_MCP_REQUEST_TIMEOUT_SECONDS,
            metavar="SECONDS", help="Inactivity timeout, reset by valid progress (default: 300)",
        )
        proxy_parser.add_argument(
            "--max-request-timeout", type=float, default=DEFAULT_MCP_MAX_REQUEST_TIMEOUT_SECONDS,
            metavar="SECONDS", help="Hard lifetime cap regardless of progress (default: 1800)",
        )
        proxy_parser.add_argument("command", nargs=argparse.REMAINDER, help="Upstream server argv after --; no shell is used")
        proxy_args = proxy_parser.parse_args(arguments[1:])
        command = list(proxy_args.command)
        if command and command[0] == "--":
            command.pop(0)
        if not command:
            proxy_parser.error("provide an upstream server command after '--'")
        sys.exit(
            run_stdio_proxy(
                command,
                Path(proxy_args.root),
                agent_id=proxy_args.agent,
                profile_name=proxy_args.profile,
                session_id=proxy_args.session,
                shutdown_timeout=proxy_args.shutdown_timeout,
                request_timeout=proxy_args.request_timeout,
                max_request_timeout=proxy_args.max_request_timeout,
                trusted_policy_store=proxy_args.trusted_policy_store,
                trusted_policy_sha256=proxy_args.trusted_policy_sha256,
                require_trusted_policy=proxy_args.require_trusted_policy,
                capability_store=proxy_args.capability_store,
                capability_lease_id=proxy_args.capability_lease,
                capability_state_dir=proxy_args.capability_state_dir,
                task_id=proxy_args.task,
                server_id=proxy_args.server_id,
                agent_uid=proxy_args.agent_uid,
                server_uid=proxy_args.server_uid,
                approval_store=proxy_args.approval_store,
                approval_timeout_seconds=proxy_args.approval_timeout,
                action_ledger_socket=proxy_args.action_ledger_socket,
                tool_descriptor_store=proxy_args.tool_descriptor_store,
                require_tool_descriptors=proxy_args.require_tool_descriptors,
            )
        )

    if subcmd == "agent-guard":
        from fvk.agent_guard import (
            AgentGuardError,
            archive_agent_audit_log,
            create_agent_audit_checkpoint,
            inspect_agent_payload,
            verify_agent_audit_checkpoint,
            verify_agent_audit_log,
        )
        from fvk.agent_policy import (
            archive_mcp_policy_log,
            create_mcp_policy_checkpoint,
            export_agent_guard_audit,
            summarize_agent_guard_audit,
            verify_mcp_policy_archive_chain,
            verify_mcp_policy_checkpoint,
            verify_mcp_tool_policy_log,
        )

        guard_parser = argparse.ArgumentParser(
            prog="fvk agent-guard", description="Inspect AI-agent payloads and verify the local HMAC audit ledger."
        )
        guard_commands = guard_parser.add_subparsers(dest="guard_command")
        inspect_parser = guard_commands.add_parser("inspect", help="Inspect UTF-8 content supplied on stdin.")
        inspect_parser.add_argument("--stage", required=True, choices=(
            "input_context", "tool_arguments", "tool_result", "command_output", "mcp_request", "mcp_response"
        ))
        inspect_parser.add_argument("--agent", default="generic")
        inspect_parser.add_argument("--session")
        inspect_parser.add_argument("--root", default=".")
        inspect_parser.add_argument("--json", action="store_true")
        verify_parser = guard_commands.add_parser("verify", help="Verify the local JSONL audit chain.")
        verify_parser.add_argument("--root", default=".")
        verify_parser.add_argument("--json", action="store_true")
        checkpoint_parser = guard_commands.add_parser("checkpoint", help="Export a signed external ledger checkpoint.")
        checkpoint_parser.add_argument("--out", required=True)
        checkpoint_parser.add_argument("--root", default=".")
        checkpoint_parser.add_argument("--force", action="store_true", help="Atomically replace an existing checkpoint")
        archive_parser = guard_commands.add_parser("archive", help="Archive and rotate the active audit segment.")
        archive_parser.add_argument("--out", required=True)
        archive_parser.add_argument("--checkpoint", required=True)
        archive_parser.add_argument("--root", default=".")
        archive_parser.add_argument("--force", action="store_true", help="Atomically replace existing archive/checkpoint files")
        verify_checkpoint_parser = guard_commands.add_parser(
            "verify-checkpoint", help="Verify a signed checkpoint against the live ledger or archived segment."
        )
        verify_checkpoint_parser.add_argument("--checkpoint", required=True)
        verify_checkpoint_parser.add_argument("--ledger", help="Archived JSONL segment; omit to verify the live ledger")
        verify_checkpoint_parser.add_argument("--root", default=".")
        verify_checkpoint_parser.add_argument("--json", action="store_true")
        policy_checkpoint_parser = guard_commands.add_parser(
            "policy-checkpoint", help="Export a signed checkpoint for the MCP policy decision segment."
        )
        policy_checkpoint_parser.add_argument("--out", required=True)
        policy_checkpoint_parser.add_argument("--root", default=".")
        policy_checkpoint_parser.add_argument("--force", action="store_true")
        policy_checkpoint_parser.add_argument("--json", action="store_true")
        policy_archive_parser = guard_commands.add_parser(
            "policy-archive", help="Archive and rotate the active MCP policy decision segment."
        )
        policy_archive_parser.add_argument("--out", required=True)
        policy_archive_parser.add_argument("--checkpoint", required=True)
        policy_archive_parser.add_argument("--root", default=".")
        policy_archive_parser.add_argument("--json", action="store_true")
        policy_verify_checkpoint_parser = guard_commands.add_parser(
            "policy-verify-checkpoint", help="Verify an MCP policy checkpoint against the live or archived segment."
        )
        policy_verify_checkpoint_parser.add_argument("--checkpoint", required=True)
        policy_verify_checkpoint_parser.add_argument("--ledger", help="Archived JSONL segment; omit to verify the active ledger")
        policy_verify_checkpoint_parser.add_argument("--root", default=".")
        policy_verify_checkpoint_parser.add_argument("--json", action="store_true")
        policy_verify_chain_parser = guard_commands.add_parser(
            "policy-verify-chain", help="Verify ordered MCP policy archives, checkpoints and the active continuation."
        )
        policy_verify_chain_parser.add_argument(
            "--segment", nargs=2, action="append", metavar=("ARCHIVE", "CHECKPOINT"), required=True,
            help="Archived JSONL and its signed checkpoint; repeat in chronological order.",
        )
        policy_verify_chain_parser.add_argument("--root", default=".")
        policy_verify_chain_parser.add_argument("--json", action="store_true")
        report_parser = guard_commands.add_parser("report", help="Summarize verified audit decisions without payloads or tool names.")
        report_parser.add_argument("--root", default=".")
        report_parser.add_argument("--json", action="store_true")
        export_parser = guard_commands.add_parser("export", help="Export verified payload-free audit JSONL ledgers.")
        export_parser.add_argument("--root", default=".")
        export_parser.add_argument("--out", required=True, help="Agent Guard event ledger destination")
        export_parser.add_argument("--policy-out", help="Optional MCP policy-decision ledger destination")
        export_parser.add_argument("--policy-checkpoint-out", help="Optional explicit MCP policy checkpoint destination; defaults to <policy-out>.checkpoint.json")
        export_parser.add_argument("--force", action="store_true", help="Atomically replace existing output files")
        export_parser.add_argument("--json", action="store_true", help="Write a JSON export summary")
        guard_args = guard_parser.parse_args(arguments[1:])
        if guard_args.guard_command is None:
            guard_parser.error(
                "choose a command: inspect, verify, report, export, checkpoint, archive, verify-checkpoint, "
                "policy-checkpoint, policy-archive, policy-verify-checkpoint or policy-verify-chain"
            )
        root = Path(guard_args.root).resolve()
        try:
            if guard_args.guard_command == "inspect":
                config = load_config(root)
                max_bytes = int(config["agent_guard"]["max_payload_bytes"])
                source = getattr(sys.stdin, "buffer", sys.stdin)
                raw = source.read(max_bytes + 1)
                if isinstance(raw, str):
                    raw = raw.encode("utf-8")
                if len(raw) > max_bytes:
                    raise AgentGuardError("Agent payload exceeds agent_guard.max_payload_bytes")
                try:
                    payload = raw.decode("utf-8-sig")
                except UnicodeDecodeError as exc:
                    raise AgentGuardError("Agent payload must be valid UTF-8 text") from exc
                report = inspect_agent_payload(
                    payload,
                    stage=guard_args.stage,
                    agent_id=guard_args.agent,
                    session_id=guard_args.session,
                    project_root=root,
                    config=config,
                )
                if guard_args.json:
                    print(json.dumps(report, indent=2, sort_keys=True))
                else:
                    print(
                        "[FVK AGENT GUARD] {decision}: {finding_count} finding(s); event={event_id}".format(
                            **report
                        )
                    )
                    for finding in report["findings"]:
                        print("  - [{rule_id}#{id}] line {line} ({confidence})".format(**finding))
                    print("  Raw payload persisted: no")
                sys.exit(1 if report["blocked"] else 0)

            if guard_args.guard_command == "verify":
                report = verify_agent_audit_log(root)
                policy_report = verify_mcp_tool_policy_log(root)
                report["mcp_policy"] = policy_report
                report["valid"] = bool(report.get("valid") and policy_report.get("valid"))
                if not policy_report.get("valid"):
                    report["error"] = "MCP policy audit verification failed: {0}".format(policy_report.get("error"))
            elif guard_args.guard_command == "report":
                report = summarize_agent_guard_audit(root)
            elif guard_args.guard_command == "export":
                report = export_agent_guard_audit(
                    root,
                    Path(guard_args.out),
                    Path(guard_args.policy_out) if guard_args.policy_out else None,
                    overwrite=guard_args.force,
                    policy_checkpoint_output=(
                        Path(guard_args.policy_checkpoint_out) if guard_args.policy_checkpoint_out else None
                    ),
                )
            elif guard_args.guard_command == "checkpoint":
                report = create_agent_audit_checkpoint(root, Path(guard_args.out), overwrite=guard_args.force)
            elif guard_args.guard_command == "archive":
                report = archive_agent_audit_log(
                    root, Path(guard_args.out), Path(guard_args.checkpoint), overwrite=guard_args.force
                )
            elif guard_args.guard_command == "verify-checkpoint":
                report = verify_agent_audit_checkpoint(
                    root,
                    Path(guard_args.checkpoint),
                    Path(guard_args.ledger) if guard_args.ledger else None,
                )
            elif guard_args.guard_command == "policy-checkpoint":
                report = create_mcp_policy_checkpoint(root, Path(guard_args.out), overwrite=guard_args.force)
            elif guard_args.guard_command == "policy-archive":
                report = archive_mcp_policy_log(root, Path(guard_args.out), Path(guard_args.checkpoint))
            elif guard_args.guard_command == "policy-verify-chain":
                report = verify_mcp_policy_archive_chain(
                    root,
                    tuple((Path(archive), Path(checkpoint)) for archive, checkpoint in guard_args.segment),
                )
            else:
                report = verify_mcp_policy_checkpoint(
                    root,
                    Path(guard_args.checkpoint),
                    Path(guard_args.ledger) if guard_args.ledger else None,
                )
            if getattr(guard_args, "json", False):
                print(json.dumps(report, indent=2, sort_keys=True))
            else:
                print("[FVK AGENT GUARD] {0}".format(report.get("message", report.get("error", "complete"))))
                if report.get("events") is not None:
                    print("  Verified events: {0}".format(report["events"]))
                if report.get("archived_events") is not None:
                    print("  Archived events: {0}".format(report["archived_events"]))
                if report.get("error"):
                    print("  Error: {0}".format(report["error"]))
            sys.exit(0 if report["valid"] else 1)
        except (AgentGuardError, FVKConfigError, OSError, RuntimeError, ValueError) as exc:
            print("[FVK AGENT GUARD ERROR] {0}".format(exc), file=sys.stderr)
            sys.exit(2)

    if subcmd == "policy":
        from fvk.migration import (
            PolicyMigrationError,
            build_migration_plan,
            write_migration_plan,
        )
        from fvk.policy import audit_suppressions
        from fvk.policy_store import PolicyStoreError, install_policy_store, verify_policy_store
        from fvk.policy_tooling import (
            PolicyToolingError,
            explain_policy,
            policy_error_report,
            render_policy_json,
            test_policy,
            validate_policy,
        )

        policy_parser = argparse.ArgumentParser(
            prog="fvk policy",
            description="Validate, test and explain Agent Guard policy profiles.",
        )
        policy_commands = policy_parser.add_subparsers(dest="policy_command")

        audit_parser = policy_commands.add_parser("audit", help="Report expired, expiring and stale secret suppressions.")
        audit_parser.add_argument("path", nargs="?", default=".")
        audit_parser.add_argument("--warning-days", type=int, default=30)
        audit_parser.add_argument("--strict", action="store_true", help="Fail on expiring or stale suppressions too")
        audit_parser.add_argument("--json", action="store_true", help="Write a machine-readable audit report")

        migrate_parser = policy_commands.add_parser(
            "migrate", help="Create a dry-run-first, non-executable v1-to-v2 migration review plan."
        )
        migrate_parser.add_argument("--from-v1", required=True, type=Path, help="Source .fvk.toml; never modified")
        migrate_output = migrate_parser.add_mutually_exclusive_group()
        migrate_output.add_argument("--dry-run", action="store_true", help="Print a review plan only (the default)")
        migrate_output.add_argument("--out", type=Path, help="Write a new mode-0600 review artifact; never overwrites")
        migrate_parser.add_argument(
            "--accept-legacy-semantics", action="store_true",
            help="Explicitly request preservation of v1 decisions for operator review; this never enables runtime compatibility",
        )
        migrate_parser.add_argument("--json", action="store_true", help="Write deterministic JSON")

        validate_parser = policy_commands.add_parser(
            "validate", help="Validate .fvk.toml and the selected v1 profile model."
        )
        validate_parser.add_argument("path", nargs="?", default=".", help="Project root or .fvk.toml path")
        validate_parser.add_argument("--profile", help="Validate and report one named profile; all profiles are always syntax-checked")
        validate_parser.add_argument("--json", action="store_true", help="Write a deterministic validation report")

        test_parser = policy_commands.add_parser(
            "test", help="Run a versioned JSON policy test suite without executing or forwarding targets."
        )
        test_parser.add_argument("--root", default=".", help="Project root containing .fvk.toml")
        test_parser.add_argument("--tests", required=True, help="Path to an fvk.policy-tests.v1 JSON suite")
        test_parser.add_argument("--json", action="store_true", help="Write a deterministic test report")

        explain_parser = policy_commands.add_parser(
            "explain", help="Explain one v1 profile decision and the matched rule."
        )
        explain_parser.add_argument("--root", default=".", help="Project root containing .fvk.toml")
        explain_parser.add_argument("--profile", help="Named profile; defaults to agent_guard.default_profile")
        explain_parser.add_argument("--kind", required=True, choices=("agent", "tool", "resource", "prompt"))
        explain_parser.add_argument("--target", required=True, help="Agent ID, tool name, resource URI or prompt name")
        explain_parser.add_argument("--agent", help="Also evaluate this agent ID against the selected profile")
        explain_parser.add_argument("--json", action="store_true", help="Write a deterministic explanation report")

        trust_parser = policy_commands.add_parser(
            "trust", help="Create and verify operator-controlled immutable policy bundles."
        )
        trust_commands = trust_parser.add_subparsers(dest="trust_command")
        trust_install = trust_commands.add_parser("install", help="Install a validated .fvk.toml into a new immutable store.")
        trust_install.add_argument("--source", required=True, help="Source .fvk.toml policy file")
        trust_install.add_argument("--root", type=Path, required=True, help="Full project root; required to prove the store is outside the agent-writable tree")
        trust_install.add_argument("--store", required=True, help="New store directory outside the declared project root")
        trust_install.add_argument("--json", action="store_true")
        trust_verify = trust_commands.add_parser("verify", help="Verify manifest, SHA-256 pin and immutable permissions.")
        trust_verify.add_argument("--store", required=True)
        trust_verify.add_argument("--root", type=Path, help="Project root; required when --strict is set")
        trust_verify.add_argument("--sha256", required=True, help="Independent lowercase SHA-256 policy pin")
        trust_verify.add_argument(
            "--strict", action="store_true",
            help="Also require a non-root runtime identity distinct from the store owner (POSIX only)",
        )
        trust_verify.add_argument("--json", action="store_true")

        v2_parser = policy_commands.add_parser(
            "v2", help="Validate, compile, verify, explain, test and trust fvk.policy.v2 documents."
        )
        v2_commands = v2_parser.add_subparsers(dest="v2_command")
        v2_validate = v2_commands.add_parser("validate", help="Semantically validate a source v2 policy without writing it.")
        v2_validate.add_argument("source_policy", type=Path)
        v2_validate.add_argument("--json", action="store_true")
        v2_compile = v2_commands.add_parser("compile", help="Compile a source v2 policy to a new deterministic envelope.")
        v2_compile.add_argument("source_policy", type=Path)
        v2_compile.add_argument("--out", type=Path, required=True, help="New output path; existing files are never overwritten")
        v2_compile.add_argument("--json", action="store_true")
        v2_verify = v2_commands.add_parser("verify", help="Recompute a compiled policy digest against an independent pin.")
        v2_verify.add_argument("compiled_policy", type=Path)
        v2_verify.add_argument("--expected-digest", required=True, help="Independent lowercase policy SHA-256 pin")
        v2_verify.add_argument("--json", action="store_true")
        v2_explain = v2_commands.add_parser("explain", help="Explain a source-policy decision without executing an action.")
        v2_explain.add_argument("source_policy", type=Path)
        v2_explain.add_argument("--principal", required=True, help="Trusted principal registry ID (not identity proof)")
        v2_explain.add_argument("--server", required=True, help="Configured upstream server registry ID")
        v2_explain.add_argument("--method", required=True, choices=("tools/call", "resources/read", "prompts/get", "subscriptions/listen"))
        v2_explain.add_argument("--target", required=True, help="Exact MCP target identifier")
        v2_explain.add_argument("--arguments-file", type=Path, help="Optional JSON object file with test arguments")
        v2_explain.add_argument("--json", action="store_true")
        v2_test = v2_commands.add_parser("test", help="Run digest-bound offline decision fixtures; never invokes an upstream action.")
        v2_test.add_argument("source_policy", type=Path)
        v2_test.add_argument("fixture_set", type=Path)
        v2_test.add_argument("--json", action="store_true")

        v2_trust = v2_commands.add_parser(
            "trust", help="Install and verify an immutable Linux operator-owned compiled-policy trust root."
        )
        v2_trust_commands = v2_trust.add_subparsers(dest="v2_trust_command")
        v2_trust_install = v2_trust_commands.add_parser(
            "install", help="Install a compiled policy into a new immutable store; never overwrites."
        )
        v2_trust_install.add_argument("--compiled", type=Path, required=True)
        v2_trust_install.add_argument("--store", type=Path, required=True)
        v2_trust_install.add_argument("--root", type=Path, required=True, help="Agent-writable project root; trust store must be outside it")
        v2_trust_install.add_argument("--expected-policy-digest", required=True, help="Independent semantic policy SHA-256 pin")
        v2_trust_install.add_argument("--agent-uid", type=int, required=True, help="Trusted launcher-configured agent UID; must differ from operator and gateway")
        v2_trust_install.add_argument("--owner-uid", type=int, help="Non-root operator owner UID; root bootstrap must specify this explicitly")
        v2_trust_install.add_argument("--operator-gid", type=int, help="Operator/gateway read group; defaults to the store parent's group")
        v2_trust_install.add_argument("--json", action="store_true")
        v2_trust_verify = v2_trust_commands.add_parser(
            "verify", help="Verify filesystem boundary, exact store pin and semantic policy pin as a non-root Linux runtime."
        )
        v2_trust_verify.add_argument("--store", type=Path, required=True)
        v2_trust_verify.add_argument("--root", type=Path, required=True)
        v2_trust_verify.add_argument("--expected-policy-digest", required=True)
        v2_trust_verify.add_argument("--expected-store-digest", required=True, help="Independent SHA-256 of exact canonical trust manifest bytes")
        v2_trust_verify.add_argument("--agent-uid", type=int, required=True, help="Trusted launcher-configured agent UID")
        v2_trust_verify.add_argument("--json", action="store_true")

        policy_args = policy_parser.parse_args(arguments[1:])
        if policy_args.policy_command is None:
            policy_parser.error("choose a command: audit, migrate, validate, test, explain, trust or v2")
        if policy_args.policy_command == "v2":
            from fvk.policy_v2 import (
                PolicyV2Error,
                explain_policy_v2_file,
                load_policy_file,
                policy_digest,
                read_json_file,
                require_v2_runtime,
                run_policy_test_suite_files,
                verify_compiled_policy_file,
                write_compiled_policy,
            )

            try:
                require_v2_runtime()
                if policy_args.v2_command is None:
                    v2_parser.error("choose a v2 command: validate, compile, verify, explain, test or trust")
                if policy_args.v2_command == "trust":
                    from fvk.policy_trust_v2 import (
                        install_policy_trust_store_v2,
                        verify_policy_trust_store_v2,
                    )
                    if policy_args.v2_trust_command is None:
                        v2_trust.error("choose a trust command: install or verify")
                    if policy_args.v2_trust_command == "install":
                        report = install_policy_trust_store_v2(
                            policy_args.compiled,
                            policy_args.store,
                            policy_args.root,
                            policy_args.expected_policy_digest,
                            agent_uid=policy_args.agent_uid,
                            owner_uid=policy_args.owner_uid,
                            operator_gid=policy_args.operator_gid,
                        )
                    else:
                        report = verify_policy_trust_store_v2(
                            policy_args.store,
                            policy_args.root,
                            policy_args.expected_policy_digest,
                            policy_args.expected_store_digest,
                            policy_args.agent_uid,
                        )
                    exit_code = 0
                elif policy_args.v2_command == "validate":
                    policy, _source_bytes = load_policy_file(policy_args.source_policy)
                    report = {
                        "schema": "fvk.policy-validation.v2",
                        "valid": True,
                        "policy_id": policy["policy_id"],
                        "revision": policy["revision"],
                        "principal_count": len(policy["principals"]),
                        "server_count": len(policy["servers"]),
                        "rule_count": len(policy["rules"]),
                        "policy_sha256": policy_digest(policy),
                        "normalized": True,
                        "runtime_enforcement": "not_implemented",
                    }
                    exit_code = 0
                elif policy_args.v2_command == "compile":
                    report = write_compiled_policy(policy_args.source_policy, policy_args.out)
                    exit_code = 0
                elif policy_args.v2_command == "verify":
                    report = verify_compiled_policy_file(
                        policy_args.compiled_policy, policy_args.expected_digest
                    )
                    exit_code = 0
                elif policy_args.v2_command == "test":
                    report = run_policy_test_suite_files(policy_args.source_policy, policy_args.fixture_set)
                    exit_code = 0 if report["success"] else 1
                else:
                    arguments_document = {}
                    if policy_args.arguments_file is not None:
                        arguments_document = read_json_file(policy_args.arguments_file)
                        if not isinstance(arguments_document, dict):
                            raise PolicyV2Error("--arguments-file must contain a JSON object")
                    report = explain_policy_v2_file(
                        policy_args.source_policy,
                        principal_id=policy_args.principal,
                        server_id=policy_args.server,
                        method=policy_args.method,
                        target=policy_args.target,
                        arguments=arguments_document,
                    )
                    exit_code = 0 if report["decision"] in ("allow", "require_approval") else 1
            except (PolicyV2Error, OSError, RuntimeError, ValueError) as exc:
                if getattr(policy_args, "json", False):
                    print(json.dumps({"schema": "fvk.policy-v2-error.v1", "valid": False, "error": str(exc)}, sort_keys=True))
                else:
                    print("[FVK POLICY V2 ERROR] {0}".format(exc), file=sys.stderr)
                sys.exit(2)

            if policy_args.json:
                print(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False))
            elif policy_args.v2_command == "validate":
                print("[FVK POLICY V2] valid: policy={policy_id} revision={revision}; principals={principal_count}; servers={server_count}; rules={rule_count}".format(**report))
                print("  Semantic digest: {0}".format(report["policy_sha256"]))
                print("  Runtime enforcement: not implemented in this slice")
            elif policy_args.v2_command == "compile":
                print("[FVK POLICY V2] compiled: {written}".format(**report))
                print("  Semantic digest: {0}".format(report["policy_sha256"]))
                print("  Source digest: {0}".format(report["source_sha256"]))
            elif policy_args.v2_command == "verify":
                print("[FVK POLICY V2] verified: {policy_id} revision={revision}".format(**report))
                print("  Semantic digest: {0}".format(report["policy_sha256"]))
                print("  Source bytes independently checked: {0}".format(report["source_bytes_verified"]))
            elif policy_args.v2_command == "trust":
                print("[FVK POLICY V2 TRUST] {status}: policy={policy_id} revision={revision}".format(
                    status="installed" if report.get("created") else "verified", **report
                ))
                print("  Semantic policy pin: {0}".format(report["policy_sha256"]))
                print("  Store manifest pin: {0}".format(report["store_sha256"]))
                print("  Owner/group/agent UID: {0}/{1}/{2}; strict={3}".format(
                    report["owner_uid"], report["owner_gid"], report["agent_uid"],
                    report.get("strict", "install-only"),
                ))
                if report.get("next_step"):
                    print("  {0}".format(report["next_step"]))
            elif policy_args.v2_command == "test":
                print("[FVK POLICY V2 TEST] {passed}/{test_count} passed; {failed} failed".format(**report))
                for result in report["results"]:
                    status = "PASS" if result["passed"] else "FAIL"
                    actual = result["actual"]
                    expected = result["expected"]
                    print("  {0}: {1}; expected={2}/{3}; actual={4}/{5}".format(
                        result["test_id"], status, expected["decision"], expected["reason"],
                        actual["decision"], actual["reason"],
                    ))
                print("  Execution performed: {0}; arguments/targets included: {1}/{2}".format(
                    report["execution_performed"], report["arguments_included"], report["targets_included"],
                ))
            else:
                print("[FVK POLICY V2 EXPLAIN] {decision}: {reason}; matched={matched_rule_ids}".format(**report))
                print("  {0}".format(report["authorization_note"]))
                print("  {0}".format(report["execution_note"]))
            sys.exit(exit_code)

        if policy_args.policy_command == "migrate":
            try:
                if policy_args.out is not None:
                    if not policy_args.accept_legacy_semantics:
                        raise PolicyMigrationError("--out requires explicit --accept-legacy-semantics; the artifact remains non-executable")
                    written = write_migration_plan(
                        policy_args.from_v1, policy_args.out, accept_legacy_semantics=True,
                    )
                    report = written["plan"]
                    output_path = written["path"]
                else:
                    if policy_args.accept_legacy_semantics:
                        raise PolicyMigrationError("--accept-legacy-semantics is valid only with an explicit --out artifact")
                    report = build_migration_plan(policy_args.from_v1, accept_legacy_semantics=False)
                    output_path = None
            except (PolicyMigrationError, OSError, RuntimeError, ValueError) as exc:
                if policy_args.json:
                    print(json.dumps({"schema": "fvk.policy-migration-error.v1", "valid": False, "error": str(exc)}, indent=2, sort_keys=True))
                else:
                    print("[FVK POLICY MIGRATION ERROR] {0}".format(exc), file=sys.stderr)
                sys.exit(2)
            if policy_args.json:
                print(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False))
            else:
                summary = report["summary"]
                print("[FVK POLICY MIGRATION] review required; executable={0}; profiles={1}; exact/wildcard candidates={2}/{3}; warnings={4}".format(
                    report["executable"], summary["profiles"], summary["candidate_actions"],
                    summary["wildcard_candidates_not_expanded"], summary["warnings"],
                ))
                print("  Compatibility: {0}".format(report["compatibility"]["mode"]))
                print("  Target capability lease: not generated")
                if output_path:
                    print("  Review artifact: {0}".format(output_path))
                for item in report["warnings"]:
                    print("  [{severity}] {profile}.{field}: {code}".format(**item))
            sys.exit(0)

        if policy_args.policy_command == "trust":
            if policy_args.trust_command is None:
                trust_parser.error("choose a command: install or verify")
            try:
                if policy_args.trust_command == "install":
                    report = install_policy_store(
                        Path(policy_args.source),
                        Path(policy_args.store),
                        project_root=policy_args.root,
                    )
                else:
                    if policy_args.strict and policy_args.root is None:
                        raise PolicyStoreError("--strict verification requires --root project-root")
                    report = verify_policy_store(
                        Path(policy_args.store),
                        expected_sha256=policy_args.sha256,
                        project_root=policy_args.root,
                        require_owner_separation=policy_args.strict,
                    )
            except (PolicyStoreError, OSError, RuntimeError, ValueError) as exc:
                if policy_args.json:
                    print(json.dumps({"schema": "fvk.policy-trust-report.v1", "valid": False, "error": str(exc)}, indent=2, sort_keys=True))
                else:
                    print("[FVK POLICY TRUST ERROR] {0}".format(exc), file=sys.stderr)
                sys.exit(2)
            if policy_args.json:
                print(json.dumps(report, indent=2, sort_keys=True))
            else:
                print("[FVK POLICY TRUST] verified" if report.get("valid") else "[FVK POLICY TRUST] installed")
                print("  SHA-256: {0}".format(report["policy_sha256"]))
                if report.get("store"):
                    print("  Store: {0}".format(report["store"]))
                if report.get("owner_separated") is False:
                    print("  Note: verify as the non-root agent runtime identity before enabling strict mode.")
                if report.get("next_step"):
                    print("  Next: {0}".format(report["next_step"]))
            sys.exit(0)

        if policy_args.policy_command == "audit":
            target = Path(policy_args.path).resolve()
            project_root = target if target.is_dir() else target.parent
            try:
                config = load_config(project_root)
                scan_config = config["scan"]
                findings = scan_directory(
                    target,
                    entropy_threshold=float(scan_config["entropy_threshold"]),
                    ll_threshold=float(scan_config["ll_threshold"]),
                    config=config,
                )
                report = audit_suppressions(
                    findings,
                    config.get("suppressions", []),
                    warning_days=policy_args.warning_days,
                    strict=policy_args.strict,
                )
            except (FVKConfigError, OSError, RuntimeError, ValueError) as exc:
                print("[FVK ERROR] {0}".format(exc), file=sys.stderr)
                sys.exit(2)
            if policy_args.json:
                print(json.dumps(report, indent=2, sort_keys=True))
            else:
                summary = report["summary"]
                print("[FVK POLICY AUDIT] active={active} expiring={expiring} expired={expired} stale={stale}".format(**summary))
                for entry in report["suppressions"]:
                    print(
                        "[{status}] {id} owner={owner} expires={expires} occurrences={current_occurrences}: {reason}".format(
                            **entry
                        )
                    )
                if not report["suppressions"]:
                    print("[OK] No policy suppressions are configured.")
            sys.exit(report["exit_code"])

        json_output = policy_args.json
        try:
            if policy_args.policy_command == "validate":
                target = Path(policy_args.path).expanduser().resolve()
                if target.is_file():
                    if target.name != ".fvk.toml":
                        raise PolicyToolingError("policy validate accepts a project directory or its .fvk.toml file")
                    project_root = target.parent
                elif target.is_dir():
                    project_root = target
                else:
                    raise PolicyToolingError("policy project path does not exist")
                report = validate_policy(project_root, profile_name=policy_args.profile)
                exit_code = 0
            elif policy_args.policy_command == "test":
                report = test_policy(Path(policy_args.root), Path(policy_args.tests))
                exit_code = 0 if report["valid"] else 1
            else:
                report = explain_policy(
                    Path(policy_args.root),
                    policy_args.profile,
                    policy_args.kind,
                    policy_args.target,
                    agent_id=policy_args.agent,
                )
                exit_code = 0 if report["decision"] == "allow" else 1
        except (PolicyToolingError, FVKConfigError, OSError, RuntimeError, ValueError) as exc:
            if json_output:
                print(render_policy_json(policy_error_report(exc)))
            else:
                print("[FVK POLICY ERROR] {0}".format(exc), file=sys.stderr)
            sys.exit(2)

        if json_output:
            print(render_policy_json(report), end="")
        elif policy_args.policy_command == "validate":
            print(
                "[FVK POLICY] valid: {validated_profile_count}/{profile_count} profile(s); "
                "default={default_profile}; source={source}".format(**report)
            )
            for profile in report["profiles"]:
                print("  - {name}: {pattern_counts}".format(**profile))
            for warning in report["warnings"]:
                print("  [WARNING] {profile}.{field} uses {mode} mode".format(**warning))
        elif policy_args.policy_command == "test":
            print("[FVK POLICY TEST] {passed}/{total} passed; {failed} failed".format(**report))
            for result in report["results"]:
                if result["status"] == "failed":
                    print(
                        "  [FAIL] {id}: expected {expected}; got {actual}".format(**result)
                    )
        else:
            print(
                "[FVK POLICY EXPLAIN] {decision}: profile={profile} kind={kind} "
                "reason={reason} matched={matched_pattern}".format(**report)
            )
            if report["agent_context"] is not None:
                print("  Agent profile selection: {0}".format(report["agent_context"]))
            print("  {0}".format(report["note"]))
        sys.exit(exit_code)

    if subcmd == "remediate":
        from fvk.remediation import RemediationPlanError, build_remediation_plan

        remediation_parser = argparse.ArgumentParser(
            prog="fvk remediate", description="Create a secret-free, non-destructive incident remediation plan."
        )
        remediation_commands = remediation_parser.add_subparsers(dest="remediation_command")
        plan_parser = remediation_commands.add_parser(
            "plan", help="Resolve one current or Git-history finding and print ordered operator actions."
        )
        plan_parser.add_argument("finding_id", help="12-character finding ID or full SHA-256 fingerprint")
        plan_parser.add_argument("--root", type=Path, default=Path.cwd(), help="Project root to scan")
        plan_parser.add_argument("--history", action="store_true", help="Resolve the ID against Git-history findings instead of the working tree")
        plan_parser.add_argument("--json", action="store_true", help="Write the secret-free versioned JSON plan")
        remediation_args = remediation_parser.parse_args(arguments[1:])
        if remediation_args.remediation_command != "plan":
            remediation_parser.error("choose a command: plan")
        try:
            report = build_remediation_plan(
                remediation_args.root, remediation_args.finding_id, include_history=remediation_args.history,
            )
        except (RemediationPlanError, FVKConfigError, OSError, RuntimeError, ValueError) as exc:
            if remediation_args.json:
                print(json.dumps({"schema": "fvk.remediation-plan-error.v1", "valid": False, "error": str(exc)}, indent=2, sort_keys=True))
            else:
                print("[FVK REMEDIATION ERROR] {0}".format(exc), file=sys.stderr)
            sys.exit(2)
        if remediation_args.json:
            print(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False))
        else:
            finding = report["finding"]
            print("[FVK REMEDIATION PLAN] {0} [{1}] {2}".format(
                finding["finding_id"], finding["rule_id"], finding["classification"],
            ))
            print("  Provider/category: {0}".format(finding["provider_category"]))
            print("  Location: {0}:{1}".format(finding["location"]["path"] or "Git history (path unavailable)", finding["location"]["line"]))
            print("  History context: {0}".format(report["source_exposure"]["status"]))
            for index, action in enumerate(report["actions"], 1):
                print("  {0}. [{1}] {2}".format(index, action["phase"], action["action"]))
            print("  No provider API, revoke, rotation, deletion or history rewrite was performed.")
        sys.exit(0)

    if subcmd == "explain":
        from fvk.explain import explain_finding, explain_why_not
        from fvk.policy import active_suppression_fingerprints

        if len(arguments) > 1 and arguments[1] == "--why-not":
            explain_parser = argparse.ArgumentParser(
                prog="fvk explain --why-not", description="Explain scan coverage and suppression for one file."
            )
            explain_parser.add_argument("--why-not", dest="filepath", required=True)
            explain_parser.add_argument("--root", default=".", help="Project root containing .fvk.toml and baseline")
            explain_parser.add_argument("--json", action="store_true")
            explain_args = explain_parser.parse_args(arguments[1:])
            root = Path(explain_args.root).resolve()
            try:
                config = load_config(root)
                report = explain_why_not(Path(explain_args.filepath), root, config)
            except (FVKConfigError, OSError, RuntimeError, ValueError) as exc:
                print("[FVK ERROR] {0}".format(exc), file=sys.stderr)
                sys.exit(2)
            if explain_args.json:
                print(json.dumps(report, indent=2, sort_keys=True))
            else:
                print("[FVK EXPLAIN] {0}: {1}".format(report["file"], report["status"]))
                for reason in report.get("reasons", []):
                    print("  - {0}".format(reason))
                reason_lines = set(report.get("inline_ignore_reason_lines", []))
                for line_number in report.get("inline_ignored_lines", []):
                    reason_status = "reason supplied" if line_number in reason_lines else "MISSING REASON"
                    print("  - inline fvk:ignore on line {0} ({1})".format(line_number, reason_status))
                for item in report.get("findings", []):
                    print("  - finding {id} [{rule_id}] at line {line}".format(
                        id=item["id"], rule_id=item["rule_id"], line=item["location"]["line"]
                    ))
                for item in report.get("suppressed_findings", []):
                    print("  - finding {id} hidden by {hidden_by}".format(**item))
                print("  {0}".format(report.get("disclaimer", "")))
            sys.exit(0)

        explain_parser = argparse.ArgumentParser(prog="fvk explain", description="Explain a current finding by ID.")
        explain_parser.add_argument("finding_id")
        explain_parser.add_argument("path", nargs="?", default=".")
        explain_parser.add_argument("--root", help="Explicit project root for file paths and policy lookup")
        explain_parser.add_argument("--json", action="store_true")
        explain_args = explain_parser.parse_args(arguments[1:])
        target = Path(explain_args.path).resolve()
        if explain_args.root:
            root = Path(explain_args.root).resolve()
        elif target.is_dir():
            root = target
        else:
            candidate_root = next(
                (
                    parent
                    for parent in target.parents
                    if (parent / ".fvk.toml").is_file() or (parent / ".git").exists()
                ),
                None,
            )
            if candidate_root is None:
                working_root = Path.cwd().resolve()
                try:
                    target.relative_to(working_root)
                    candidate_root = working_root
                except ValueError:
                    candidate_root = target.parent
            root = candidate_root
        try:
            config = load_config(root)
            entropy_threshold = float(config["scan"]["entropy_threshold"])
            ll_threshold = float(config["scan"]["ll_threshold"])
            findings = (
                scan_file(
                    target,
                    entropy_threshold=entropy_threshold,
                    ll_threshold=ll_threshold,
                    config=config,
                    project_root=root,
                )
                if target.is_file()
                else scan_directory(
                    target,
                    entropy_threshold=entropy_threshold,
                    ll_threshold=ll_threshold,
                    config=config,
                )
            )
            needle = explain_args.finding_id.lower()
            matches = [
                item for item in findings
                if str(item.get("fingerprint", "")).lower() == needle
                or str(item.get("finding_id", "")).lower().startswith(needle)
            ]
            if not matches:
                print("[FVK] No current finding matches ID {0}; try `fvk explain --why-not <file>`.".format(needle))
                sys.exit(1)
            if len(matches) > 1:
                raise FVKConfigError("Finding ID is ambiguous; use more characters from the finding ID")
            report = explain_finding(matches[0])
            fingerprint = report["fingerprint"]
            suppression = next(
                (item for item in config.get("suppressions", []) if item["fingerprint"] == fingerprint), None
            )
            if suppression:
                suppression_status = (
                    "active"
                    if fingerprint in active_suppression_fingerprints(config.get("suppressions", []))
                    else "expired"
                )
                report["suppression"] = {
                    "status": suppression_status,
                    "owner": suppression["owner"],
                    "reason": suppression["reason"],
                    "expires": suppression["expires"],
                }
            baseline_path = _configured_baseline_path(root, config)
            if fingerprint in load_baseline(baseline_path):
                report["baseline"] = "present"
        except (FVKConfigError, OSError, RuntimeError, ValueError) as exc:
            print("[FVK ERROR] {0}".format(exc), file=sys.stderr)
            sys.exit(2)
        if explain_args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            print("[FVK EXPLAIN] {id} [{rule_id}] {title}".format(**report))
            print("  Location: {file}:{line}".format(**report["location"]))
            print("  Evidence: {0}".format(json.dumps(report["evidence"], sort_keys=True)))
            if report.get("suppression"):
                print("  Policy suppression: {0}".format(json.dumps(report["suppression"], sort_keys=True)))
            if report.get("baseline"):
                print("  Baseline: {0}".format(report["baseline"]))
            print("  Recommendation: {0}".format(report["recommendation"]))
        sys.exit(0)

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
        epilog=(
            "Commands: init [path], baseline [path], explain <finding-id> [path], "
            "explain --why-not <file> [--root <project>], policy audit|validate|test|explain, "
            "agent-guard inspect --stage <stage> (stdin), agent-guard verify, "
            "train [path], attest [path], verify <attestation>, drift <baseline> <candidate>, "
            "shield, canary, crypto-audit [path], action-ledger store-init|serve|verify|reconcile, "
            "mcp-proxy [options] -- <server argv>."
        ),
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

        from fvk.policy import filter_suppressions
        all_findings = filter_suppressions(all_findings, config.get("suppressions", []))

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
                print("[{0}#{1}] {2} -> {3}:{4}".format(
                    item["rule_id"], item.get("finding_id", "unknown"), item["name"], item["file"], item["line"]
                ))
                print("    Snippet: {0}".format(item["snippet"]))
                if args.roast:
                    print("    Comment: {0}".format(item["roast"]))
                print()
    elif not args.quiet:
        print("[OK] ForgottenVaultKeys: clean scan; no new findings.")

    sys.exit(1 if all_findings else 0)


if __name__ == "__main__":
    main()



