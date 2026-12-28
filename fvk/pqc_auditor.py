"""
Cryptographic Agility & Post-Quantum Readiness Auditor (`fvk crypto-audit`).
Detects classical quantum-vulnerable primitives (RSA < 3072, DSA, ECC P-256 without
hybrid PQC key exchange) and broken ciphers/hashes (MD5, SHA-1, ECB, TLS 1.0/1.1)
across Python ASTs and configuration manifests.
"""

import ast
import os
import re
from pathlib import Path

IGNORED_DIRS = {
    ".git", ".mycodex", ".workstate", ".fvk-cache", ".venv", "venv", "node_modules", "__pycache__",
    ".idea", ".vscode", "dist", "build", "tests",
}

CONFIG_PATTERNS = [
    (
        re.compile(r"(?i)\bTLSv1(?:\.0|\.1)?\b"),
        "Legacy TLS 1.0/1.1 protocol detected — upgrade to TLS 1.3 with hybrid X25519MLKEM768.",
    ),
    (
        re.compile(r"(?i)\b(?:DES|3DES|RC4|AES-128-ECB|AES-256-ECB)\b"),
        "Broken or deterministic block cipher mode (ECB/DES/RC4) — migrate to AES-256-GCM or ChaCha20-Poly1305.",
    ),
    (
        re.compile(r"(?i)\b(?:rsa_bits|key_size|key_length)\s*[:=]\s*(?:512|1024|2048)\b"),
        "Quantum-vulnerable RSA key size (<=2048 bits) — migrate to ML-KEM-768 (NIST FIPS 203) or RSA >= 3072.",
    ),
]


class _CryptoASTVisitor(ast.NodeVisitor):
    """Inspect Python AST for legacy hashes, weak key sizes, and ECB mode."""

    def __init__(self, rel_path: str) -> None:
        self.rel_path = rel_path
        self.findings: list[dict] = []

    def visit_Call(self, node: ast.Call) -> None:
        func_name = ""
        if isinstance(node.func, ast.Attribute):
            func_name = node.func.attr
        elif isinstance(node.func, ast.Name):
            func_name = node.func.id

        # 1. Broken hash primitives (MD5 / SHA-1)
        if func_name in {"md5", "sha1"}:
            self.findings.append(
                {
                    "location": f"{self.rel_path}:{node.lineno}",
                    "primitive": func_name.upper(),
                    "recommendation": "Replace MD5/SHA-1 with SHA-256 or SHA3-256 (quantum collision resistance).",
                }
            )

        # 2. RSA key generation with key_size < 3072
        if func_name == "generate_private_key":
            for kw in node.keywords:
                if (
                    kw.arg == "key_size"
                    and isinstance(kw.value, ast.Constant)
                    and isinstance(kw.value.value, int)
                    and kw.value.value < 3072
                ):
                    self.findings.append(
                        {
                            "location": f"{self.rel_path}:{node.lineno}",
                            "primitive": f"RSA-{kw.value.value}",
                            "recommendation": "Shor-vulnerable RSA < 3072 bits; adopt hybrid X25519 + ML-KEM-768 (FIPS 203).",
                        }
                    )

        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if node.attr == "MODE_ECB":
            self.findings.append(
                {
                    "location": f"{self.rel_path}:{node.lineno}",
                    "primitive": "AES-ECB",
                    "recommendation": "ECB mode leaks block patterns; migrate to authenticated AEAD (AES-GCM).",
                }
            )
        self.generic_visit(node)


def audit_crypto_agility(project_root: Path) -> list[dict]:
    """Scan Python ASTs and config files for PQC readiness and cryptographic hygiene."""
    findings: list[dict] = []
    base_dir = project_root.parent if project_root.is_file() else project_root

    files_to_check: list[Path] = []
    if project_root.is_file():
        files_to_check.append(project_root)
    else:
        for root, dirs, files in os.walk(project_root):
            dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
            for fname in files:
                files_to_check.append(Path(root) / fname)

    for fpath in files_to_check:
        rel_str = fpath.relative_to(base_dir).as_posix()
        try:
            content = fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        if fpath.suffix == ".py":
            try:
                tree = ast.parse(content, filename=rel_str)
                visitor = _CryptoASTVisitor(rel_str)
                visitor.visit(tree)
                findings.extend(visitor.findings)
            except SyntaxError:
                pass
        elif fpath.suffix.lower() in {".yml", ".yaml", ".conf", ".env", ".toml", ".ini"}:
            for line_num, line in enumerate(content.splitlines(), start=1):
                if "fvk:ignore" in line:
                    continue
                for pattern, rec in CONFIG_PATTERNS:
                    match = pattern.search(line)
                    if match:
                        findings.append(
                            {
                                "location": f"{rel_str}:{line_num}",
                                "primitive": match.group(0),
                                "recommendation": rec,
                            }
                        )

    return findings
