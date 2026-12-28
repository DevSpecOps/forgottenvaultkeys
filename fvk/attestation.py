"""
Zero-Leak Cryptographic Attestation & Semantic Security Drift (`fvk attest` / `fvk drift`).
"""

from __future__ import annotations

import ast
import hashlib
import hmac
import json
import os
import time
from pathlib import Path

from fvk.blast_radius import analyze_blast_radius
from fvk.scanner import IGNORED_DIRS, IGNORED_EXTS, scan_directory


class _SecurityPostureVisitor(ast.NodeVisitor):
    """Detect weak cryptographic primitives and TLS verification bypasses in Python AST."""

    def __init__(self) -> None:
        self.weak_crypto_calls: list[str] = []
        self.tls_bypass_calls: list[str] = []

    def visit_Call(self, node: ast.Call) -> None:
        if isinstance(node.func, ast.Attribute) and node.func.attr in {"md5", "sha1"}:
            self.weak_crypto_calls.append(f"{node.func.attr}@line:{node.lineno}")

        for kw in node.keywords:
            if (
                kw.arg == "verify"
                and isinstance(kw.value, ast.Constant)
                and kw.value.value is False
            ):
                self.tls_bypass_calls.append(f"verify=False@line:{node.lineno}")

        self.generic_visit(node)


def compute_merkle_root(project_root: Path) -> tuple[str, int]:
    """Compute a deterministic SHA-256 Merkle tree root over all scannable files."""
    leaf_hashes: list[str] = []

    if project_root.is_file():
        files_to_hash = [project_root]
        base_dir = project_root.parent
    else:
        files_to_hash = []
        base_dir = project_root
        for root, dirs, files in os.walk(project_root):
            dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS)
            for fname in sorted(files):
                fpath = Path(root) / fname
                if fpath.suffix.lower() not in IGNORED_EXTS:
                    files_to_hash.append(fpath)

    for fpath in sorted(files_to_hash, key=lambda p: p.relative_to(base_dir).as_posix()):
        rel_posix = fpath.relative_to(base_dir).as_posix().encode("utf-8")
        content_bytes = fpath.read_bytes()
        leaf = hashlib.sha256(rel_posix + b"\x00" + content_bytes).hexdigest()
        leaf_hashes.append(leaf)

    if not leaf_hashes:
        return hashlib.sha256(b"EMPTY_TREE").hexdigest(), 0

    file_count = len(leaf_hashes)
    level = leaf_hashes
    while len(level) > 1:
        next_level: list[str] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            combined = hashlib.sha256((left + right).encode("utf-8")).hexdigest()
            next_level.append(combined)
        level = next_level

    return level[int(0)], file_count


def _extract_ast_posture(project_root: Path) -> dict:
    """Summarize AST security invariants across all Python files."""
    blast_items = analyze_blast_radius(project_root)
    env_isolated = sum(1 for i in blast_items if i["source_kind"] == "env_lookup")
    hardcoded = sum(1 for i in blast_items if i["source_kind"] == "hardcoded_literal")

    weak_crypto: list[str] = []
    tls_bypasses: list[str] = []

    py_files = (
        [project_root]
        if project_root.is_file() and project_root.suffix == ".py"
        else list(project_root.rglob("*.py"))
    )
    for py_file in py_files:
        try:
            relative_parts = py_file.relative_to(project_root).parts
        except ValueError:
            relative_parts = py_file.parts
        if any(part in IGNORED_DIRS for part in relative_parts[:-1]):
            continue
        try:
            tree = ast.parse(py_file.read_text(encoding="utf-8", errors="ignore"))
        except SyntaxError:
            continue
        visitor = _SecurityPostureVisitor()
        visitor.visit(tree)
        weak_crypto.extend(visitor.weak_crypto_calls)
        tls_bypasses.extend(visitor.tls_bypass_calls)

    return {
        "env_isolated_secrets": env_isolated,
        "hardcoded_secrets": hardcoded,
        "weak_crypto_count": len(weak_crypto),
        "tls_bypass_count": len(tls_bypasses),
    }


def generate_attestation(
    project_root: Path,
    signing_key: str | None = None,
    output_path: Path | None = None,
) -> dict:
    """Generate a Zero-Leak Cryptographic Hygiene Attestation JSON document."""
    findings = scan_directory(project_root)
    merkle_root, file_count = compute_merkle_root(project_root)
    posture = _extract_ast_posture(project_root)

    status = (
        "PASS_ZERO_LEAK"
        if len(findings) == 0
        and posture["hardcoded_secrets"] == 0
        and posture["tls_bypass_count"] == 0
        else "FAIL_HYGIENE_VIOLATION"
    )

    from fvk import __version__

    payload = {
        "schema": "fvk-attestation-v1",
        "tool_version": __version__,
        "timestamp_utc": int(time.time()),
        "project": project_root.resolve().name,
        "status": status,
        "merkle_root_sha256": merkle_root,
        "files_hashed": file_count,
        "findings_count": len(findings),
        "ast_security_posture": posture,
    }

    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if signing_key:
        sig = hmac.new(signing_key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
        payload["signature"] = {"algorithm": "HMAC-SHA256", "value": sig}
    else:
        payload["signature"] = {
            "algorithm": "SHA256-UNKEYED-DIGEST",
            "value": hashlib.sha256(canonical).hexdigest(),
        }

    if output_path:
        output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    return payload


def verify_attestation(
    attestation: dict, project_root: Path, signing_key: str | None = None
) -> tuple[bool, list[str]]:
    """Verify cryptographic signature and current directory Merkle root."""
    errors: list[str] = []
    sig_block = attestation.get("signature", {})
    payload_copy = {k: v for k, v in attestation.items() if k != "signature"}
    canonical = json.dumps(payload_copy, sort_keys=True, separators=(",", ":")).encode("utf-8")

    alg = sig_block.get("algorithm")
    expected_sig = sig_block.get("value", "")

    if alg == "HMAC-SHA256":
        if not signing_key:
            errors.append("Attestation requires an HMAC signing key for verification.")
        else:
            actual_sig = hmac.new(signing_key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(actual_sig, expected_sig):
                errors.append("HMAC-SHA256 signature mismatch — attestation was tampered with!")
    else:
        actual_digest = hashlib.sha256(canonical).hexdigest()
        if not hmac.compare_digest(actual_digest, expected_sig):
            errors.append("SHA-256 digest mismatch — attestation payload was altered!")

    current_root, _ = compute_merkle_root(project_root)
    if current_root != attestation.get("merkle_root_sha256"):
        errors.append("Merkle root mismatch — repository files have changed since attestation!")

    if attestation.get("status") != "PASS_ZERO_LEAK":
        errors.append(f"Attestation status is {attestation.get('status')} (not PASS_ZERO_LEAK).")

    return len(errors) == 0, errors


def detect_semantic_drift(baseline_attestation: dict, candidate_attestation: dict) -> list[str]:
    """Compare two attestations to detect silent security posture degradation."""
    drifts: list[str] = []
    base_p = baseline_attestation.get("ast_security_posture", {})
    cand_p = candidate_attestation.get("ast_security_posture", {})

    if cand_p.get("hardcoded_secrets", 0) > base_p.get("hardcoded_secrets", 0):
        drifts.append(
            f"DRIFT [CRITICAL]: Hardcoded secrets increased ({base_p.get('hardcoded_secrets')} -> {cand_p.get('hardcoded_secrets')})."
        )
    if cand_p.get("env_isolated_secrets", 0) < base_p.get("env_isolated_secrets", 0):
        drifts.append(
            f"DRIFT [HIGH]: Environment-isolated secrets dropped ({base_p.get('env_isolated_secrets')} -> {cand_p.get('env_isolated_secrets')})."
        )
    if cand_p.get("tls_bypass_count", 0) > base_p.get("tls_bypass_count", 0):
        drifts.append(
            f"DRIFT [CRITICAL]: TLS verification bypasses ('verify=False') introduced ({base_p.get('tls_bypass_count')} -> {cand_p.get('tls_bypass_count')})."
        )
    if cand_p.get("weak_crypto_count", 0) > base_p.get("weak_crypto_count", 0):
        drifts.append(
            f"DRIFT [MEDIUM]: Weak hash primitives (MD5/SHA1) increased ({base_p.get('weak_crypto_count')} -> {cand_p.get('weak_crypto_count')})."
        )

    return drifts
