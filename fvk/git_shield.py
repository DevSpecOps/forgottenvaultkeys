"""
FVK Shield (`fvk shield`) — Cryptographic Git Commit Trailer & Tamper Safeguard.
Stamps clean commits with an SHA-256 Merkle root trailer (`FVK-Attested`) and
raises a RED FLAG in CI if someone pushes from an unverified workstation.
"""

from __future__ import annotations

import re
import shutil

# Git metadata is read with a fixed argv list and shell=False.
import subprocess  # nosec B404
from pathlib import Path
from typing import Optional

from fvk.attestation import compute_merkle_root
from fvk.scanner import scan_directory

TRAILER_RE = re.compile(r"FVK-Attested:\s*v[\d.]+\s+status=PASS\s+merkle=([a-f0-9]{64})")


def build_commit_trailer(project_root: Path, version: Optional[str] = None) -> tuple[bool, str]:
    """Scan project tree and generate an FVK-Attested commit trailer if clean."""
    if version is None:
        from fvk import __version__

        version = __version__
    findings = scan_directory(project_root)
    if findings:
        return False, f"Blocked: {len(findings)} security issue(s) detected."

    merkle_root, _ = compute_merkle_root(project_root)
    trailer = f"FVK-Attested: v{version} status=PASS merkle={merkle_root}"
    return True, trailer


def prepare_commit_msg(msg_file: Path, project_root: Path, version: Optional[str] = None) -> int:
    """Git prepare-commit-msg hook handler: scans and appends FVK-Attested trailer."""
    ok, result = build_commit_trailer(project_root, version=version)
    if not ok:
        print(f"[FVK SHIELD] {result} Run `fvk . --roast` to inspect.", flush=True)
        return 1

    existing_msg = msg_file.read_text(encoding="utf-8") if msg_file.exists() else ""
    if "FVK-Attested:" not in existing_msg:
        separator = "\n\n" if existing_msg and not existing_msg.endswith("\n\n") else ""
        msg_file.write_text(f"{existing_msg.rstrip()}{separator}{result}\n", encoding="utf-8")

    return 0


def verify_head_commit(project_root: Path) -> tuple[bool, str]:
    """Verify that HEAD commit carries a valid FVK-Attested trailer matching current Merkle root."""
    try:
        git_binary = shutil.which("git")
        if not git_binary:
            raise FileNotFoundError("Git executable was not found on PATH")
        res = subprocess.run(
            [git_binary, "-C", str(project_root), "log", "-1", "--pretty=%B"],
            capture_output=True,
            text=True,
            check=True,
        )  # nosec B603
    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        return False, f"RED FLAG: Unable to inspect Git HEAD ({exc})."

    match = TRAILER_RE.search(res.stdout)
    if not match:
        return (
            False,
            "RED FLAG: Missing 'FVK-Attested' trailer in HEAD commit (pushed without FVK Shield!).",
        )

    attested_merkle = match.group(1)
    current_merkle, _ = compute_merkle_root(project_root)
    if current_merkle != attested_merkle:
        return (
            False,
            "RED FLAG: Merkle root mismatch — files were modified after FVK attestation!",
        )

    findings = scan_directory(project_root)
    if findings:
        return False, f"RED FLAG: {len(findings)} leak(s) detected in repository tree."

    return True, f"PASSED: Commit verified with FVK-Attested Merkle root ({attested_merkle[:12]}...)."
