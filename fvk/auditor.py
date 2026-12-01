"""
Offline Cryptographic Hygiene Auditor (`fvk audit`).
Inspects JWT tokens and local developer keystores (~/.ssh, ~/.aws) for staleness.
"""

import base64
import json
import re
import time
from pathlib import Path

JWT_PATTERN = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*\b")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * ((4 - len(segment) % 4) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def inspect_jwt(token: str) -> list[str]:
    """Decode JWT header & payload offline and flag security/lifecycle issues."""
    issues: list[str] = []
    parts = token.split(".")
    if len(parts) < 2:
        return issues

    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    except Exception:
        return issues

    alg = str(header.get("alg", "")).lower()
    if alg == "none" or not alg:
        issues.append("CRITICAL: JWT uses unsigned 'alg: none' — trivial signature forgery.")

    now = int(time.time())
    exp = payload.get("exp")
    iat = payload.get("iat")

    if exp is None:
        issues.append("HIGH: JWT has no 'exp' claim — immortal token risk.")
    elif isinstance(exp, (int, float)) and exp < now:
        days_expired = int((now - exp) // 86400)
        issues.append(f"INFO: Expired JWT left in codebase (expired {days_expired}d ago).")

    if isinstance(iat, (int, float)) and (now - iat) > 90 * 86400:
        age_days = int((now - iat) // 86400)
        issues.append(f"WARN: Forgotten JWT issued {age_days} days ago (>90d rotation policy).")

    return issues


def audit_local_machine(max_age_days: int = 90) -> list[dict]:
    """Audit ~/.ssh and ~/.aws on the local workstation for stale, unrotated keys."""
    findings: list[dict] = []
    now = time.time()
    max_age_sec = max_age_days * 86400

    ssh_dir = Path.home() / ".ssh"
    if ssh_dir.is_dir():
        for key_file in ssh_dir.iterdir():
            if (
                not key_file.is_file()
                or key_file.suffix == ".pub"
                or key_file.name in {"config", "known_hosts", "authorized_keys"}
            ):
                continue
            age_days = int((now - key_file.stat().st_mtime) // 86400)
            if (now - key_file.stat().st_mtime) > max_age_sec:
                findings.append(
                    {
                        "target": str(key_file),
                        "issue": f"Forgotten SSH private key unrotated for {age_days} days (threshold: {max_age_days}d).",
                    }
                )

    aws_creds = Path.home() / ".aws" / "credentials"
    if aws_creds.is_file():
        age_days = int((now - aws_creds.stat().st_mtime) // 86400)
        if (now - aws_creds.stat().st_mtime) > max_age_sec:
            findings.append(
                {
                    "target": str(aws_creds),
                    "issue": f"Local AWS credentials untouched for {age_days} days — rotate IAM keys.",
                }
            )

    return findings
