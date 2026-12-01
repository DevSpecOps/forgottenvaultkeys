"""
Cryptographic Honeytoken / Canary Generator (`fvk canary`).
Generates synthetic, format-valid decoy credentials embedding an encoded
repository tag and UTC timestamp so leaked decoys can be traced to their origin.
"""

import base64
import hashlib
import hmac
import secrets
import time

CANARY_PREFIX = "AKIAFVK"  # Distinct decoy signature recognizable by FVK


def generate_canary_token(repo_tag: str, signing_secret: str = "fvk-canary-seed") -> str:
    """
    Generate a 20-character AWS-shaped decoy key embedding:
    - Fixed decoy prefix ('AKIAFVK')
    - 4-char Base32 repository hash
    - 5-char Base32 UTC day-epoch timestamp
    - 4-char HMAC integrity tag
    """
    clean_tag = repo_tag.strip() or "default-repo"
    day_epoch = int(time.time()) // 86400

    repo_digest = hashlib.sha256(clean_tag.encode("utf-8")).digest()[:3]
    repo_b32 = base64.b32encode(repo_digest).decode("ascii")[:4]

    ts_bytes = day_epoch.to_bytes(3, "big")
    ts_b32 = base64.b32encode(ts_bytes).decode("ascii")[:5]

    body = f"{CANARY_PREFIX}{repo_b32}{ts_b32}"
    mac = hmac.new(
        signing_secret.encode("utf-8"), body.encode("utf-8"), hashlib.sha256
    ).digest()[:3]
    mac_b32 = base64.b32encode(mac).decode("ascii")[:4]

    return f"{body}{mac_b32}"


def inspect_canary_token(token: str) -> dict:
    """Decode metadata from an FVK cryptographic canary token."""
    token = token.strip()
    if not token.startswith(CANARY_PREFIX) or len(token) != 20:
        return {"is_fvk_canary": False, "reason": "Not a valid 20-char FVK canary token."}

    repo_code = token[7:11]
    ts_b32 = token[11:16] + "==="
    mac_code = token[16:20]

    try:
        raw_ts = base64.b32decode(ts_b32)
        day_epoch = int.from_bytes(raw_ts[:3], "big")
        issued_date = time.strftime("%Y-%m-%d", time.gmtime(day_epoch * 86400))
    except Exception:
        issued_date = "unknown"

    return {
        "is_fvk_canary": True,
        "prefix": CANARY_PREFIX,
        "repo_fingerprint": repo_code,
        "issued_utc_date": issued_date,
        "integrity_tag": mac_code,
    }
