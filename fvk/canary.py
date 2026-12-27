"""
Cryptographic Honeytoken / Canary Generator (`fvk canary`).
Generates synthetic, format-valid decoy credentials embedding an encoded
repository tag and UTC timestamp so leaked decoys can be traced to their origin.
"""

import base64
import hashlib
import hmac
import os
import re
import secrets
import time
from typing import Optional

CANARY_PREFIX = "AKIAFVK"  # Distinct decoy signature recognizable by FVK


def generate_canary_token(repo_tag: str, signing_secret: Optional[str] = None) -> str:
    """
    Generate a 20-character AWS-shaped decoy key embedding:
    - Fixed decoy prefix ('AKIAFVK')
    - 4-char Base32 repository hash
    - 5-char Base32 UTC day-epoch timestamp
    - 4-char HMAC integrity tag
    """
    clean_tag = repo_tag.strip() or "default-repo"
    signing_secret = signing_secret or os.environ.get("FVK_CANARY_SIGNING_KEY") or secrets.token_urlsafe(32)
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


def inspect_canary_token(token: str, signing_secret: Optional[str] = None) -> dict:
    """Decode canary metadata and verify its short MAC when a persistent key is available."""
    token = token.strip()
    if not token.startswith(CANARY_PREFIX) or len(token) != 20 or not re.fullmatch(r"[A-Z0-9]{20}", token):
        return {"is_fvk_canary": False, "reason": "Not a valid 20-char FVK canary token."}

    repo_code = token[7:11]
    ts_b32 = token[11:16] + "==="
    mac_code = token[16:20]

    try:
        raw_ts = base64.b32decode(ts_b32)
        day_epoch = int.from_bytes(raw_ts[:3], "big")
        issued_date = time.strftime("%Y-%m-%d", time.gmtime(day_epoch * 86400))
    except (ValueError, TypeError):
        return {"is_fvk_canary": False, "reason": "Canary timestamp is malformed."}

    key = signing_secret or os.environ.get("FVK_CANARY_SIGNING_KEY")
    verified = None
    if key:
        expected = hmac.new(
            key.encode("utf-8"), token[:16].encode("utf-8"), hashlib.sha256
        ).digest()[:3]
        expected_code = base64.b32encode(expected).decode("ascii")[:4]
        verified = hmac.compare_digest(mac_code, expected_code)

    result = {
        "is_fvk_canary": True,
        "prefix": CANARY_PREFIX,
        "repo_fingerprint": repo_code,
        "issued_utc_date": issued_date,
        "integrity_tag": mac_code,
        "integrity_verified": verified,
    }
    if verified is False:
        result["reason"] = "The canary MAC does not match the configured signing key."
    elif verified is None:
        result["reason"] = "Metadata decoded; MAC not verified (FVK_CANARY_SIGNING_KEY is unset)."
    return result
