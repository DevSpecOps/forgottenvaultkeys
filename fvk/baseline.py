"""Secret-free, SHA-256-only finding baselines."""

from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any, Dict, Iterable, Set

from fvk.config import FVKConfigError

SCHEMA_VERSION = 1


def load_baseline(path: Path) -> Set[str]:
    """Load fingerprints from a baseline; baseline files never contain findings or secrets."""
    if not path.exists():
        return set()
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise FVKConfigError("Cannot read baseline {0}: {1}".format(path, exc)) from exc
    if not isinstance(payload, dict) or type(payload.get("schema_version")) is not int or payload.get("schema_version") != SCHEMA_VERSION:
        raise FVKConfigError("Unsupported or malformed FVK baseline: {0}".format(path))
    if payload.get("algorithm") != "sha256" or not isinstance(payload.get("fingerprints"), list):
        raise FVKConfigError("Baseline must contain SHA-256 fingerprints only")
    fingerprints = payload["fingerprints"]
    if not all(isinstance(item, str) and re.fullmatch(r"[0-9a-f]{64}", item) for item in fingerprints):
        raise FVKConfigError("Baseline contains an invalid fingerprint")
    return set(fingerprints)


def filter_baseline(findings: Iterable[Dict[str, Any]], baseline: Set[str]) -> list:
    """Return findings not represented by the checked-in SHA-256 baseline."""
    return [item for item in findings if item.get("fingerprint") not in baseline]


def write_baseline(findings: Iterable[Dict[str, Any]], path: Path, force: bool = False) -> int:
    """Atomically write only unique SHA-256 fingerprints; never serialize finding contents."""
    if path.exists() and not force:
        raise FVKConfigError("Refusing to replace existing baseline {0}; use --force".format(path))
    fingerprints = sorted(
        {item["fingerprint"] for item in findings if re.fullmatch(r"[0-9a-f]{64}", item.get("fingerprint", ""))}
    )
    payload = {
        "schema_version": SCHEMA_VERSION,
        "algorithm": "sha256",
        "fingerprints": fingerprints,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(prefix=".fvk-baseline-", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            json.dump(payload, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_name, str(path))
    except Exception:
        try:
            os.unlink(temporary_name)
        except OSError:
            pass
        raise
    return len(fingerprints)
