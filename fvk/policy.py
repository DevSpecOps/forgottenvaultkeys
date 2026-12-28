"""Time-bounded, owner-attributed suppression policies for FVK findings."""

from __future__ import annotations

from datetime import date, timedelta
from typing import Any, Dict, Iterable, List, Optional, Set


def active_suppression_fingerprints(
    suppressions: Iterable[Dict[str, Any]], as_of: Optional[date] = None
) -> Set[str]:
    """Return fingerprints whose explicit expiry date has not passed."""
    today = as_of or date.today()
    active = set()
    for item in suppressions:
        try:
            expiry = date.fromisoformat(item["expires"])
        except (KeyError, TypeError, ValueError):
            # Config validation should reject malformed records. Fail closed if
            # this helper is called directly with unvalidated data.
            continue
        if expiry >= today and isinstance(item.get("fingerprint"), str):
            active.add(item["fingerprint"])
    return active


def filter_suppressions(
    findings: Iterable[Dict[str, Any]],
    suppressions: Iterable[Dict[str, Any]],
    as_of: Optional[date] = None,
) -> List[Dict[str, Any]]:
    """Suppress only findings with a matching, currently unexpired fingerprint."""
    active = active_suppression_fingerprints(suppressions, as_of=as_of)
    return [finding for finding in findings if finding.get("fingerprint") not in active]


def audit_suppressions(
    findings: Iterable[Dict[str, Any]],
    suppressions: Iterable[Dict[str, Any]],
    as_of: Optional[date] = None,
    warning_days: int = 30,
    strict: bool = False,
) -> Dict[str, Any]:
    """Report expired, expiring and stale exceptions without exposing source values."""
    if warning_days < 0:
        raise ValueError("warning_days must not be negative")
    today = as_of or date.today()
    occurrence_counts: Dict[str, int] = {}
    for finding in findings:
        fingerprint = finding.get("fingerprint")
        if isinstance(fingerprint, str):
            occurrence_counts[fingerprint] = occurrence_counts.get(fingerprint, 0) + 1

    entries = []
    counts = {"active": 0, "expiring": 0, "expired": 0, "stale": 0}
    expiry_window = today + timedelta(days=warning_days)
    for item in suppressions:
        fingerprint = item["fingerprint"]
        expiry = date.fromisoformat(item["expires"])
        occurrences = occurrence_counts.get(fingerprint, 0)
        if expiry < today:
            status = "expired"
        elif occurrences == 0:
            status = "stale"
        elif expiry <= expiry_window:
            status = "expiring"
        else:
            status = "active"
        counts[status] += 1
        entries.append(
            {
                "id": fingerprint[:12],
                "owner": item["owner"],
                "reason": item["reason"],
                "expires": item["expires"],
                "status": status,
                "current_occurrences": occurrences,
            }
        )

    has_expired = counts["expired"] > 0
    has_warnings = counts["expiring"] > 0 or counts["stale"] > 0
    exit_code = 1 if has_expired or (strict and has_warnings) else 0
    return {
        "as_of": today.isoformat(),
        "warning_days": warning_days,
        "strict": strict,
        "summary": counts,
        "suppressions": entries,
        "exit_code": exit_code,
    }
