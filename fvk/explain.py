"""Secret-safe explanations for findings and scan coverage decisions."""

from __future__ import annotations

import re
from datetime import date
from pathlib import Path
from typing import Any, Dict, Optional

from fvk.baseline import filter_baseline, load_baseline
from fvk.policy import active_suppression_fingerprints, filter_suppressions

_INLINE_REASON_RE = re.compile(
    r'(?i)(?:#|//|--|<!--)\s*fvk:ignore\b[^\r\n]*\breason\s*=\s*(?:"[^"\r\n]+"|\'[^\'\r\n]+\')'
)

_RECOMMENDATIONS = {
    "FVK-001": "Revoke and rotate the AWS access key, then load the replacement from a secret manager or environment injection.",
    "FVK-002": "Remove the private key from the repository, rotate or revoke it, and restrict access to its replacement.",
    "FVK-003": "Move the hardcoded credential to a managed secret store and rotate the exposed value.",
    "FVK-004": "Replace permissive mode 777 with the narrowest owner/group permissions required by the service.",
    "FVK-005": "Bind the database to a private interface and enforce network-level access controls.",
    "FVK-006": "Remove the temporary authentication bypass and add a regression test for the required security control.",
    "FVK-JWT": "Review the token algorithm, expiry and claims; reject unsafe algorithms and rotate affected signing credentials.",
    "FVK-ENT": "Verify whether the value is a credential; if exposed, rotate it and move it to a secret manager.",
}


def explain_finding(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Build a machine-readable explanation without copying source snippets or values."""
    fingerprint = str(finding.get("fingerprint", ""))
    rule_id = str(finding.get("rule_id", "UNKNOWN"))
    return {
        "id": finding.get("finding_id") or fingerprint[:12],
        "fingerprint": fingerprint,
        "rule_id": rule_id,
        "title": finding.get("name", "Potential security issue"),
        "location": {"file": finding.get("uri", finding.get("file", "")), "line": finding.get("line")},
        "evidence": finding.get("evidence", {"kind": "legacy", "confidence": "unknown", "signals": []}),
        "recommendation": _RECOMMENDATIONS.get(
            rule_id, "Review the finding, validate exposure, and rotate any credential confirmed to be compromised."
        ),
    }


def explain_why_not(
    filepath: Path,
    project_root: Path,
    config: Dict[str, Any],
    as_of: Optional[date] = None,
) -> Dict[str, Any]:
    """Explain whether a file was skipped, scanned, or had findings suppressed."""
    from fvk.scanner import (
        IGNORE_DIRECTIVE_RE,
        IGNORED_DIRS,
        IGNORED_EXTS,
        _configured_baseline_path,
        scan_file,
    )

    path = filepath.resolve()
    root = project_root.resolve()
    if not path.exists():
        raise FileNotFoundError("Scan target does not exist: {0}".format(path))
    if not path.is_file():
        return {
            "file": str(path),
            "status": "not_a_file",
            "reasons": ["The supplied target is not a regular file."],
            "disclaimer": "No statement about secret presence can be made for this target.",
        }

    try:
        relative = path.relative_to(root).as_posix()
    except ValueError:
        relative = path.name
    scan_config = config.get("scan", {})
    excluded_dirs = set(IGNORED_DIRS) | set(scan_config.get("exclude_dirs", []))
    if any(part in excluded_dirs for part in Path(relative).parts[:-1]):
        return {
            "file": relative,
            "status": "excluded_directory",
            "reasons": ["A parent directory matches the built-in or configured directory exclusions."],
            "disclaimer": "The file was not scanned; exclusions reduce coverage.",
        }
    excluded_files = set(scan_config.get("exclude_files", []))
    if path.name in excluded_files:
        return {
            "file": relative,
            "status": "excluded_file",
            "reasons": ["The file matches scan.exclude_files in .fvk.toml."],
            "disclaimer": "The file was not scanned; exclusions reduce coverage.",
        }
    if path.suffix.lower() in IGNORED_EXTS:
        return {
            "file": relative,
            "status": "known_binary_extension",
            "reasons": ["The file extension is in FVK's built-in binary exclusion list."],
            "disclaimer": "The file was not scanned; exclusions reduce coverage.",
        }

    raw = path.read_bytes()
    if len(raw) > int(scan_config.get("max_file_size", 2_000_000)):
        return {
            "file": relative,
            "status": "file_too_large",
            "reasons": ["File size ({0} bytes) exceeds scan.max_file_size.".format(len(raw))],
            "disclaimer": "The file was not scanned; raise the configured size limit only after considering resource use.",
        }
    if not raw:
        return {"file": relative, "status": "empty_file", "reasons": ["The file is empty."], "findings": []}
    if b"\x00" in raw:
        return {
            "file": relative,
            "status": "binary_nul_byte",  # fvk:ignore reason="static scan status label, not a credential"
            "reasons": ["A NUL byte identifies the file as binary."],
            "disclaimer": "The file was not scanned; exclusions reduce coverage.",
        }
    try:
        content = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return {
            "file": relative,
            "status": "non_utf8_file",
            "reasons": ["The file is not valid UTF-8 text."],
            "disclaimer": "The file was not scanned; exclusions reduce coverage.",
        }

    inline_ignored_lines = [
        number for number, line in enumerate(content.splitlines(), start=1) if IGNORE_DIRECTIVE_RE.search(line)
    ]
    inline_reason_lines = [
        number for number, line in enumerate(content.splitlines(), start=1) if _INLINE_REASON_RE.search(line)
    ]
    inline_missing_reason_lines = sorted(set(inline_ignored_lines) - set(inline_reason_lines))
    findings = scan_file(
        path,
        entropy_threshold=float(scan_config.get("entropy_threshold", 4.6)),
        ll_threshold=float(scan_config.get("ll_threshold", -4.45)),
        config=config,
        project_root=root,
    )
    suppressions = config.get("suppressions", [])
    active_suppressions = active_suppression_fingerprints(suppressions, as_of=as_of)
    policy_hidden = [item for item in findings if item.get("fingerprint") in active_suppressions]
    after_policy = filter_suppressions(findings, suppressions, as_of=as_of)
    baseline_path = _configured_baseline_path(root, config)
    baseline = load_baseline(baseline_path)
    baseline_hidden = [item for item in after_policy if item.get("fingerprint") in baseline]
    visible = filter_baseline(after_policy, baseline)

    if visible:
        status = "findings_detected"
        disclaimer = "The file was scanned and these configured detectors reported findings; this is not an exhaustive proof of safety."
    elif policy_hidden or baseline_hidden:
        status = "findings_suppressed"
        disclaimer = "The file was scanned. Matching findings are hidden by active policy suppressions or the SHA-256 baseline."
    elif inline_ignored_lines:
        status = "inline_ignore_present"
        disclaimer = "The file was scanned, but lines with fvk:ignore were skipped. Review those directives manually."
    else:
        status = "scanned_no_findings"
        disclaimer = "The file was scanned and no configured detector reported a finding. This does not prove the file is secret-free."

    hidden = []
    for reason, items in (("policy_suppression", policy_hidden), ("baseline", baseline_hidden)):
        for item in items:
            explained = explain_finding(item)
            explained["hidden_by"] = reason
            hidden.append(explained)
    return {
        "file": relative,
        "status": status,
        "bytes_scanned": len(raw),
        "inline_ignored_lines": inline_ignored_lines,
        "inline_ignore_reason_lines": inline_reason_lines,
        "inline_ignore_missing_reason_lines": inline_missing_reason_lines,
        "findings": [explain_finding(item) for item in visible],
        "suppressed_findings": hidden,
        "disclaimer": disclaimer,
    }
