"""Secret-free, non-destructive incident remediation planning."""

from __future__ import annotations

import re
import shutil
import subprocess  # nosec B404
from pathlib import Path
from typing import Any, Dict, List

from fvk.config import FVKConfigError, load_config
from fvk.scanner import scan_directory, scan_git_history

REMEDIATION_PLAN_SCHEMA = "fvk.remediation-plan.v1"
_FINDING_ID_RE = re.compile(r"^(?:[0-9a-f]{12}|[0-9a-f]{64})$", re.IGNORECASE)
_MAX_GIT_COMMITS = 20


class RemediationPlanError(ValueError):
    """Raised when a finding cannot be resolved into a safe plan."""


def _provider_category(rule_id: str, variable_name: str, evidence: Dict[str, Any]) -> str:
    prefix = evidence.get("provider_prefix")
    if isinstance(prefix, str):
        lowered = prefix.lower()
        for marker, provider in (
            ("ghp_", "GitHub"), ("github_pat_", "GitHub"), ("glpat-", "GitLab"),
            ("sk-proj-", "OpenAI"), ("xoxb-", "Slack"), ("npm_", "npm"),
        ):
            if lowered.startswith(marker):
                return provider
    lowered_name = variable_name.lower()
    if "aws" in lowered_name or rule_id == "FVK-001":
        return "AWS"
    if "github" in lowered_name:
        return "GitHub"
    if "gitlab" in lowered_name:
        return "GitLab"
    if "slack" in lowered_name:
        return "Slack"
    if "npm" in lowered_name:
        return "npm"
    if "openai" in lowered_name:
        return "OpenAI"
    return "unknown; verify the owning service before rotation"


def _classification(rule_id: str) -> str:
    return {
        "FVK-001": "cloud_access_key",
        "FVK-002": "private_key_material",
        "FVK-003": "hardcoded_credential_assignment",
        "FVK-004": "permissive_file_mode",
        "FVK-005": "network_exposure",
        "FVK-006": "authentication_bypass_marker",
        "FVK-JWT": "jwt_hygiene",
        "FVK-ENT": "high_entropy_candidate",
    }.get(rule_id, "unknown_finding")


def _actions(rule_id: str, provider: str) -> List[Dict[str, str]]:
    actions: List[Dict[str, str]] = [
        {
            "phase": "containment",
            "action": "Restrict access to the affected application, repository, artifact or deployment while preserving the original evidence.",
            "automation": "manual-only",
        },
        {
            "phase": "verification",
            "action": "Confirm whether the detected item is a live credential and identify its owning account, scope, environments and downstream consumers without copying its value into tickets or logs.",
            "automation": "manual-only",
        },
    ]
    if rule_id in {"FVK-001", "FVK-003", "FVK-ENT", "FVK-JWT"}:
        actions.append({
            "phase": "revocation-and-rotation",
            "action": "Use the owning provider's operator console or approved incident process to revoke/disable the exposed credential, then issue a least-privilege replacement through the approved secret manager. Provider category: {0}. FVK does not call provider APIs.".format(provider),
            "automation": "manual-only",
        })
    elif rule_id == "FVK-002":
        actions.append({
            "phase": "revocation-and-rotation",
            "action": "Identify every trust relationship that uses this private key; revoke or replace the corresponding certificate/key pair and update dependent services. Never assume deleting the file invalidates an already copied key.",
            "automation": "manual-only",
        })
    elif rule_id == "FVK-004":
        actions.append({
            "phase": "containment",
            "action": "Replace permissive filesystem mode with the narrowest owner/group permissions required by the service; inspect ownership, ACLs, parent directories and copies before closing the incident.",
            "automation": "manual-only",
        })
    elif rule_id == "FVK-005":
        actions.append({
            "phase": "containment",
            "action": "Restrict the exposed listener to an approved private interface and enforce network-level authentication and access controls; verify the service is no longer reachable from untrusted networks.",
            "automation": "manual-only",
        })
    elif rule_id == "FVK-006":
        actions.append({
            "phase": "containment",
            "action": "Disable the temporary authentication bypass through the normal reviewed change process and verify authentication is enforced on every relevant route.",
            "automation": "manual-only",
        })
    actions.extend([
        {
            "phase": "downstream-verification",
            "action": "Update dependent workloads and secret-manager references, restart or reload consumers as required, then verify authentication and expected permissions with non-secret health checks.",
            "automation": "manual-only",
        },
        {
            "phase": "history-cleanup",
            "action": "Only after revocation/rotation and forensic preservation, assess Git-history cleanup with repository owners. Coordinate every clone, fork, mirror and cache; history rewriting is not performed by FVK and does not replace credential revocation.",
            "automation": "manual-only",
        },
    ])
    return actions


def _git_exposure_context(root: Path, relative_path: str) -> Dict[str, Any]:
    git = shutil.which("git")
    if git is None:
        return {"status": "unavailable", "reason": "Git executable is not on PATH."}
    try:
        result = subprocess.run(
            [git, "-C", str(root), "log", "--all", "--follow", "--max-count={0}".format(_MAX_GIT_COMMITS), "--format=%H%x09%cs", "--", relative_path],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=5.0,
            check=False,
            text=True,
            encoding="utf-8",
            errors="replace",
        )  # nosec B603
    except (OSError, subprocess.TimeoutExpired):
        return {"status": "unavailable", "reason": "Bounded Git history lookup failed or timed out."}
    if result.returncode != 0:
        return {"status": "unavailable", "reason": "Target is not available in a readable Git history."}
    commits = []
    for line in result.stdout.splitlines()[:_MAX_GIT_COMMITS]:
        fields = line.split("\t", 1)
        if len(fields) == 2 and re.fullmatch(r"[0-9a-f]{40,64}", fields[0]):
            commits.append({"commit": fields[0], "date": fields[1]})
    return {"status": "available", "commits": commits, "commit_count": len(commits), "truncated": len(commits) == _MAX_GIT_COMMITS}


def build_remediation_plan(project_root: Path, finding_id: str, include_history: bool = False) -> Dict[str, Any]:
    """Resolve one current/history finding and return a secret-free manual plan."""
    root = Path(project_root).expanduser()
    if root.is_symlink() or not root.is_dir():
        raise RemediationPlanError("project root must be an existing non-symlink directory")
    root = root.resolve(strict=True)
    if not isinstance(finding_id, str) or not _FINDING_ID_RE.fullmatch(finding_id):
        raise RemediationPlanError("finding ID must be 12 lowercase/uppercase hex characters or a full 64-character fingerprint")
    if not isinstance(include_history, bool):
        raise RemediationPlanError("history selection must be a boolean")
    try:
        config = load_config(root)
        if include_history:
            findings = scan_git_history(root, float(config["scan"]["entropy_threshold"]), float(config["scan"]["ll_threshold"]))
        else:
            findings = scan_directory(
                root,
                entropy_threshold=float(config["scan"]["entropy_threshold"]),
                ll_threshold=float(config["scan"]["ll_threshold"]),
                workers=1,
                config=config,
            )
    except (FVKConfigError, OSError, RuntimeError, ValueError) as exc:
        raise RemediationPlanError("unable to resolve current findings safely ({0})".format(type(exc).__name__)) from exc

    needle = finding_id.lower()
    matches = [
        item for item in findings
        if str(item.get("fingerprint", "")).lower() == needle
        or str(item.get("finding_id", "")).lower() == needle
        or str(item.get("fingerprint", "")).lower().startswith(needle)
    ]
    if not matches:
        raise RemediationPlanError("no current finding matches this ID; rescan the project or use --history for Git-history findings")
    if len(matches) != 1:
        raise RemediationPlanError("finding ID is ambiguous; use the full 64-character fingerprint")

    finding = matches[0]
    rule_id = str(finding.get("rule_id", "UNKNOWN"))
    evidence_value: Any = finding.get("evidence")
    evidence: Dict[str, Any] = evidence_value if isinstance(evidence_value, dict) else {}
    variable_value: Any = finding.get("var_name")
    variable_name: str = variable_value if isinstance(variable_value, str) else "UNKNOWN"
    provider = _provider_category(rule_id, variable_name, evidence)
    is_history = str(finding.get("file", "")).startswith("git-history:") or finding.get("uri") == ".git"
    if is_history:
        location = {"kind": "git_history", "path": None, "line": finding.get("line")}
        history_context: Dict[str, Any] = {
            "status": "limited",
            "reason": "The existing history scanner reports a synthetic patch location and does not retain the original commit path or commit ID for each finding.",
            "next_step": "Use a separate forensic Git-history review to identify affected paths and commits; do not infer them from this finding.",
        }
    else:
        raw_uri = finding.get("uri")
        if not isinstance(raw_uri, str) or not raw_uri or Path(raw_uri).is_absolute() or ".." in Path(raw_uri).parts:
            raise RemediationPlanError("scanner returned an unsafe project-relative finding location")
        resolved = (root / raw_uri).resolve(strict=False)
        try:
            relative = resolved.relative_to(root).as_posix()
        except ValueError as exc:
            raise RemediationPlanError("finding location resolves outside the project root") from exc
        location = {"kind": "working_tree", "path": relative, "line": finding.get("line")}
        history_context = _git_exposure_context(root, relative)

    summary = {
        "finding_id": finding.get("finding_id"),
        "fingerprint": finding.get("fingerprint"),
        "rule_id": rule_id,
        "classification": _classification(rule_id),
        "detector_title": str(finding.get("name", "Security finding")),
        "confidence": evidence.get("confidence", "unknown"),
        "location": location,
        "provider_category": provider,
        "evidence": {
            "kind": evidence.get("kind", "unknown"),
            "confidence": evidence.get("confidence", "unknown"),
            "payload_length": evidence.get("payload_length"),
            "provider_prefix": evidence.get("provider_prefix"),
        },
    }
    return {
        "schema": REMEDIATION_PLAN_SCHEMA,
        "schema_version": 1,
        "status": "operator_action_required",
        "automated_actions_performed": [],
        "sensitive_value_included": False,
        "finding": summary,
        "source_exposure": history_context,
        "actions": _actions(rule_id, provider),
        "safety_notes": [
            "FVK does not determine whether the credential is active unless an authoritative provider verifier is separately integrated.",
            "FVK does not call cloud/provider APIs, revoke or rotate credentials, delete files, modify Git history or restart workloads.",
            "Preserve forensic evidence first; rotate/revoke before considering repository history cleanup.",
            "Do not paste credential values into issues, chat, shell history, reports or CI logs.",
        ],
    }


__all__ = ["REMEDIATION_PLAN_SCHEMA", "RemediationPlanError", "build_remediation_plan"]
