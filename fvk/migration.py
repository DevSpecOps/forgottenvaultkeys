"""Dry-run-first, non-executable migration plans for v1 Agent Guard profiles."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

from fvk.config import FVKConfigError, load_config_text, parse_toml_fallback, tomllib
from fvk.policy_store import PolicyStoreError, _absolute_path_without_symlinks, _read_regular_file

MIGRATION_PLAN_SCHEMA = "fvk.policy-migration-plan.v1"
MAX_SOURCE_BYTES = 1_000_000
_PATTERN_FIELDS = (
    ("allow_tools", "tools/call", "tool"),
    ("allow_resources", "resources/read", "resource"),
    ("allow_prompts", "prompts/get", "prompt"),
)
_DENY_FIELDS = ("deny_tools", "deny_resources", "deny_prompts")


class PolicyMigrationError(ValueError):
    """Raised when a source policy or migration-plan destination is unsafe."""


def _read_v1_source(source: Path) -> Tuple[Path, bytes, Dict[str, Any], Dict[str, Any]]:
    path = Path(source).expanduser()
    if path.name != ".fvk.toml":
        raise PolicyMigrationError("migration source must be named .fvk.toml")
    try:
        safe_path = _absolute_path_without_symlinks(path)
        raw_bytes = _read_regular_file(safe_path, MAX_SOURCE_BYTES)
    except (OSError, PolicyStoreError) as exc:
        raise PolicyMigrationError("cannot safely read v1 policy source ({0})".format(type(exc).__name__)) from exc
    try:
        source_text = raw_bytes.decode("utf-8")
        raw = tomllib.loads(source_text) if tomllib is not None else parse_toml_fallback(source_text)
        normalized = load_config_text(source_text, path.parent)
    except (UnicodeDecodeError, FVKConfigError, TypeError, ValueError) as exc:
        raise PolicyMigrationError("v1 source is not a valid supported .fvk.toml policy") from exc
    if not isinstance(raw, dict):
        raise PolicyMigrationError("v1 source root must be a TOML table")
    return path.resolve(strict=True), raw_bytes, raw, normalized


def _contains_glob(pattern: str) -> bool:
    return "*" in pattern or "?" in pattern


def _profile_plan(
    profile_name: str,
    effective: Mapping[str, Any],
    explicit: Mapping[str, Any],
    effective_mode: str,
) -> Dict[str, Any]:
    warnings: List[Dict[str, str]] = []
    implicit_fields: List[str] = []
    allow_patterns: Dict[str, List[str]] = {}
    deny_patterns: Dict[str, List[str]] = {}
    candidate_actions: List[Dict[str, str]] = []

    for field in ("agents", "allow_tools", "deny_tools", "allow_resources", "deny_resources", "allow_prompts", "deny_prompts"):
        values = list(effective.get(field, []))
        if field not in explicit:
            implicit_fields.append(field)
            warnings.append({
                "code": "implicit_v1_default",
                "severity": "high" if field in {"agents", "allow_tools", "allow_resources", "allow_prompts"} and "*" in values else "info",
                "field": field,
                "message": "The effective v1 value is inherited from FVK defaults, not written in the source file.",
            })
        if field.startswith("allow_"):
            allow_patterns[field] = values
        elif field.startswith("deny_"):
            deny_patterns[field] = values

        for pattern in values:
            if _contains_glob(pattern):
                warnings.append({
                    "code": "wildcard_pattern",
                    "severity": "high" if field.startswith("allow_") or field == "agents" else "info",
                    "field": field,
                    "pattern": pattern,
                    "message": "Wildcard patterns cannot be converted into exact v2 capability grants without operator review and an upstream catalogue.",
                })

    if effective_mode in {"warn", "audit"}:
        warnings.append({
            "code": "non_blocking_legacy_mode",
            "severity": "high",
            "field": "mode",
            "message": "Legacy warn/audit behavior is not equivalent to v2 capability denial and must not be used as an authorization grant.",
        })

    for field, method, kind in _PATTERN_FIELDS:
        for pattern in allow_patterns.get(field, []):
            if not _contains_glob(pattern):
                candidate_actions.append({
                    "kind": kind,
                    "method": method,
                    "target": pattern,
                    "source_field": field,
                    "status": "exact-target-review-required",
                })
            else:
                candidate_actions.append({
                    "kind": kind,
                    "method": method,
                    "target_pattern": pattern,
                    "source_field": field,
                    "status": "not-expandable-without-catalogue",
                })

    if not effective.get("allow_tools") and not effective.get("allow_resources") and not effective.get("allow_prompts"):
        warnings.append({
            "code": "no_legacy_allow_rules",
            "severity": "info",
            "field": "allow_*",
            "message": "This profile has no effective v1 allow patterns; the v2 draft must remain deny-by-default.",
        })

    return {
        "name": profile_name,
        "mode": effective_mode,
        "explicit_fields": sorted(explicit),
        "implicit_default_fields": sorted(implicit_fields),
        "effective_patterns": {
            "agents": list(effective.get("agents", [])),
            "allow": allow_patterns,
            "deny": deny_patterns,
        },
        "candidate_actions": candidate_actions,
        "warnings": warnings,
    }


def build_migration_plan(source: Path, accept_legacy_semantics: bool = False) -> Dict[str, Any]:
    """Build a review-only mapping; it never creates a deployable policy or lease."""
    if not isinstance(accept_legacy_semantics, bool):
        raise PolicyMigrationError("legacy-semantics acceptance must be a boolean")
    path, raw_bytes, raw, normalized = _read_v1_source(source)
    raw_guard = raw.get("agent_guard", {})
    if not isinstance(raw_guard, dict):
        raw_guard = {}
    raw_profiles = raw_guard.get("profiles", {})
    if not isinstance(raw_profiles, dict):
        raise PolicyMigrationError("v1 agent_guard.profiles must be a table")
    effective_profiles = normalized["agent_guard"]["profiles"]
    default_profile = normalized["agent_guard"]["default_profile"]
    global_mode = normalized["agent_guard"]["mode"]

    profiles: List[Dict[str, Any]] = []
    all_warnings: List[Dict[str, str]] = []
    candidate_count = 0
    wildcard_count = 0
    implicit_default_count = 0
    for name in sorted(effective_profiles):
        explicit = raw_profiles.get(name, {})
        if not isinstance(explicit, dict):
            raise PolicyMigrationError("v1 profile {0} is not a table".format(name))
        effective = effective_profiles[name]
        mode = effective.get("mode") or global_mode
        item = _profile_plan(name, effective, explicit, mode)
        profiles.append(item)
        all_warnings.extend({"profile": name, **warning} for warning in item["warnings"])
        candidate_count += len(item["candidate_actions"])
        wildcard_count += sum(
            1 for value in item["candidate_actions"] if value["status"] == "not-expandable-without-catalogue"
        )
        implicit_default_count += len(item["implicit_default_fields"])

    if not raw_guard:
        all_warnings.append({
            "profile": "default",
            "code": "implicit_agent_guard_section",
            "severity": "critical",
            "field": "agent_guard",
            "message": "The entire v1 agent_guard section is absent; FVK built-in wildcard defaults are active.",
        })

    if accept_legacy_semantics:
        compatibility_mode = "legacy-semantics-review-requested"
        compatibility_note = "The operator explicitly requested preservation of v1 decision semantics for review; this artifact is still non-executable and enables no runtime compatibility mode."
    else:
        compatibility_mode = "review-deny-default"
        compatibility_note = "No v1 allow behavior is approved for preservation; convert only after exact grants and constraints are reviewed."

    return {
        "schema": MIGRATION_PLAN_SCHEMA,
        "schema_version": 1,
        "status": "review_required",
        "executable": False,
        "source": {
            "file": path.name,
            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
            "format": "fvk.agent-guard.profiles.v1",
            "default_profile": default_profile,
            "profile_count": len(profiles),
        },
        "target": {
            "schema": "fvk.capability-lease.v1",
            "status": "not_generated",
            "reason": "A v1 glob profile does not contain the exact principal, task/session, server, OS identities, lifetime, budget, argument constraints or approval decision needed to issue a v2 lease.",
        },
        "compatibility": {
            "mode": compatibility_mode,
            "legacy_semantics_requested": accept_legacy_semantics,
            "runtime_compatibility_enabled": False,
            "deprecation": "Any separately implemented legacy runtime compatibility mode must be temporary, explicitly operator-enabled, visibly degraded and removed only through a documented major-version policy.",
            "note": compatibility_note,
        },
        "profiles": profiles,
        "required_operator_inputs": [
            "Select authenticated principal and OS identity boundaries; v1 agent globs are selectors, not authenticated identities.",
            "Select exact upstream server identity and transport/audience.",
            "Review each wildcard against a current operator-approved upstream catalogue; do not broaden to every discovered target.",
            "Define exact allowed argument keys, path/URI/value constraints and required approval per action.",
            "Set lease lifetime, use/rate budgets and revocation/delegation requirements.",
            "Validate the resulting grants with positive, negative and boundary fixtures before deployment.",
        ],
        "limitations": [
            "This plan is a migration review artifact, not a v2 policy bundle, capability lease or authorization decision.",
            "Exact v1 targets are candidates only; they still lack principal/server/task binding and argument constraints.",
            "A v1 glob cannot be safely expanded without an independently reviewed upstream catalogue.",
            "A v1 warn/audit inspection mode never becomes permission to execute a denied v2 action.",
            "No source configuration is edited, copied or deleted by this command.",
        ],
        "summary": {
            "profiles": len(profiles),
            "candidate_actions": candidate_count,
            "wildcard_candidates_not_expanded": wildcard_count,
            "implicit_default_fields": implicit_default_count,
            "warnings": len(all_warnings),
            "critical_warnings": sum(1 for item in all_warnings if item["severity"] == "critical"),
            "high_warnings": sum(1 for item in all_warnings if item["severity"] == "high"),
        },
        "warnings": all_warnings,
    }


def write_migration_plan(source: Path, destination: Path, accept_legacy_semantics: bool = False) -> Dict[str, Any]:
    """Write a new mode-0600 review artifact without replacing any existing path."""
    if not accept_legacy_semantics:
        raise PolicyMigrationError("writing a migration artifact requires --accept-legacy-semantics")
    source_path, _raw, _document, _normalized = _read_v1_source(source)
    target = Path(destination).expanduser()
    if target.name in {"", ".", ".."}:
        raise PolicyMigrationError("migration destination must name a new file")
    try:
        if target.exists() or target.is_symlink():
            raise PolicyMigrationError("migration destination already exists or is a symlink; refusing overwrite")
        parent = _absolute_path_without_symlinks(target.parent, require_exists=True)
        if not parent.is_dir():
            raise PolicyMigrationError("migration destination parent must be an existing directory")
        target = parent / target.name
        if target == source_path:
            raise PolicyMigrationError("migration destination must not replace the source .fvk.toml")
    except OSError as exc:
        raise PolicyMigrationError("cannot resolve migration destination ({0})".format(type(exc).__name__)) from exc

    plan = build_migration_plan(source_path, accept_legacy_semantics=True)
    rendered = (json.dumps(plan, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor: Optional[int] = None
    created_identity: Optional[Tuple[int, int]] = None
    try:
        descriptor = os.open(str(target), flags, 0o600)
        opened = os.fstat(descriptor)
        created_identity = (opened.st_dev, opened.st_ino)
        with os.fdopen(descriptor, "wb") as stream:
            descriptor = None
            stream.write(rendered)
            stream.flush()
            os.fsync(stream.fileno())
    except OSError as exc:
        if descriptor is not None:
            os.close(descriptor)
        # Never remove a pre-existing destination when O_EXCL itself fails.
        # Cleanup is limited to the exact inode successfully created above.
        if created_identity is not None:
            try:
                current = target.lstat()
                if (current.st_dev, current.st_ino) == created_identity:
                    target.unlink()
            except OSError:
                pass
        raise PolicyMigrationError("cannot create migration review artifact ({0})".format(type(exc).__name__)) from exc
    return {"path": str(target), "bytes": len(rendered), "sha256": hashlib.sha256(rendered).hexdigest(), "plan": plan}


__all__ = ["MIGRATION_PLAN_SCHEMA", "PolicyMigrationError", "build_migration_plan", "write_migration_plan"]
