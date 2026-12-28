"""Deterministic, dependency-free operator tooling for v1 policy profiles."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

from fvk.config import FVKConfigError, load_config
from fvk.policy_engine import PolicyEngineError, PolicyEvaluation, ProfilePolicyEngine

POLICY_PROFILE_SCHEMA = "fvk.agent-guard.profiles.v1"
POLICY_TEST_SUITE_SCHEMA = "fvk.policy-tests.v1"
POLICY_VALIDATION_REPORT_SCHEMA = "fvk.policy-validation-report.v1"
POLICY_TEST_REPORT_SCHEMA = "fvk.policy-test-report.v1"
POLICY_EXPLANATION_SCHEMA = "fvk.policy-explanation.v1"
POLICY_TOOL_ERROR_SCHEMA = "fvk.policy-tool-error.v1"
MAX_POLICY_TEST_FILE_BYTES = 1_000_000
MAX_POLICY_TEST_CASES = 1_000
_TEST_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_PROFILE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_EXPECTED_REASONS = {
    "agent": {
        "allow": {"agent_profile_match"},
        "deny": {"agent_not_in_profile"},
    },
    "tool": {
        "allow": {"profile_allow"},
        "deny": {"profile_denylist", "profile_not_allowlisted"},
    },
    "resource": {
        "allow": {"profile_allow"},
        "deny": {"profile_denylist", "profile_not_allowlisted"},
    },
    "prompt": {
        "allow": {"profile_allow"},
        "deny": {"profile_denylist", "profile_not_allowlisted"},
    },
}


class PolicyToolingError(ValueError):
    """Raised when policy tooling input is invalid or cannot be evaluated safely."""


def _load_project_policy(project_root: Path) -> Tuple[Dict[str, Any], str]:
    root = Path(project_root).resolve()
    if not root.is_dir():
        raise PolicyToolingError("policy project root must be an existing directory")
    config_path = root / ".fvk.toml"
    try:
        config = load_config(root)
    except (FVKConfigError, OSError, ValueError) as exc:
        detail = str(exc).replace(str(root), "<project>")
        raise PolicyToolingError("invalid .fvk.toml policy configuration: {0}".format(detail)) from exc
    source = ".fvk.toml" if config_path.is_file() else "built-in defaults"
    profiles = config.get("agent_guard", {}).get("profiles", {})
    if not isinstance(profiles, dict) or not profiles:
        raise PolicyToolingError("policy configuration contains no profiles")
    try:
        for profile in profiles.values():
            ProfilePolicyEngine(profile)
    except PolicyEngineError as exc:
        raise PolicyToolingError("policy profile cannot be evaluated: {0}".format(exc)) from exc
    return config, source


def _profile_summary(name: str, profile: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "name": name,
        "pattern_counts": {
            "agents": len(profile["agents"]),
            "allow_tools": len(profile["allow_tools"]),
            "deny_tools": len(profile["deny_tools"]),
            "allow_resources": len(profile["allow_resources"]),
            "deny_resources": len(profile["deny_resources"]),
            "allow_prompts": len(profile["allow_prompts"]),
            "deny_prompts": len(profile["deny_prompts"]),
        },
        "mode": profile.get("mode"),
        "stage_modes": {
            field: profile.get(field)
            for field in ("tool_arguments_mode", "tool_result_mode", "mcp_request_mode", "mcp_response_mode")
        },
        "max_payload_bytes": profile["max_payload_bytes"],
    }


def validate_policy(project_root: Path, profile_name: Optional[str] = None) -> Dict[str, Any]:
    """Validate the existing `.fvk.toml` and every profile against the v1 engine."""
    config, source = _load_project_policy(project_root)
    agent_guard = config["agent_guard"]
    profiles = agent_guard["profiles"]
    selected_names = sorted(profiles)
    if profile_name is not None:
        if not isinstance(profile_name, str) or profile_name not in profiles:
            raise PolicyToolingError("unknown policy profile: {0}".format(profile_name))
        selected_names = [profile_name]

    summaries = [_profile_summary(name, profiles[name]) for name in selected_names]
    normalized_policy = {
        "schema": POLICY_PROFILE_SCHEMA,
        "schema_version": 1,
        "default_profile": agent_guard["default_profile"],
        "profiles": {
            name: {
                field: profiles[name].get(field)
                for field in (
                    "agents", "allow_tools", "deny_tools", "allow_resources", "deny_resources",
                    "allow_prompts", "deny_prompts", "mode", "tool_arguments_mode",
                    "tool_result_mode", "mcp_request_mode", "mcp_response_mode", "max_payload_bytes",
                )
            }
            for name in sorted(profiles)
        },
    }
    warnings: List[Dict[str, str]] = []
    global_mode = agent_guard["mode"]
    for name in selected_names:
        profile = profiles[name]
        effective_mode = profile.get("mode") or global_mode
        if effective_mode in {"warn", "audit"}:
            warnings.append({"profile": name, "field": "mode", "mode": effective_mode})
        for field in ("tool_arguments_mode", "tool_result_mode", "mcp_request_mode", "mcp_response_mode"):
            explicit_mode = profile.get(field)
            if explicit_mode in {"warn", "audit"} and explicit_mode != effective_mode:
                warnings.append({"profile": name, "field": field, "mode": explicit_mode})

    return {
        "schema": POLICY_VALIDATION_REPORT_SCHEMA,
        "valid": True,
        "policy_schema": POLICY_PROFILE_SCHEMA,
        "source": source,
        "default_profile": agent_guard["default_profile"],
        "profile_count": len(profiles),
        "validated_profile_count": len(summaries),
        "profiles": summaries,
        "policy": normalized_policy,
        "warnings": warnings,
    }


def _reject_duplicate_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise PolicyToolingError("policy test suite contains a duplicate JSON object key")
        result[key] = value
    return result


def _reject_nonfinite(value: str) -> None:
    raise PolicyToolingError("policy test suite contains a non-finite JSON number")


def _read_test_suite(path: Path) -> List[Dict[str, Any]]:
    suite_path = Path(path).expanduser()
    try:
        if suite_path.is_symlink() or not suite_path.is_file():
            raise PolicyToolingError("policy test suite must be a regular, non-symlink file")
        with suite_path.open("rb") as stream:
            raw_bytes = stream.read(MAX_POLICY_TEST_FILE_BYTES + 1)
        if len(raw_bytes) > MAX_POLICY_TEST_FILE_BYTES:
            raise PolicyToolingError("policy test suite exceeds the 1 MiB size limit")
        raw = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PolicyToolingError("policy test suite must be valid UTF-8 JSON") from exc
    except OSError as exc:
        raise PolicyToolingError("cannot read policy test suite ({0})".format(type(exc).__name__)) from exc

    try:
        document = json.loads(
            raw,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_nonfinite,
        )
    except PolicyToolingError:
        raise
    except json.JSONDecodeError as exc:
        raise PolicyToolingError(
            "invalid policy test suite JSON at line {0}, column {1}".format(exc.lineno, exc.colno)
        ) from exc

    if not isinstance(document, dict) or set(document) != {"schema", "schema_version", "tests"}:
        raise PolicyToolingError("policy test suite must contain exactly schema, schema_version and tests")
    if document.get("schema") != POLICY_TEST_SUITE_SCHEMA or type(document.get("schema_version")) is not int or document.get("schema_version") != 1:
        raise PolicyToolingError("unsupported policy test suite schema; expected {0}".format(POLICY_TEST_SUITE_SCHEMA))
    cases = document.get("tests")
    if not isinstance(cases, list) or not 1 <= len(cases) <= MAX_POLICY_TEST_CASES:
        raise PolicyToolingError("policy test suite must contain between 1 and 1000 test cases")

    seen_ids = set()
    validated: List[Dict[str, Any]] = []
    for index, case in enumerate(cases, start=1):
        label = "test case {0}".format(index)
        if not isinstance(case, dict) or set(case) != {"id", "profile", "kind", "target", "expect"}:
            raise PolicyToolingError("{0} must contain exactly id, profile, kind, target and expect".format(label))
        case_id = case.get("id")
        profile_name = case.get("profile")
        kind = case.get("kind")
        target = case.get("target")
        if not isinstance(case_id, str) or not _TEST_ID_RE.fullmatch(case_id):
            raise PolicyToolingError("{0} has an invalid id".format(label))
        if case_id in seen_ids:
            raise PolicyToolingError("policy test suite contains duplicate test id: {0}".format(case_id))
        seen_ids.add(case_id)
        if not isinstance(profile_name, str) or not _PROFILE_NAME_RE.fullmatch(profile_name):
            raise PolicyToolingError("{0} has an invalid profile name".format(label))
        if not isinstance(kind, str) or kind not in _EXPECTED_REASONS:
            raise PolicyToolingError("{0} kind must be agent, tool, resource or prompt".format(label))
        try:
            _validate_target_identifier(kind, target)
        except PolicyToolingError as exc:
            raise PolicyToolingError("{0} has an invalid target identifier".format(label)) from exc
        expected = case.get("expect")
        if not isinstance(expected, dict) or set(expected) != {"decision", "reason", "matched_pattern"}:
            raise PolicyToolingError("{0} expect must contain exactly decision, reason and matched_pattern".format(label))
        decision = expected.get("decision")
        reason = expected.get("reason")
        matched_pattern = expected.get("matched_pattern")
        if not isinstance(decision, str) or decision not in {"allow", "deny"}:
            raise PolicyToolingError("{0} expected decision must be allow or deny".format(label))
        if not isinstance(reason, str) or reason not in _EXPECTED_REASONS[kind][decision]:
            raise PolicyToolingError("{0} expected reason is inconsistent with its kind/decision".format(label))
        if matched_pattern is not None and (not isinstance(matched_pattern, str) or not matched_pattern):
            raise PolicyToolingError("{0} matched_pattern must be a non-empty string or null".format(label))
        if reason in {"agent_not_in_profile", "profile_not_allowlisted"} and matched_pattern is not None:
            raise PolicyToolingError("{0} must expect matched_pattern=null for an unmatched deny".format(label))
        if reason in {"agent_profile_match", "profile_allow", "profile_denylist"} and matched_pattern is None:
            raise PolicyToolingError("{0} must expect a matched_pattern for a matched rule".format(label))
        validated.append(
            {
                "id": case_id,
                "profile": profile_name,
                "kind": kind,
                "target": target,
                "expect": {
                    "decision": decision,
                    "reason": reason,
                    "matched_pattern": matched_pattern,
                },
            }
        )
    return validated


def _evaluation_document(evaluation: PolicyEvaluation) -> Dict[str, Any]:
    return {
        "decision": evaluation.decision,
        "reason": evaluation.reason,
        "matched_pattern": evaluation.matched_pattern,
    }


def test_policy(project_root: Path, test_suite_path: Path) -> Dict[str, Any]:
    """Run a bounded versioned test suite against configured v1 profiles."""
    config, source = _load_project_policy(project_root)
    cases = _read_test_suite(test_suite_path)
    profiles = config["agent_guard"]["profiles"]
    engines: Dict[str, ProfilePolicyEngine] = {}
    for case in cases:
        if case["profile"] not in profiles:
            raise PolicyToolingError(
                "policy test {0} references an unknown profile: {1}".format(case["id"], case["profile"])
            )
        if case["profile"] not in engines:
            engines[case["profile"]] = ProfilePolicyEngine(profiles[case["profile"]])

    results: List[Dict[str, Any]] = []
    passed = 0
    for case in cases:
        engine = engines[case["profile"]]
        if case["kind"] == "agent":
            actual = _evaluation_document(engine.evaluate_agent(case["target"]))
        else:
            actual = _evaluation_document(engine.evaluate_target(case["kind"], case["target"]))
        success = actual == case["expect"]
        if success:
            passed += 1
        results.append(
            {
                "id": case["id"],
                "profile": case["profile"],
                "kind": case["kind"],
                "status": "passed" if success else "failed",
                "expected": case["expect"],
                "actual": actual,
            }
        )

    failed = len(results) - passed
    return {
        "schema": POLICY_TEST_REPORT_SCHEMA,
        "valid": failed == 0,
        "policy_test_schema": POLICY_TEST_SUITE_SCHEMA,
        "source": source,
        "suite": "provided",
        "total": len(results),
        "passed": passed,
        "failed": failed,
        "results": results,
    }


def _validate_target_identifier(kind: str, target: Any) -> None:
    maximum = {"agent": 64, "tool": 128, "resource": 8192, "prompt": 256}[kind]
    if (
        not isinstance(target, str)
        or not target
        or len(target) > maximum
        or any(ord(char) < 32 or ord(char) == 127 for char in target)
    ):
        raise PolicyToolingError("invalid {0} target identifier".format(kind))
    try:
        target.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise PolicyToolingError("{0} target identifier is not valid Unicode".format(kind)) from exc


def explain_policy(
    project_root: Path,
    profile_name: Optional[str],
    kind: str,
    target: str,
    agent_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Explain one v1 profile decision and optionally include agent-profile selection."""
    if not isinstance(kind, str) or kind not in _EXPECTED_REASONS:
        raise PolicyToolingError("policy target kind must be agent, tool, resource or prompt")
    _validate_target_identifier(kind, target)
    config, source = _load_project_policy(project_root)
    agent_guard = config["agent_guard"]
    selected_name = profile_name if profile_name is not None else agent_guard["default_profile"]
    profiles = agent_guard["profiles"]
    if not isinstance(selected_name, str) or selected_name not in profiles:
        raise PolicyToolingError("unknown policy profile: {0}".format(selected_name))
    engine = ProfilePolicyEngine(profiles[selected_name])
    try:
        if kind == "agent":
            evaluation = engine.evaluate_agent(target)
        else:
            evaluation = engine.evaluate_target(kind, target)
        agent_evaluation = engine.evaluate_agent(agent_id) if agent_id is not None else None
    except PolicyEngineError as exc:
        raise PolicyToolingError("cannot evaluate policy target: {0}".format(exc)) from exc

    effective = evaluation
    if agent_evaluation is not None and not agent_evaluation.allowed:
        effective = agent_evaluation
    return {
        "schema": POLICY_EXPLANATION_SCHEMA,
        "source": source,
        "profile": selected_name,
        "default_profile": selected_name == agent_guard["default_profile"],
        "kind": kind,
        "target": target,
        "agent_context": _evaluation_document(agent_evaluation) if agent_evaluation is not None else None,
        "target_evaluation": _evaluation_document(evaluation),
        "decision": effective.decision,
        "reason": effective.reason,
        "matched_pattern": effective.matched_pattern,
        "note": "agent_id is a v1 profile-selection label, not authentication of a process or principal",
    }


def policy_error_report(error: BaseException) -> Dict[str, Any]:
    """Build a stable JSON error envelope without exposing traceback or input bytes."""
    return {
        "schema": POLICY_TOOL_ERROR_SCHEMA,
        "valid": False,
        "error": {
            "type": type(error).__name__,
            "message": str(error),
        },
    }


def render_policy_json(report: Mapping[str, Any]) -> str:
    """Serialize policy reports deterministically for CI and operator tooling."""
    return json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False) + "\n"
