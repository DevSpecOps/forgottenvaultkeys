"""Dependency-free project configuration and first-run setup for FVK."""

from __future__ import annotations

import json
import math
import re
from datetime import date
from pathlib import Path
from typing import Any, Dict, List, Tuple

try:  # Python 3.11+
    import tomllib  # type: ignore[import-not-found]
except ImportError:  # Python 3.9-3.10
    tomllib = None  # type: ignore[assignment]


class FVKConfigError(ValueError):
    """Raised when `.fvk.toml` is malformed or contains unsupported settings."""


DEFAULT_CONFIG: Dict[str, Any] = {
    "scan": {
        "entropy_threshold": 4.6,
        "normalized_entropy_threshold": 0.72,
        "ll_threshold": -4.45,
        "workers": 0,
        "parallel_threshold": 128,
        "max_file_size": 2_000_000,
        "exclude_dirs": [],
        "exclude_files": [".fvk-baseline.json"],
    },
    "baseline": {"path": ".fvk-baseline.json"},
    "suppressions": [],
    "agent_guard": {
        "mode": "block",
        "max_payload_bytes": 1_000_000,
        "policy_archive_dir": None,
        "default_profile": "default",
        "profiles": {
            "default": {
                "agents": ["*"],
                "allow_tools": ["*"],
                "deny_tools": [],
                "allow_resources": ["*"],
                "deny_resources": [],
                "allow_prompts": ["*"],
                "deny_prompts": [],
                "mode": None,
                "tool_arguments_mode": None,
                "tool_result_mode": None,
                "mcp_request_mode": None,
                "mcp_response_mode": None,
                "max_payload_bytes": None,
            }
        },
    },
}

_CONFIG_KEYS = {
    "scan": {
        "entropy_threshold",
        "normalized_entropy_threshold",
        "ll_threshold",
        "workers",
        "parallel_threshold",
        "max_file_size",
        "exclude_dirs",
        "exclude_files",
    },
    "baseline": {"path"},
    "agent_guard": {"mode", "max_payload_bytes", "policy_archive_dir", "default_profile", "profiles"},
}


def _strip_comment(line: str) -> str:
    """Remove a TOML comment while preserving `#` inside quoted strings."""
    quote = ""
    escaped = False
    for index, char in enumerate(line):
        if escaped:
            escaped = False
            continue
        if char == "\\" and quote == '"':
            escaped = True
            continue
        if char in ("'", '"'):
            if not quote:
                quote = char
            elif quote == char:
                quote = ""
        elif char == "#" and not quote:
            return line[:index]
    return line


def _split_array_items(value: str) -> List[str]:
    body = value[1:-1].strip()
    if not body:
        return []
    items: List[str] = []
    start = 0
    quote = ""
    escaped = False
    depth = 0
    for index, char in enumerate(body):
        if escaped:
            escaped = False
            continue
        if char == "\\" and quote == '"':
            escaped = True
            continue
        if char in ("'", '"'):
            if not quote:
                quote = char
            elif quote == char:
                quote = ""
        elif not quote:
            if char == "[":
                depth += 1
            elif char == "]":
                depth -= 1
            elif char == "," and depth == 0:
                items.append(body[start:index].strip())
                start = index + 1
    tail = body[start:].strip()
    if tail:
        items.append(tail)
    return items


def _parse_toml_scalar(raw: str) -> Any:
    raw = raw.strip()
    if not raw:
        raise FVKConfigError("Missing TOML value")
    if raw.startswith('"'):
        try:
            value = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise FVKConfigError("Invalid TOML basic string: {0}".format(exc)) from exc
        if not isinstance(value, str):
            raise FVKConfigError("Expected a TOML string")
        return value
    if raw.startswith("'"):
        if len(raw) < 2 or not raw.endswith("'"):
            raise FVKConfigError("Invalid TOML literal string")
        return raw[1:-1]
    if raw.startswith("["):
        if not raw.endswith("]"):
            raise FVKConfigError("Unclosed TOML array")
        return [_parse_toml_scalar(item) for item in _split_array_items(raw)]
    if raw == "true":
        return True
    if raw == "false":
        return False
    if re.fullmatch(r"[+-]?(?:0|[1-9][0-9]*)", raw):
        return int(raw)
    if re.fullmatch(r"[+-]?(?:[0-9]+\.[0-9]*|[0-9]*\.[0-9]+)(?:[eE][+-]?[0-9]+)?", raw):
        return float(raw)
    raise FVKConfigError("Unsupported TOML value: {0}".format(raw))


def parse_toml_fallback(text: str) -> Dict[str, Any]:
    """Parse the documented `.fvk.toml` subset, including suppression array tables."""
    result: Dict[str, Any] = {}
    section: Tuple[str, ...] = ()
    array_table: Any = None
    seen_tables = set()
    for number, original in enumerate(text.splitlines(), start=1):
        line = _strip_comment(original).strip()
        if not line:
            continue
        if line.startswith("[["):
            if not line.endswith("]]") or line.startswith("[[["):
                raise FVKConfigError("Invalid array-table declaration at line {0}".format(number))
            table_name = line[2:-2].strip()
            if table_name != "suppressions":
                raise FVKConfigError("Unsupported array table at line {0}: {1}".format(number, table_name))
            entries = result.setdefault("suppressions", [])
            if not isinstance(entries, list):
                raise FVKConfigError("Array table conflicts with value at line {0}".format(number))
            array_table = {}
            entries.append(array_table)
            section = ()
            continue
        if line.startswith("["):
            array_table = None
            if not line.endswith("]"):
                raise FVKConfigError("Invalid table declaration at line {0}".format(number))
            section = tuple(part.strip() for part in line[1:-1].split("."))
            if section in seen_tables:
                raise FVKConfigError("Duplicate table at line {0}".format(number))
            seen_tables.add(section)
            if not section or any(not re.fullmatch(r"[A-Za-z0-9_-]+", p) for p in section):
                raise FVKConfigError("Invalid table name at line {0}".format(number))
            target = result
            for part in section:
                current = target.setdefault(part, {})
                if not isinstance(current, dict):
                    raise FVKConfigError("Table conflicts with value at line {0}".format(number))
                target = current
            continue
        if "=" not in line:
            raise FVKConfigError("Expected key=value at line {0}".format(number))
        key, raw_value = line.split("=", 1)
        key = key.strip()
        if not re.fullmatch(r"[A-Za-z0-9_-]+", key):
            raise FVKConfigError("Invalid key at line {0}".format(number))
        target = array_table if array_table is not None else result
        for part in section:
            target = target.setdefault(part, {})
        if key in target:
            raise FVKConfigError("Duplicate key '{0}' at line {1}".format(key, number))
        target[key] = _parse_toml_scalar(raw_value)
    return result


def _validate_config(raw: Dict[str, Any]) -> Dict[str, Any]:
    config = json.loads(json.dumps(DEFAULT_CONFIG))
    raw_suppressions = raw.get("suppressions", [])
    if not isinstance(raw_suppressions, list):
        raise FVKConfigError("suppressions must be an array of tables")
    validated_suppressions = []
    seen_fingerprints = set()
    suppression_keys = ("fingerprint", "reason", "owner", "expires")
    required_suppression_keys = set(suppression_keys)
    for index, item in enumerate(raw_suppressions, start=1):
        if not isinstance(item, dict) or set(item) != required_suppression_keys:
            raise FVKConfigError(
                "suppressions entry {0} must contain exactly fingerprint, reason, owner and expires".format(index)
            )
        fingerprint = item["fingerprint"]
        if not isinstance(fingerprint, str) or not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
            raise FVKConfigError("suppressions entry {0} fingerprint must be a lowercase SHA-256 hex digest".format(index))
        if fingerprint in seen_fingerprints:
            raise FVKConfigError("Duplicate suppression fingerprint: {0}".format(fingerprint[:12]))
        seen_fingerprints.add(fingerprint)
        for key in ("reason", "owner", "expires"):
            if not isinstance(item[key], str) or not item[key].strip():
                raise FVKConfigError("suppressions entry {0} {1} must be a non-empty string".format(index, key))
        try:
            expiry = date.fromisoformat(item["expires"])
        except ValueError as exc:
            raise FVKConfigError("suppressions entry {0} expires must use YYYY-MM-DD".format(index)) from exc
        if expiry.isoformat() != item["expires"]:
            raise FVKConfigError("suppressions entry {0} expires must use YYYY-MM-DD".format(index))
        validated_suppressions.append({key: item[key].strip() for key in suppression_keys})
    config["suppressions"] = validated_suppressions

    for section, values in raw.items():
        if section == "suppressions":
            continue
        if section not in _CONFIG_KEYS or not isinstance(values, dict):
            raise FVKConfigError("Unsupported configuration section: {0}".format(section))
        for key, value in values.items():
            if key not in _CONFIG_KEYS[section]:
                raise FVKConfigError("Unknown configuration key: {0}.{1}".format(section, key))
            if section == "agent_guard" and key == "profiles":
                if not isinstance(value, dict):
                    raise FVKConfigError("agent_guard.profiles must be a table of named profiles")
                merged_profiles = {}
                profile_defaults = {
                    "agents": ["*"],
                    "allow_tools": ["*"],
                    "deny_tools": [],
                    "allow_resources": ["*"],
                    "deny_resources": [],
                    "allow_prompts": ["*"],
                    "deny_prompts": [],
                    "mode": None,
                    "tool_arguments_mode": None,
                    "tool_result_mode": None,
                    "mcp_request_mode": None,
                    "mcp_response_mode": None,
                    "max_payload_bytes": None,
                }
                for profile_name, profile_values in value.items():
                    if not isinstance(profile_name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", profile_name):
                        raise FVKConfigError("Invalid agent_guard profile name")
                    if not isinstance(profile_values, dict):
                        raise FVKConfigError("agent_guard.profiles.{0} must be a table".format(profile_name))
                    merged = dict(profile_defaults)
                    merged.update(profile_values)
                    merged_profiles[profile_name] = merged
                config[section][key] = merged_profiles
            else:
                config[section][key] = value

    scan = config["scan"]
    for key in ("entropy_threshold", "normalized_entropy_threshold", "ll_threshold"):
        if isinstance(scan[key], bool) or not isinstance(scan[key], (int, float)):
            raise FVKConfigError("scan.{0} must be a number".format(key))
        if not math.isfinite(float(scan[key])):
            raise FVKConfigError("scan.{0} must be finite".format(key))
    if not 0.0 <= float(scan["normalized_entropy_threshold"]) <= 1.0:
        raise FVKConfigError("scan.normalized_entropy_threshold must be between 0 and 1")
    if float(scan["entropy_threshold"]) < 0.0:
        raise FVKConfigError("scan.entropy_threshold must not be negative")
    if isinstance(scan["workers"], bool) or not isinstance(scan["workers"], int) or scan["workers"] < 0:
        raise FVKConfigError("scan.workers must be a non-negative integer")
    for key in ("parallel_threshold", "max_file_size"):
        if isinstance(scan[key], bool) or not isinstance(scan[key], int) or scan[key] < 1:
            raise FVKConfigError("scan.{0} must be a positive integer".format(key))
    for key in ("exclude_dirs", "exclude_files"):
        if not isinstance(scan[key], list) or not all(isinstance(item, str) for item in scan[key]):
            raise FVKConfigError("scan.{0} must be an array of strings".format(key))
    baseline_path = config["baseline"]["path"]
    if not isinstance(baseline_path, str) or not baseline_path.strip():
        raise FVKConfigError("baseline.path must be a non-empty string")

    agent_guard = config["agent_guard"]
    if not isinstance(agent_guard["mode"], str) or agent_guard["mode"] not in {"block", "warn", "audit"}:
        raise FVKConfigError("agent_guard.mode must be one of: block, warn, audit")
    payload_limit = agent_guard["max_payload_bytes"]
    if isinstance(payload_limit, bool) or not isinstance(payload_limit, int) or not 1 <= payload_limit <= 10_000_000:
        raise FVKConfigError("agent_guard.max_payload_bytes must be an integer between 1 and 10000000")

    archive_dir = agent_guard.get("policy_archive_dir")
    if archive_dir is not None:
        if not isinstance(archive_dir, str) or not archive_dir.strip() or not Path(archive_dir).expanduser().is_absolute():
            raise FVKConfigError("agent_guard.policy_archive_dir must be an absolute path to an existing external directory")
        agent_guard["policy_archive_dir"] = archive_dir.strip()

    default_profile = agent_guard.get("default_profile", "default")
    if not isinstance(default_profile, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", default_profile):
        raise FVKConfigError("agent_guard.default_profile must be a valid profile name")
    profiles = agent_guard.get("profiles", {})
    if not isinstance(profiles, dict) or not 1 <= len(profiles) <= 64:
        raise FVKConfigError("agent_guard.profiles must contain between 1 and 64 profiles")
    pattern_re = re.compile(r"^[A-Za-z0-9_*?.:/@+-]{1,128}$")
    mcp_target_pattern_re = re.compile(r"^[A-Za-z0-9_*?.:/@+%#=&;,_~{}-]{1,512}$")
    for profile_name, profile in profiles.items():
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", profile_name):
            raise FVKConfigError("Invalid agent_guard profile name")
        if not isinstance(profile, dict):
            raise FVKConfigError("agent_guard.profiles.{0} must be a table".format(profile_name))
        allowed_profile_keys = {
            "agents", "allow_tools", "deny_tools", "allow_resources", "deny_resources",
            "allow_prompts", "deny_prompts", "mode",
            "tool_arguments_mode", "tool_result_mode", "mcp_request_mode", "mcp_response_mode",
            "max_payload_bytes",
        }
        unknown_profile_keys = set(profile) - allowed_profile_keys
        if unknown_profile_keys:
            raise FVKConfigError(
                "Unknown agent_guard.profiles.{0} key: {1}".format(profile_name, sorted(unknown_profile_keys)[0])
            )
        for field in ("agents", "allow_tools", "deny_tools"):
            patterns = profile.get(field)
            if not isinstance(patterns, list) or not all(
                isinstance(item, str) and pattern_re.fullmatch(item) for item in patterns
            ):
                raise FVKConfigError(
                    "agent_guard.profiles.{0}.{1} must be an array of non-empty ASCII patterns".format(profile_name, field)
                )
            if len(patterns) != len(set(patterns)):
                raise FVKConfigError("agent_guard.profiles.{0}.{1} contains duplicates".format(profile_name, field))
        for field in ("allow_resources", "deny_resources", "allow_prompts", "deny_prompts"):
            patterns = profile.get(field)
            if not isinstance(patterns, list) or not all(
                isinstance(item, str) and mcp_target_pattern_re.fullmatch(item) for item in patterns
            ):
                raise FVKConfigError(
                    "agent_guard.profiles.{0}.{1} must be an array of non-empty ASCII MCP target patterns".format(
                        profile_name, field
                    )
                )
            if len(patterns) != len(set(patterns)):
                raise FVKConfigError("agent_guard.profiles.{0}.{1} contains duplicates".format(profile_name, field))
        if not profile["agents"]:
            raise FVKConfigError("agent_guard.profiles.{0}.agents must not be empty".format(profile_name))
        for field in ("mode", "tool_arguments_mode", "tool_result_mode", "mcp_request_mode", "mcp_response_mode"):
            mode = profile.get(field)
            if mode is not None and (not isinstance(mode, str) or mode not in {"block", "warn", "audit"}):
                raise FVKConfigError(
                    "agent_guard.profiles.{0}.{1} must be block, warn, audit or omitted".format(profile_name, field)
                )
        profile_limit = profile.get("max_payload_bytes")
        if profile_limit is None:
            profile_limit = payload_limit
        if (
            isinstance(profile_limit, bool)
            or not isinstance(profile_limit, int)
            or not 1 <= profile_limit <= payload_limit
        ):
            raise FVKConfigError(
                "agent_guard.profiles.{0}.max_payload_bytes must be between 1 and agent_guard.max_payload_bytes".format(profile_name)
            )
        profile["max_payload_bytes"] = profile_limit
    if default_profile not in profiles:
        raise FVKConfigError("agent_guard.default_profile references an unknown profile: {0}".format(default_profile))
    agent_guard["default_profile"] = default_profile
    return config


def load_config_text(
    text: str,
    project_root: Path,
    require_explicit_agent_policy: bool = False,
) -> Dict[str, Any]:
    """Parse and validate a configuration document against its deployment root.

    Strict policy stores can require an explicit agent-guard profile and explicit
    allow-lists so legacy wildcard defaults are never inherited invisibly.
    """
    if not isinstance(text, str):
        raise FVKConfigError("Configuration content must be UTF-8 text")
    try:
        raw = tomllib.loads(text) if tomllib is not None else parse_toml_fallback(text)
    except (TypeError, ValueError) as exc:
        raise FVKConfigError("Cannot parse policy configuration: {0}".format(exc)) from exc
    if not isinstance(raw, dict):
        raise FVKConfigError("The configuration root must be a TOML table")
    if require_explicit_agent_policy:
        raw_guard = raw.get("agent_guard")
        if not isinstance(raw_guard, dict):
            raise FVKConfigError("Trusted policy must explicitly declare an [agent_guard] table")
        required_guard_keys = {"mode", "default_profile", "profiles"}
        missing_guard_keys = sorted(required_guard_keys - set(raw_guard))
        if missing_guard_keys:
            raise FVKConfigError(
                "Trusted [agent_guard] must explicitly declare: {0}".format(", ".join(missing_guard_keys))
            )
        raw_profiles = raw_guard.get("profiles")
        if not isinstance(raw_profiles, dict) or not raw_profiles:
            raise FVKConfigError("Trusted policy must explicitly declare at least one agent profile")
        required_profile_keys = {"agents", "allow_tools", "allow_resources", "allow_prompts"}
        for profile_name, profile_values in raw_profiles.items():
            if not isinstance(profile_values, dict):
                continue  # The regular validator returns the detailed profile type error.
            missing_profile_keys = sorted(required_profile_keys - set(profile_values))
            if missing_profile_keys:
                raise FVKConfigError(
                    "Trusted profile {0} must explicitly declare: {1}".format(
                        profile_name, ", ".join(missing_profile_keys)
                    )
                )
    config = _validate_config(raw)
    archive_dir = config["agent_guard"].get("policy_archive_dir")
    if archive_dir is not None:
        requested = Path(archive_dir).expanduser()
        if requested.is_symlink():
            raise FVKConfigError("agent_guard.policy_archive_dir must not be a symlink")
        try:
            resolved = requested.resolve(strict=True)
        except OSError as exc:
            raise FVKConfigError(
                "agent_guard.policy_archive_dir must be an existing directory: {0}".format(exc)
            ) from exc
        root = project_root.resolve()
        if not resolved.is_dir() or resolved == root or root in resolved.parents:
            raise FVKConfigError(
                "agent_guard.policy_archive_dir must be an existing directory outside the project root"
            )
        config["agent_guard"]["policy_archive_dir"] = str(resolved)
    return config


def load_config(project_root: Path) -> Dict[str, Any]:
    """Load and validate `.fvk.toml`; absent config uses safe built-in defaults."""
    root = Path(project_root)
    config_path = root / ".fvk.toml"
    if not config_path.exists():
        config = json.loads(json.dumps(DEFAULT_CONFIG))
        for profile in config["agent_guard"]["profiles"].values():
            if profile.get("max_payload_bytes") is None:
                profile["max_payload_bytes"] = config["agent_guard"]["max_payload_bytes"]
        return config
    try:
        text = config_path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise FVKConfigError("Cannot read {0}: {1}".format(config_path, exc)) from exc
    try:
        return load_config_text(text, root)
    except FVKConfigError as exc:
        raise FVKConfigError("Cannot parse {0}: {1}".format(config_path, exc)) from exc


def _write_text_lf(path: Path, content: str) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as stream:
        stream.write(content)


def initialize_project(project_root: Path) -> List[str]:
    """Create a starter policy, a remote pre-commit hook and a cache ignore rule."""
    root = project_root.resolve()
    if not root.is_dir():
        raise FVKConfigError("Project path is not a directory: {0}".format(root))
    created: List[str] = []

    config_path = root / ".fvk.toml"
    if config_path.exists():
        raise FVKConfigError("Refusing to overwrite existing {0}".format(config_path))
    _write_text_lf(
        config_path,
        "# ForgottenVaultKeys policy — all settings use the Python standard library.\n"
        "[scan]\n"
        "entropy_threshold = 4.6\n"
        "normalized_entropy_threshold = 0.72\n"
        "ll_threshold = -4.45\n"
        "workers = 0\n"
        "parallel_threshold = 128\n"
        "max_file_size = 2000000\n"
        'exclude_dirs = [".git", ".mycodex", ".workstate", ".venv", "venv", "node_modules", ".fvk-cache", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox", ".nox"]\n'
        'exclude_files = [".fvk-baseline.json"]\n\n'
        "[baseline]\n"
        'path = ".fvk-baseline.json"\n\n'
        "# Exceptions are fingerprint-only and must have an owner, reason and expiry.\n"
        "# [[suppressions]]\n"
        '# fingerprint = "<64 lowercase SHA-256 hex characters>"\n'
        '# reason = "Documented non-production fixture"\n'
        '# owner = "team-name"\n'
        '# expires = "2027-03-01"\n\n'
        "[agent_guard]\n"
        'mode = "block" # block, warn, or audit\n'
        "max_payload_bytes = 1000000\n"
        "# Optional: an existing absolute directory outside the project for automatic MCP policy ledger rotation.\n"
        "# policy_archive_dir = \"/secure/audit/mcp-policy\"\n\n"
        "# MCP stdio proxy policy profiles (optional). Tool argument/result and MCP request/response modes.\n"
        "# default_profile = \"default\"\n"
        "# [agent_guard.profiles.default]\n"
        '# agents = ["*"]\n'
        '# allow_tools = ["*"]\n'
        '# deny_tools = []\n'
        '# tool_arguments_mode = "block" # block | warn | audit; omitted inherits global mode\n'
        '# tool_result_mode = "block" # block | warn | audit; omitted inherits global mode\n'
        '# allow_resources = ["*"] # URI glob patterns; deny_resources has precedence\n'
        '# deny_resources = []\n'
        '# allow_prompts = ["*"] # prompt-name glob patterns; deny_prompts has precedence\n'
        '# deny_prompts = []\n'
        '# mcp_request_mode = "block" # block | warn | audit\n'
        '# mcp_response_mode = "block" # block | warn | audit\n'
        "# max_payload_bytes = 1000000 # cannot exceed the global Agent Guard limit\n",
    )
    created.append(str(config_path.relative_to(root)))

    gitignore = root / ".gitignore"
    existing_ignore = gitignore.read_text(encoding="utf-8") if gitignore.exists() else ""
    if ".fvk-cache/" not in existing_ignore.splitlines():
        with gitignore.open("a", encoding="utf-8", newline="\n") as stream:
            if existing_ignore and not existing_ignore.endswith("\n"):
                stream.write("\n")
            stream.write(".fvk-cache/\n")
        created.append(str(gitignore.relative_to(root)))

    hook_config = root / ".pre-commit-config.yaml"
    hook_block = (
        "  - repo: https://github.com/DevSpecOps/forgottenvaultkeys\n"
        "    rev: v1.1.0\n"
        "    hooks:\n"
        "      - id: forgotten-vault-keys\n"
        "        args: [--quiet]\n"
        "        pass_filenames: false\n"
    )
    if hook_config.exists():
        text = hook_config.read_text(encoding="utf-8")
        if "forgotten-vault-keys" in text:
            pass
        elif re.search(r"(?m)^repos:\s*(?:\[\])?\s*$", text):
            lines = text.splitlines(keepends=True)
            start = next(
                i
                for i, line in enumerate(lines)
                if re.match(r"^repos:\s*(?:\[\])?\s*$", line.rstrip("\r\n"))
            )
            lines[start] = "repos:\n"
            end = len(lines)
            for i in range(start + 1, len(lines)):
                if lines[i].strip() and not lines[i][0].isspace() and not lines[i].startswith("#"):
                    end = i
                    break
            lines.insert(end, hook_block)
            _write_text_lf(hook_config, "".join(lines))
            created.append(str(hook_config.relative_to(root)))
        else:
            separator = "\n" if text and not text.endswith("\n") else ""
            _write_text_lf(hook_config, text + separator + "\nrepos:\n" + hook_block)
            created.append(str(hook_config.relative_to(root)))
    else:
        _write_text_lf(hook_config, "repos:\n" + hook_block)
        created.append(str(hook_config.relative_to(root)))

    return created
