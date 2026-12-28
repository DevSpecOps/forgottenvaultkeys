"""Payload-free, HMAC-chained audit records for MCP tool policy decisions."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import stat
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from fvk.agent_guard import (
    _PROCESS_LOCK,
    MAX_AUDIT_LOG_BYTES,
    AgentGuardError,
    _cache_paths,
    _canonical_json,
    _exclusive_lock,
    _load_or_create_key,
    _open_nofollow,
    _read_ledger_for_update,
    _safe_label,
)

POLICY_EVENT_SCHEMA = "fvk.agent-mcp-policy.event.v1"
_POLICY_KEY_CONTEXT = b"fvk.agent-mcp-policy.tool-name.v1"
_POLICY_REASONS = {
    "profile_allow",
    "profile_not_allowlisted",
    "profile_denylist",
    "agent_guard_block",
    "agent_guard_error",
    "res_block",
    "res_error",
}
_POLICY_DECISIONS = {"allow", "deny"}
_HEX_32 = re.compile(r"^[0-9a-f]{32}$")
_HEX_64 = re.compile(r"^[0-9a-f]{64}$")


def _policy_path(project_root: Path) -> Path:
    return project_root.resolve() / ".fvk-cache" / "agent-mcp-policy.jsonl"


def _verify_policy_bytes(raw: bytes, key: bytes) -> Tuple[int, Optional[str]]:
    if not raw:
        return 0, None
    if not raw.endswith(b"\n"):
        raise AgentGuardError("MCP policy audit ledger is not newline terminated")
    previous = "0" * 64
    seen = set()
    count = 0
    for number, line in enumerate(raw.splitlines(), 1):
        if not line:
            raise AgentGuardError("MCP policy audit ledger contains an empty line at {0}".format(number))
        try:
            event = json.loads(line.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise AgentGuardError("MCP policy audit event {0} is invalid JSON".format(number)) from exc
        if not isinstance(event, dict):
            raise AgentGuardError("MCP policy audit event {0} is not an object".format(number))
        required = {
            "schema", "schema_version", "event_id", "timestamp_utc", "agent_id", "session_id",
            "profile", "tool_hmac", "decision", "reason",
            "previous_event_hmac_sha256", "event_hmac_sha256",
        }
        if set(event) != required or event.get("schema") != POLICY_EVENT_SCHEMA or type(event.get("schema_version")) is not int or event["schema_version"] != 1:
            raise AgentGuardError("MCP policy audit event {0} has an unsupported schema".format(number))
        event_id = event.get("event_id")
        if not isinstance(event_id, str) or not _HEX_32.fullmatch(event_id) or event_id in seen:
            raise AgentGuardError("MCP policy audit event {0} has an invalid or duplicate ID".format(number))
        for name in ("agent_id", "session_id", "profile"):
            value = event.get(name)
            if not isinstance(value, str) or not value or len(value) > 64 or not value.isascii():
                raise AgentGuardError("MCP policy audit event {0} has an invalid {1}".format(number, name))
        if not isinstance(event.get("tool_hmac"), str) or not _HEX_64.fullmatch(event["tool_hmac"]):
            raise AgentGuardError("MCP policy audit event {0} has an invalid tool-name HMAC".format(number))
        decision = event.get("decision")
        reason = event.get("reason")
        if (
            not isinstance(decision, str)
            or decision not in _POLICY_DECISIONS
            or not isinstance(reason, str)
            or reason not in _POLICY_REASONS
        ):
            raise AgentGuardError("MCP policy audit event {0} has an invalid decision or reason".format(number))
        if event.get("previous_event_hmac_sha256") != previous:
            raise AgentGuardError("MCP policy audit chain link mismatch at line {0}".format(number))
        signature = event.get("event_hmac_sha256")
        if not isinstance(signature, str) or not _HEX_64.fullmatch(signature):
            raise AgentGuardError("MCP policy audit event {0} has an invalid signature".format(number))
        body = {name: value for name, value in event.items() if name != "event_hmac_sha256"}
        expected = hmac.new(key, _canonical_json(body), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature, expected):
            raise AgentGuardError("MCP policy audit event {0} authentication failed".format(number))
        try:
            timestamp = datetime.fromisoformat(event["timestamp_utc"].replace("Z", "+00:00"))
            if timestamp.tzinfo is None or timestamp.utcoffset() != timezone.utc.utcoffset(timestamp):
                raise ValueError("timestamp is not UTC")
        except (AttributeError, TypeError, ValueError) as exc:
            raise AgentGuardError("MCP policy audit event {0} timestamp is invalid".format(number)) from exc
        seen.add(event_id)
        previous = signature
        count += 1
    return count, previous


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _read_policy_ledger(path: Path) -> bytes:
    if path.is_symlink():
        raise AgentGuardError("Refusing to read a symlinked MCP policy audit ledger")
    descriptor = -1
    try:
        # Keep FileNotFoundError distinguishable so the first append can create
        # the policy ledger; still use O_NOFOLLOW where the platform supports it.
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        descriptor = os.open(str(path), flags)
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_AUDIT_LOG_BYTES:
            raise AgentGuardError("MCP policy audit ledger is not regular or exceeds the 16 MiB limit")
        chunks = []
        remaining = MAX_AUDIT_LOG_BYTES + 1
        while remaining:
            chunk = os.read(descriptor, min(64 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        if len(raw) > MAX_AUDIT_LOG_BYTES:
            raise AgentGuardError("MCP policy audit ledger exceeds the 16 MiB limit")
        return raw
    except FileNotFoundError:
        return b""
    except AgentGuardError:
        raise
    except OSError as exc:
        raise AgentGuardError("Cannot read the MCP policy audit ledger: {0}".format(exc)) from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def record_mcp_tool_policy_decision(
    project_root: Path,
    agent_id: str,
    session_id: str,
    profile: str,
    tool_name: str,
    decision: str,
    reason: str,
) -> Dict[str, Any]:
    """Append one payload-free and HMAC-authenticated MCP tool policy decision."""
    root = Path(project_root).resolve()
    agent = _safe_label(agent_id, "agent_id", "generic")
    session = _safe_label(session_id, "session_id", "unknown")
    profile_name = _safe_label(profile, "profile", "default")
    if not isinstance(tool_name, str) or not tool_name or len(tool_name) > 128:
        raise AgentGuardError("MCP tool name is invalid for policy audit")
    if decision not in _POLICY_DECISIONS or reason not in _POLICY_REASONS:
        raise AgentGuardError("MCP policy decision or reason is invalid")

    log_path, key_path, lock_path = _cache_paths(root)
    policy_path = _policy_path(root)
    with _PROCESS_LOCK:
        with _exclusive_lock(lock_path):
            key_exists = key_path.exists() or key_path.is_symlink()
            if not key_exists:
                raise AgentGuardError("Initialize Agent Guard inspection before recording MCP policy decisions")
            if log_path.is_symlink() or not log_path.is_file():
                raise AgentGuardError("Agent Guard audit ledger is missing or unsafe; refusing a detached MCP policy chain")
            key = _load_or_create_key(key_path, create=False)
            # Keep the separate policy chain anchored to a verified Agent Guard core ledger.
            _read_ledger_for_update(root, key)
            existing = _read_policy_ledger(policy_path)
            _, previous = _verify_policy_bytes(existing, key)
            tool_digest = hmac.new(key, _POLICY_KEY_CONTEXT + tool_name.encode("utf-8"), hashlib.sha256).hexdigest()
            body = {
                "schema": POLICY_EVENT_SCHEMA,
                "schema_version": 1,
                "event_id": uuid.uuid4().hex,
                "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                "agent_id": agent,
                "session_id": session,
                "profile": profile_name,
                "tool_hmac": tool_digest,
                "decision": decision,
                "reason": reason,
                "previous_event_hmac_sha256": previous or "0" * 64,
            }
            signature = hmac.new(key, _canonical_json(body), hashlib.sha256).hexdigest()
            event = dict(body)
            event["event_hmac_sha256"] = signature
            encoded = _canonical_json(event) + b"\n"
            if len(existing) + len(encoded) > MAX_AUDIT_LOG_BYTES:
                raise AgentGuardError(
                    "MCP policy audit ledger would exceed 16 MiB; export it to independently controlled storage "
                    "and complete an administrator-approved maintenance reset before forwarding more tools/call requests"
                )
            descriptor = _open_nofollow(policy_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                    raise AgentGuardError("MCP policy audit destination is not a regular file")
                if os.name != "nt":
                    os.fchmod(descriptor, 0o600)
                view = memoryview(encoded)
                while view:
                    written = os.write(descriptor, view)
                    if written <= 0:
                        raise AgentGuardError("Could not append complete MCP policy audit event")
                    view = view[written:]
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            if os.name != "nt":
                directory_fd = os.open(str(policy_path.parent), os.O_RDONLY)
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
    return {"event_id": body["event_id"], "decision": decision, "reason": reason}


def verify_mcp_tool_policy_log(project_root: Path) -> Dict[str, Any]:
    """Verify the complete active MCP policy decision HMAC chain."""
    root = Path(project_root).resolve()
    _, key_path, lock_path = _cache_paths(root)
    policy_path = _policy_path(root)
    try:
        with _PROCESS_LOCK:
            with _exclusive_lock(lock_path):
                if not policy_path.exists() and not policy_path.is_symlink():
                    return {"valid": True, "events": 0, "allow": 0, "deny": 0, "message": "No MCP policy decisions recorded."}
                key = _load_or_create_key(key_path, create=False)
                raw = _read_policy_ledger(policy_path)
                count, _ = _verify_policy_bytes(raw, key)
                events = [json.loads(line.decode("utf-8")) for line in raw.splitlines()]
        decisions = Counter(event["decision"] for event in events)
        reasons = Counter(event["reason"] for event in events)
        profiles = Counter(event["profile"] for event in events)
        return {
            "valid": True,
            "events": count,
            "allow": decisions.get("allow", 0),
            "deny": decisions.get("deny", 0),
            "reasons": dict(sorted(reasons.items())),
            "profiles": dict(sorted(profiles.items())),
            "message": "MCP policy decision ledger HMAC chain is valid.",
        }
    except (AgentGuardError, OSError, TypeError, ValueError) as exc:
        return {"valid": False, "events": 0, "error": str(exc)}



def summarize_agent_guard_audit(project_root: Path) -> Dict[str, Any]:
    """Return verified aggregate counts without returning payloads or raw tool names."""
    from fvk.agent_guard import _read_ledger_for_update

    root = Path(project_root).resolve()
    log_path, key_path, lock_path = _cache_paths(root)
    guard_events = []
    try:
        with _PROCESS_LOCK:
            with _exclusive_lock(lock_path):
                if log_path.exists():
                    key = _load_or_create_key(key_path, create=False)
                    from fvk.agent_guard import _recover_rotation
                    _recover_rotation(root, key)
                    _, raw, _, _, _, _ = _read_ledger_for_update(root, key)
                    guard_events = [json.loads(line.decode("utf-8")) for line in raw.splitlines()]
                policy_raw = _read_policy_ledger(_policy_path(root))
                if policy_raw:
                    key = _load_or_create_key(key_path, create=False)
                    _verify_policy_bytes(policy_raw, key)
                    policy_events = [json.loads(line.decode("utf-8")) for line in policy_raw.splitlines()]
                else:
                    policy_events = []
        stages = Counter(event["stage"] for event in guard_events)
        decisions = Counter(event["decision"] for event in guard_events)
        modes = Counter(event["mode"] for event in guard_events)
        rules = Counter(rule for event in guard_events for rule in event["rule_ids"])
        policy_decisions = Counter(event["decision"] for event in policy_events)
        policy_reasons = Counter(event["reason"] for event in policy_events)
        policy_profiles = Counter(event["profile"] for event in policy_events)
        return {
            "valid": True,
            "agent_guard": {
                "events": len(guard_events),
                "stages": dict(sorted(stages.items())),
                "decisions": dict(sorted(decisions.items())),
                "modes": dict(sorted(modes.items())),
                "rules": dict(sorted(rules.items())),
            },
            "mcp_policy": {
                "events": len(policy_events),
                "decisions": dict(sorted(policy_decisions.items())),
                "reasons": dict(sorted(policy_reasons.items())),
                "profiles": dict(sorted(policy_profiles.items())),
                "tool_names_exported": False,
            },
            "message": "Both active audit ledgers were verified; report contains counts only.",
        }
    except (AgentGuardError, OSError, TypeError, ValueError, KeyError) as exc:
        return {"valid": False, "error": str(exc)}

def export_agent_guard_audit(
    project_root: Path,
    audit_output: Path,
    policy_output: Optional[Path] = None,
    overwrite: bool = False,
) -> Dict[str, Any]:
    """Export only independently verified, payload-free active audit JSONL ledgers."""
    from fvk.agent_guard import (
        _atomic_private_write,
        _external_destination,
        _read_ledger_for_update,
        _recover_rotation,
    )

    root = Path(project_root).resolve()
    audit_path = _external_destination(root, Path(audit_output), "Agent Guard audit export")
    policy_path = _external_destination(root, Path(policy_output), "MCP policy audit export") if policy_output else None
    if policy_path is not None and policy_path == audit_path:
        raise AgentGuardError("Agent Guard and MCP policy exports must use different destinations")
    for destination in (audit_path, policy_path):
        if destination is not None:
            if not destination.parent.is_dir():
                raise AgentGuardError("Audit export directory must already exist")
            if destination.exists() and not overwrite:
                raise AgentGuardError("Refusing to overwrite an existing audit export")

    _, key_path, lock_path = _cache_paths(root)
    with _PROCESS_LOCK:
        with _exclusive_lock(lock_path):
            key = _load_or_create_key(key_path, create=False)
            _recover_rotation(root, key)
            _, audit_raw, _, audit_count, _, _ = _read_ledger_for_update(root, key)
            policy_file = _policy_path(root)
            policy_raw = _read_policy_ledger(policy_file)
            policy_count, _ = _verify_policy_bytes(policy_raw, key)
            # Both source ledgers are verified before either destination is modified.
            def read_old_export(path: Path, label: str) -> Optional[bytes]:
                if not overwrite or not path.exists():
                    return None
                if path.is_symlink():
                    raise AgentGuardError("Refusing to overwrite a symlinked {0} export".format(label))
                metadata = path.stat()
                if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_AUDIT_LOG_BYTES:
                    raise AgentGuardError("Existing {0} export is not a regular file or exceeds 16 MiB".format(label))
                descriptor = _open_nofollow(path, os.O_RDONLY)
                try:
                    chunks = []
                    remaining = MAX_AUDIT_LOG_BYTES + 1
                    while remaining:
                        chunk = os.read(descriptor, min(64 * 1024, remaining))
                        if not chunk:
                            break
                        chunks.append(chunk)
                        remaining -= len(chunk)
                    raw = b"".join(chunks)
                    if len(raw) > MAX_AUDIT_LOG_BYTES:
                        raise AgentGuardError("Existing {0} export exceeds 16 MiB".format(label))
                    return raw
                finally:
                    os.close(descriptor)

            old_audit = read_old_export(audit_path, "Agent Guard")
            old_policy = read_old_export(policy_path, "MCP policy") if policy_path is not None else None
            try:
                _atomic_private_write(audit_path, audit_raw, overwrite=overwrite)
                if policy_path is not None:
                    _atomic_private_write(policy_path, policy_raw, overwrite=overwrite)
            except Exception:
                if overwrite:
                    try:
                        if old_audit is None:
                            audit_path.unlink(missing_ok=True)
                        else:
                            _atomic_private_write(audit_path, old_audit, overwrite=True)
                        if policy_path is not None:
                            if old_policy is None:
                                policy_path.unlink(missing_ok=True)
                            else:
                                _atomic_private_write(policy_path, old_policy, overwrite=True)
                    except OSError as restore_error:
                        raise AgentGuardError("Audit export failed and the previous output pair could not be fully restored") from restore_error
                raise
    return {
        "valid": True,
        "agent_guard_events": audit_count,
        "policy_events": policy_count,
        "audit_path": str(audit_path),
        "policy_path": str(policy_path) if policy_path is not None else None,
        "message": "Verified payload-free Agent Guard audit ledgers exported.",
    }


__all__ = [
    "POLICY_EVENT_SCHEMA",
    "record_mcp_tool_policy_decision",
    "verify_mcp_tool_policy_log",
    "summarize_agent_guard_audit",
    "export_agent_guard_audit",
]
