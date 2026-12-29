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
    _atomic_private_write,
    _cache_paths,
    _cache_state_path,
    _canonical_json,
    _exclusive_lock,
    _external_destination,
    _load_or_create_key,
    _open_nofollow,
    _read_json_record,
    _read_ledger_for_update,
    _safe_label,
    _sign_record,
    _verify_signed_record,
)

POLICY_EVENT_SCHEMA = "fvk.agent-mcp-policy.event.v1"
_POLICY_ANCHOR_SCHEMA = "fvk.agent-mcp-policy.anchor.v1"
_POLICY_CHECKPOINT_SCHEMA = "fvk.agent-mcp-policy.checkpoint.v1"
_POLICY_ROTATION_SCHEMA = "fvk.agent-mcp-policy.rotation.v1"
_POLICY_ROTATION_BACKUP = "agent-mcp-policy.rotation.jsonl"
_POLICY_CHECKPOINT_KEY_CONTEXT = b"fvk.agent-mcp-policy.checkpoint-key.v1"
_ZERO_HMAC = "0" * 64
_POLICY_KEY_CONTEXT = b"fvk.agent-mcp-policy.tool-name.v1"
_POLICY_REASONS = {
    "profile_allow",
    "profile_not_allowlisted",
    "profile_denylist",
    "agent_guard_block",
    "agent_guard_error",
    "res_block",
    "res_error",
    "capability_lease_deny",
}
_POLICY_DECISIONS = {"allow", "deny"}
_HEX_32 = re.compile(r"^[0-9a-f]{32}$")
_HEX_64 = re.compile(r"^[0-9a-f]{64}$")


def _policy_path(project_root: Path) -> Path:
    return project_root.resolve() / ".fvk-cache" / "agent-mcp-policy.jsonl"


def _verify_policy_bytes(
    raw: bytes, key: bytes, initial_previous: str = _ZERO_HMAC
) -> Tuple[int, Optional[str], Optional[str]]:
    if not raw:
        return 0, None, None
    if not raw.endswith(b"\n"):
        raise AgentGuardError("MCP policy audit ledger is not newline terminated")
    if not isinstance(initial_previous, str) or not _HEX_64.fullmatch(initial_previous):
        raise AgentGuardError("MCP policy audit segment has an invalid starting HMAC")
    previous = initial_previous
    seen = set()
    count = 0
    last_id = None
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
        last_id = event_id
        count += 1
    return count, previous if count else None, last_id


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



def _policy_state_path(project_root: Path, filename: str) -> Path:
    return _cache_state_path(project_root, filename)


def _policy_external_destination(project_root: Path, requested: Path, label: str) -> Path:
    """Resolve an MCP lifecycle file destination outside both cache and project roots."""
    root = project_root.resolve()
    destination = _external_destination(root, requested, label)
    if destination == root or root in destination.parents:
        raise AgentGuardError("{0} must be stored outside the project root".format(label))
    return destination


def _default_policy_anchor() -> Dict[str, Any]:
    return {
        "schema": _POLICY_ANCHOR_SCHEMA,
        "schema_version": 1,
        "event_count": 0,
        "last_event_id": None,
        "last_event_hmac_sha256": _ZERO_HMAC,
    }


def _validate_policy_anchor(anchor: Dict[str, Any], allow_empty: bool = True) -> None:
    count = anchor.get("event_count")
    last_id = anchor.get("last_event_id")
    last_hmac = anchor.get("last_event_hmac_sha256")
    if (
        set(anchor) != {"schema", "schema_version", "event_count", "last_event_id", "last_event_hmac_sha256"}
        or anchor.get("schema") != _POLICY_ANCHOR_SCHEMA
        or type(anchor.get("schema_version")) is not int
        or anchor["schema_version"] != 1
        or isinstance(count, bool)
        or not isinstance(count, int)
        or count < (0 if allow_empty else 1)
        or (count == 0 and (last_id is not None or last_hmac != _ZERO_HMAC))
        or (count > 0 and (not isinstance(last_id, str) or not _HEX_32.fullmatch(last_id)))
        or not isinstance(last_hmac, str)
        or not _HEX_64.fullmatch(last_hmac)
    ):
        raise AgentGuardError("MCP policy segment anchor has invalid schema or values")


def _read_policy_anchor(project_root: Path, key: bytes) -> Dict[str, Any]:
    path = _policy_state_path(project_root, "agent-mcp-policy.anchor.json")
    backup = _policy_state_path(project_root, _POLICY_ROTATION_BACKUP)
    journal = _policy_state_path(project_root, "agent-mcp-policy.rotation.json")
    if not path.exists() and not path.is_symlink():
        if backup.exists() or backup.is_symlink() or journal.exists() or journal.is_symlink():
            raise AgentGuardError("MCP policy rotation recovery metadata exists but its signed anchor is missing")
        # v1.5 compatibility: a pre-anchor ledger is one legacy segment rooted at zero.
        return _default_policy_anchor()
    record = _read_json_record(path, "MCP policy segment anchor")
    body = _verify_signed_record(record, key, "anchor_hmac_sha256", _POLICY_ANCHOR_SCHEMA)
    _validate_policy_anchor(body)
    return body


def _write_policy_anchor(project_root: Path, anchor: Dict[str, Any], key: bytes) -> None:
    _validate_policy_anchor(anchor)
    signed = _sign_record(anchor, key, "anchor_hmac_sha256")
    path = _policy_state_path(project_root, "agent-mcp-policy.anchor.json")
    _atomic_private_write(path, _canonical_json(signed) + b"\n", overwrite=True)


def _read_external_policy_ledger(path: Path) -> bytes:
    if path.is_symlink():
        raise AgentGuardError("Refusing to read a symlinked archived MCP policy ledger")
    descriptor = -1
    try:
        descriptor = _open_nofollow(path, os.O_RDONLY)
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_AUDIT_LOG_BYTES:
            raise AgentGuardError("Archived MCP policy ledger is not regular or exceeds the size limit")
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
            raise AgentGuardError("Archived MCP policy ledger exceeds the size limit")
        return raw
    except AgentGuardError:
        raise
    except OSError as exc:
        raise AgentGuardError("Cannot read archived MCP policy ledger: {0}".format(exc)) from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _policy_checkpoint_body(
    raw: bytes,
    key: bytes,
    anchor: Dict[str, Any],
    local_count: int,
    last_hmac: Optional[str],
    last_id: Optional[str],
) -> Dict[str, Any]:
    total = anchor["event_count"] + local_count
    if total < 1:
        raise AgentGuardError("Cannot checkpoint an empty MCP policy audit history")
    tail_hmac = last_hmac or anchor["last_event_hmac_sha256"]
    tail_id = last_id if local_count else anchor["last_event_id"]
    return {
        "schema": _POLICY_CHECKPOINT_SCHEMA,
        "schema_version": 1,
        "created_at_utc": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "event_count": total,
        "segment_start_event_count": anchor["event_count"],
        "segment_start_event_id": anchor["last_event_id"],
        "segment_start_event_hmac_sha256": anchor["last_event_hmac_sha256"],
        "segment_event_count": local_count,
        "last_event_id": tail_id,
        "last_event_hmac_sha256": tail_hmac,
        "ledger_size_bytes": len(raw),
        "ledger_sha256": hashlib.sha256(raw).hexdigest(),
        "key_verifier": hmac.new(key, _POLICY_CHECKPOINT_KEY_CONTEXT, hashlib.sha256).hexdigest(),
    }


def _decode_policy_checkpoint(record: Any, key: bytes) -> Dict[str, Any]:
    body = _verify_signed_record(record, key, "checkpoint_hmac_sha256", _POLICY_CHECKPOINT_SCHEMA)
    required = {
        "schema", "schema_version", "created_at_utc", "event_count",
        "segment_start_event_count", "segment_start_event_id",
        "segment_start_event_hmac_sha256", "segment_event_count",
        "last_event_id", "last_event_hmac_sha256", "ledger_size_bytes",
        "ledger_sha256", "key_verifier",
    }
    if set(body) != required or type(body.get("schema_version")) is not int or body["schema_version"] != 1:
        raise AgentGuardError("MCP policy checkpoint schema mismatch")
    for name in ("event_count", "segment_start_event_count", "segment_event_count", "ledger_size_bytes"):
        value = body.get(name)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise AgentGuardError("Invalid MCP policy checkpoint numeric field")
    if body["event_count"] != body["segment_start_event_count"] + body["segment_event_count"]:
        raise AgentGuardError("Inconsistent MCP policy checkpoint event counts")
    if body["event_count"] < 1:
        raise AgentGuardError("MCP policy checkpoint must reference at least one decision")
    expected_key = hmac.new(key, _POLICY_CHECKPOINT_KEY_CONTEXT, hashlib.sha256).hexdigest()
    if not isinstance(body.get("key_verifier"), str) or not hmac.compare_digest(body["key_verifier"], expected_key):
        raise AgentGuardError("MCP policy checkpoint belongs to a different local audit key")
    if (
        not isinstance(body.get("segment_start_event_hmac_sha256"), str)
        or not _HEX_64.fullmatch(body["segment_start_event_hmac_sha256"])
        or not isinstance(body.get("last_event_hmac_sha256"), str)
        or not _HEX_64.fullmatch(body["last_event_hmac_sha256"])
        or not isinstance(body.get("ledger_sha256"), str)
        or not _HEX_64.fullmatch(body["ledger_sha256"])
        or (body["segment_start_event_count"] == 0 and body["segment_start_event_id"] is not None)
        or (body["segment_start_event_count"] > 0 and (
            not isinstance(body["segment_start_event_id"], str)
            or not _HEX_32.fullmatch(body["segment_start_event_id"])
        ))
        or (body["segment_event_count"] > 0 and (
            not isinstance(body["last_event_id"], str) or not _HEX_32.fullmatch(body["last_event_id"])
        ))
    ):
        raise AgentGuardError("Invalid MCP policy checkpoint authentication fields")
    if body["segment_event_count"] == 0 and (
        body["last_event_id"] != body["segment_start_event_id"]
        or body["last_event_hmac_sha256"] != body["segment_start_event_hmac_sha256"]
    ):
        raise AgentGuardError("Empty MCP policy checkpoint segment must retain its preceding chain boundary")
    try:
        created = datetime.fromisoformat(body["created_at_utc"].replace("Z", "+00:00"))
        if created.tzinfo is None or created.utcoffset() != timezone.utc.utcoffset(created):
            raise ValueError("timestamp must be UTC")
    except (AttributeError, TypeError, ValueError) as exc:
        raise AgentGuardError("Invalid MCP policy checkpoint timestamp") from exc
    return body


def _verify_policy_checkpoint_raw(body: Dict[str, Any], raw: bytes, key: bytes) -> Tuple[int, Optional[str], Optional[str]]:
    if len(raw) != body["ledger_size_bytes"] or not hmac.compare_digest(
        hashlib.sha256(raw).hexdigest(), body["ledger_sha256"]
    ):
        raise AgentGuardError("Archived MCP policy ledger does not match the signed checkpoint snapshot")
    count, tail_hmac, tail_id = _verify_policy_bytes(
        raw, key, body["segment_start_event_hmac_sha256"]
    )
    if (
        count != body["segment_event_count"]
        or (tail_hmac or body["segment_start_event_hmac_sha256"]) != body["last_event_hmac_sha256"]
        or (tail_id or body["segment_start_event_id"]) != body["last_event_id"]
    ):
        raise AgentGuardError("Archived MCP policy ledger does not reach the checkpoint boundary")
    return count, tail_hmac, tail_id


def _read_policy_state_locked(
    project_root: Path, key: bytes
) -> Tuple[Path, bytes, Dict[str, Any], int, Optional[str], Optional[str]]:
    _recover_policy_rotation(project_root, key)
    policy_path = _policy_path(project_root)
    anchor = _read_policy_anchor(project_root, key)
    raw = _read_policy_ledger(policy_path)
    count, last_hmac, last_id = _verify_policy_bytes(raw, key, anchor["last_event_hmac_sha256"])
    return policy_path, raw, anchor, count, last_hmac, last_id


def _policy_rotation_outputs_match(
    project_root: Path, journal: Dict[str, Any], key: bytes
) -> bool:
    try:
        old_anchor = _verify_signed_record(
            journal["old_anchor"], key, "anchor_hmac_sha256", _POLICY_ANCHOR_SCHEMA
        )
        new_anchor = _verify_signed_record(
            journal["new_anchor"], key, "anchor_hmac_sha256", _POLICY_ANCHOR_SCHEMA
        )
        _validate_policy_anchor(old_anchor)
        _validate_policy_anchor(new_anchor, allow_empty=False)
        archive = _policy_external_destination(project_root, Path(journal["archive_path"]), "MCP policy archive")
        checkpoint = _policy_external_destination(project_root, Path(journal["checkpoint_path"]), "MCP policy checkpoint")
        raw = _read_external_policy_ledger(archive)
        if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), journal["old_ledger_sha256"]):
            return False
        count, tail_hmac, tail_id = _verify_policy_bytes(
            raw, key, old_anchor["last_event_hmac_sha256"]
        )
        if (
            old_anchor["event_count"] + count != new_anchor["event_count"]
            or (tail_hmac or old_anchor["last_event_hmac_sha256"]) != new_anchor["last_event_hmac_sha256"]
            or (tail_id or old_anchor["last_event_id"]) != new_anchor["last_event_id"]
        ):
            return False
        checkpoint_record = _read_json_record(checkpoint, "MCP policy rotation checkpoint")
        body = _decode_policy_checkpoint(checkpoint_record, key)
        return bool(
            body["event_count"] == new_anchor["event_count"]
            and body["segment_start_event_count"] == old_anchor["event_count"]
            and body["segment_start_event_id"] == old_anchor["last_event_id"]
            and body["segment_start_event_hmac_sha256"] == old_anchor["last_event_hmac_sha256"]
            and body["segment_event_count"] == count
            and body["last_event_id"] == new_anchor["last_event_id"]
            and body["last_event_hmac_sha256"] == new_anchor["last_event_hmac_sha256"]
            and body["ledger_sha256"] == journal["old_ledger_sha256"]
            and body["ledger_size_bytes"] == len(raw)
        )
    except (AgentGuardError, OSError, TypeError, ValueError, KeyError):
        return False


def _read_policy_journal(project_root: Path, key: bytes) -> Optional[Dict[str, Any]]:
    path = _policy_state_path(project_root, "agent-mcp-policy.rotation.json")
    if not path.exists() and not path.is_symlink():
        return None
    record = _read_json_record(path, "MCP policy rotation journal")
    body = _verify_signed_record(record, key, "transaction_hmac_sha256", _POLICY_ROTATION_SCHEMA)
    required = {
        "schema", "schema_version", "old_ledger_sha256", "old_anchor", "new_anchor",
        "archive_path", "checkpoint_path",
    }
    if set(body) != required or type(body.get("schema_version")) is not int or body["schema_version"] != 1:
        raise AgentGuardError("MCP policy rotation journal schema mismatch")
    if not isinstance(body.get("old_ledger_sha256"), str) or not _HEX_64.fullmatch(body["old_ledger_sha256"]):
        raise AgentGuardError("Invalid MCP policy rotation ledger digest")
    if not isinstance(body.get("archive_path"), str) or not isinstance(body.get("checkpoint_path"), str):
        raise AgentGuardError("Invalid MCP policy rotation output paths")
    archive = _policy_external_destination(project_root, Path(body["archive_path"]), "MCP policy archive")
    checkpoint = _policy_external_destination(project_root, Path(body["checkpoint_path"]), "MCP policy checkpoint")
    if archive == checkpoint:
        raise AgentGuardError("MCP policy archive and checkpoint paths collide")
    old_anchor = _verify_signed_record(body["old_anchor"], key, "anchor_hmac_sha256", _POLICY_ANCHOR_SCHEMA)
    new_anchor = _verify_signed_record(body["new_anchor"], key, "anchor_hmac_sha256", _POLICY_ANCHOR_SCHEMA)
    _validate_policy_anchor(old_anchor)
    _validate_policy_anchor(new_anchor, allow_empty=False)
    if new_anchor["event_count"] <= old_anchor["event_count"]:
        raise AgentGuardError("MCP policy rotation does not advance the global decision count")
    return body


def _recover_policy_rotation(project_root: Path, key: bytes) -> None:
    log_path = _policy_path(project_root)
    journal_path = _policy_state_path(project_root, "agent-mcp-policy.rotation.json")
    backup_path = _policy_state_path(project_root, _POLICY_ROTATION_BACKUP)
    anchor_path = _policy_state_path(project_root, "agent-mcp-policy.anchor.json")
    if log_path.is_symlink() or backup_path.is_symlink():
        raise AgentGuardError("Refusing MCP policy rotation recovery through a symlink")
    journal = _read_policy_journal(project_root, key)
    if journal is None:
        if backup_path.exists() and not anchor_path.exists():
            raise AgentGuardError("MCP policy recovery copy exists but its signed anchor is missing")
        if anchor_path.exists() or anchor_path.is_symlink():
            _read_policy_anchor(project_root, key)
        return

    current_raw = _read_policy_ledger(log_path)
    backup_raw = _read_external_policy_ledger(backup_path) if backup_path.exists() else None
    old_digest = journal["old_ledger_sha256"]
    current_is_old = hmac.compare_digest(hashlib.sha256(current_raw).hexdigest(), old_digest)
    backup_is_old = backup_raw is not None and hmac.compare_digest(hashlib.sha256(backup_raw).hexdigest(), old_digest)
    outputs_match = _policy_rotation_outputs_match(project_root, journal, key)
    old_anchor = _verify_signed_record(journal["old_anchor"], key, "anchor_hmac_sha256", _POLICY_ANCHOR_SCHEMA)
    new_anchor = _verify_signed_record(journal["new_anchor"], key, "anchor_hmac_sha256", _POLICY_ANCHOR_SCHEMA)

    if current_is_old:
        if outputs_match:
            # Re-establish the local rollback copy before committing an empty active segment.
            _atomic_private_write(backup_path, current_raw, overwrite=True)
            _atomic_private_write(log_path, b"", overwrite=True)
            _write_policy_anchor(project_root, new_anchor, key)
        else:
            # The active source is still intact; discard the incomplete transaction.
            _write_policy_anchor(project_root, old_anchor, key)
        journal_path.unlink()
        return

    if not current_raw and backup_is_old:
        if backup_raw is None:
            raise AgentGuardError("MCP policy recovery copy disappeared during recovery")
        if outputs_match:
            _write_policy_anchor(project_root, new_anchor, key)
        else:
            # External retention artifacts did not survive. Restore the last known-good source.
            _atomic_private_write(log_path, backup_raw, overwrite=True)
            _write_policy_anchor(project_root, old_anchor, key)
        journal_path.unlink()
        return

    raise AgentGuardError(
        "Interrupted MCP policy rotation has an unexpected active ledger state; manual recovery is required"
    )


def _archive_policy_locked(
    project_root: Path,
    key: bytes,
    archive: Path,
    checkpoint: Path,
) -> Dict[str, Any]:
    log_path, raw, anchor, local_count, last_hmac, last_id = _read_policy_state_locked(project_root, key)
    if not local_count:
        raise AgentGuardError("There are no active MCP policy decisions to archive")
    checkpoint_body = _policy_checkpoint_body(raw, key, anchor, local_count, last_hmac, last_id)
    signed_checkpoint = _sign_record(checkpoint_body, key, "checkpoint_hmac_sha256")
    _atomic_private_write(archive, raw, overwrite=False)
    _atomic_private_write(checkpoint, _canonical_json(signed_checkpoint) + b"\n", overwrite=False)

    new_anchor = {
        "schema": _POLICY_ANCHOR_SCHEMA,
        "schema_version": 1,
        "event_count": checkpoint_body["event_count"],
        "last_event_id": checkpoint_body["last_event_id"],
        "last_event_hmac_sha256": checkpoint_body["last_event_hmac_sha256"],
    }
    old_anchor_record = _sign_record(anchor, key, "anchor_hmac_sha256")
    new_anchor_record = _sign_record(new_anchor, key, "anchor_hmac_sha256")
    journal_body = {
        "schema": _POLICY_ROTATION_SCHEMA,
        "schema_version": 1,
        "old_ledger_sha256": hashlib.sha256(raw).hexdigest(),
        "old_anchor": old_anchor_record,
        "new_anchor": new_anchor_record,
        "archive_path": str(archive),
        "checkpoint_path": str(checkpoint),
    }
    signed_journal = _sign_record(journal_body, key, "transaction_hmac_sha256")
    backup_path = _policy_state_path(project_root, _POLICY_ROTATION_BACKUP)
    journal_path = _policy_state_path(project_root, "agent-mcp-policy.rotation.json")
    # Publish the authenticated transaction intent before touching the active ledger.
    # If the process stops before the recovery copy is written, the original ledger
    # remains intact and recovery can recreate that copy from the authenticated source.
    _atomic_private_write(journal_path, _canonical_json(signed_journal) + b"\n", overwrite=False)
    _atomic_private_write(backup_path, raw, overwrite=True)
    _atomic_private_write(log_path, b"", overwrite=True)
    _write_policy_anchor(project_root, new_anchor, key)
    if not _policy_rotation_outputs_match(project_root, journal_body, key):
        raise AgentGuardError("MCP policy archive/checkpoint failed post-write verification; rotation is pending recovery")
    journal_path.unlink()
    return {
        "valid": True,
        "archived_events": local_count,
        "total_events": checkpoint_body["event_count"],
        "archive_path": str(archive),
        "checkpoint_path": str(checkpoint),
        "message": "MCP policy segment archived and rotated; the next segment remains HMAC-linked to the signed checkpoint.",
    }


def _configured_policy_archive_dir(project_root: Path, requested: str) -> Path:
    directory = Path(requested).expanduser()
    if not directory.is_absolute():
        raise AgentGuardError("agent_guard.policy_archive_dir must be an absolute path")
    if directory.is_symlink():
        raise AgentGuardError("Refusing to use a symlink as the MCP policy archive directory")
    try:
        resolved = directory.resolve(strict=True)
        metadata = resolved.stat()
    except OSError as exc:
        raise AgentGuardError("MCP policy archive directory is unavailable: {0}".format(exc)) from exc
    root = project_root.resolve()
    if not stat.S_ISDIR(metadata.st_mode) or resolved == root or root in resolved.parents:
        raise AgentGuardError("MCP policy archive directory must be an existing directory outside the project root")
    return resolved


def _auto_archive_policy_locked(project_root: Path, key: bytes, archive_dir: Path) -> Dict[str, Any]:
    _, _, anchor, local_count, _, _ = _read_policy_state_locked(project_root, key)
    if not local_count:
        raise AgentGuardError("Cannot automatically rotate an empty MCP policy segment")
    total = anchor["event_count"] + local_count
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    stem = "mcp-policy-{0:012d}-{1}-{2}".format(total, timestamp, uuid.uuid4().hex)
    archive = archive_dir / (stem + ".jsonl")
    checkpoint = archive_dir / (stem + ".checkpoint.json")
    return _archive_policy_locked(project_root, key, archive, checkpoint)


def create_mcp_policy_checkpoint(
    project_root: Path, checkpoint_path: Path, overwrite: bool = False
) -> Dict[str, Any]:
    """Create a signed checkpoint for the active MCP policy segment."""
    root = Path(project_root).resolve()
    destination = _policy_external_destination(root, Path(checkpoint_path), "MCP policy checkpoint")
    if not destination.parent.is_dir():
        raise AgentGuardError("MCP policy checkpoint directory must already exist")
    _, key_path, lock_path = _cache_paths(root)
    with _PROCESS_LOCK:
        with _exclusive_lock(lock_path):
            key = _load_or_create_key(key_path, create=False)
            _read_ledger_for_update(root, key)
            _, raw, anchor, count, last_hmac, last_id = _read_policy_state_locked(root, key)
            body = _policy_checkpoint_body(raw, key, anchor, count, last_hmac, last_id)
            signed = _sign_record(body, key, "checkpoint_hmac_sha256")
            _atomic_private_write(destination, _canonical_json(signed) + b"\n", overwrite=overwrite)
    return {
        "valid": True,
        "event_count": body["event_count"],
        "segment_event_count": body["segment_event_count"],
        "last_event_hmac_sha256": body["last_event_hmac_sha256"],
        "checkpoint_path": str(destination),
        "message": "Signed MCP policy checkpoint created; retain it independently of the local cache.",
    }


def verify_mcp_policy_checkpoint(
    project_root: Path, checkpoint_path: Path, ledger_path: Optional[Path] = None
) -> Dict[str, Any]:
    """Verify a signed checkpoint against the active ledger or an archived segment."""
    root = Path(project_root).resolve()
    try:
        checkpoint = _policy_external_destination(root, Path(checkpoint_path), "MCP policy checkpoint")
        _, key_path, lock_path = _cache_paths(root)
        with _PROCESS_LOCK:
            with _exclusive_lock(lock_path):
                key = _load_or_create_key(key_path, create=False)
                _read_ledger_for_update(root, key)
                _recover_policy_rotation(root, key)
                record = _read_json_record(checkpoint, "MCP policy checkpoint")
                body = _decode_policy_checkpoint(record, key)
                if ledger_path is not None:
                    archive = _policy_external_destination(root, Path(ledger_path), "MCP policy archive")
                    raw = _read_external_policy_ledger(archive)
                    _verify_policy_checkpoint_raw(body, raw, key)
                else:
                    _, live_raw, anchor, live_count, _, _ = _read_policy_state_locked(root, key)
                    if body["event_count"] == anchor["event_count"]:
                        if (
                            body["last_event_id"] != anchor["last_event_id"]
                            or body["last_event_hmac_sha256"] != anchor["last_event_hmac_sha256"]
                        ):
                            raise AgentGuardError("Live MCP policy anchor differs from the signed checkpoint")
                    elif body["segment_start_event_count"] == anchor["event_count"]:
                        if live_count < body["segment_event_count"]:
                            raise AgentGuardError("Live MCP policy ledger was truncated before the signed checkpoint")
                        prefix = b"".join(live_raw.splitlines(keepends=True)[: body["segment_event_count"]])
                        _verify_policy_checkpoint_raw(body, prefix, key)
                    else:
                        raise AgentGuardError("Checkpoint belongs to an archived MCP policy segment; provide its ledger path")
        return {
            "valid": True,
            "event_count": body["event_count"],
            "last_event_hmac_sha256": body["last_event_hmac_sha256"],
            "message": "Signed MCP policy checkpoint matches the verified decision history.",
        }
    except (AgentGuardError, OSError, TypeError, ValueError) as exc:
        return {"valid": False, "error": str(exc)}



def verify_mcp_policy_archive_chain(
    project_root: Path, segments: Tuple[Tuple[Path, Path], ...]
) -> Dict[str, Any]:
    """Verify an ordered set of archived policy segments and its active continuation.

    Each segment is supplied as ``(archive_jsonl, signed_checkpoint_json)`` in chronological
    order. The first segment must start at the zero anchor; every later segment must begin
    exactly at the preceding checkpoint boundary.
    """
    root = Path(project_root).resolve()
    try:
        if not isinstance(segments, (list, tuple)) or not segments:
            raise AgentGuardError("Provide at least one archived MCP policy segment/checkpoint pair")
        normalized = []
        seen_paths: set[Path] = set()
        for item in segments:
            if not isinstance(item, (list, tuple)) or len(item) != 2:
                raise AgentGuardError("Each MCP policy archive segment must contain an archive and checkpoint path")
            archive = _policy_external_destination(root, Path(item[0]), "MCP policy archive")
            checkpoint = _policy_external_destination(root, Path(item[1]), "MCP policy checkpoint")
            if archive == checkpoint or archive in seen_paths or checkpoint in seen_paths:
                raise AgentGuardError("MCP policy archive chain contains duplicate or colliding paths")
            seen_paths.update((archive, checkpoint))
            normalized.append((archive, checkpoint))

        _, key_path, lock_path = _cache_paths(root)
        with _PROCESS_LOCK:
            with _exclusive_lock(lock_path):
                key = _load_or_create_key(key_path, create=False)
                _read_ledger_for_update(root, key)
                expected_count = 0
                expected_id = None
                expected_hmac = _ZERO_HMAC
                archived_events = 0
                verified = []
                for index, (archive, checkpoint) in enumerate(normalized, 1):
                    record = _read_json_record(checkpoint, "MCP policy archive checkpoint")
                    body = _decode_policy_checkpoint(record, key)
                    if (
                        body["segment_start_event_count"] != expected_count
                        or body["segment_start_event_id"] != expected_id
                        or body["segment_start_event_hmac_sha256"] != expected_hmac
                    ):
                        raise AgentGuardError(
                            "MCP policy archive chain is discontinuous or out of order at segment {0}".format(index)
                        )
                    raw = _read_external_policy_ledger(archive)
                    count, _, _ = _verify_policy_checkpoint_raw(body, raw, key)
                    if count < 1:
                        raise AgentGuardError("Archived MCP policy segment must contain at least one decision")
                    archived_events += count
                    expected_count = body["event_count"]
                    expected_id = body["last_event_id"]
                    expected_hmac = body["last_event_hmac_sha256"]
                    verified.append({
                        "segment": index,
                        "events": count,
                        "event_count": expected_count,
                        "last_event_hmac_sha256": expected_hmac,
                    })

                _, active_raw, anchor, active_count, _, _ = _read_policy_state_locked(root, key)
                if (
                    anchor["event_count"] != expected_count
                    or anchor["last_event_id"] != expected_id
                    or anchor["last_event_hmac_sha256"] != expected_hmac
                ):
                    raise AgentGuardError("Active MCP policy anchor does not continue the supplied archive chain")
                total = expected_count + active_count
        return {
            "valid": True,
            "segments": verified,
            "archived_events": archived_events,
            "active_events": active_count,
            "total_events": total,
            "message": "All MCP policy archives, signed checkpoints and the active continuation form one verified chain.",
        }
    except (AgentGuardError, OSError, TypeError, ValueError, KeyError) as exc:
        return {"valid": False, "error": str(exc)}


def archive_mcp_policy_log(
    project_root: Path, archive_path: Path, checkpoint_path: Path
) -> Dict[str, Any]:
    """Archive and rotate the active MCP policy segment without breaking its HMAC chain."""
    root = Path(project_root).resolve()
    archive = _policy_external_destination(root, Path(archive_path), "MCP policy archive")
    checkpoint = _policy_external_destination(root, Path(checkpoint_path), "MCP policy checkpoint")
    if archive == checkpoint:
        raise AgentGuardError("MCP policy archive and checkpoint must use different paths")
    for destination in (archive, checkpoint):
        if not destination.parent.is_dir():
            raise AgentGuardError("MCP policy archive/checkpoint directories must already exist")
        if destination.exists():
            raise AgentGuardError("Refusing to overwrite an existing MCP policy archive or checkpoint")
    _, key_path, lock_path = _cache_paths(root)
    with _PROCESS_LOCK:
        with _exclusive_lock(lock_path):
            key = _load_or_create_key(key_path, create=False)
            _read_ledger_for_update(root, key)
            return _archive_policy_locked(root, key, archive, checkpoint)


def record_mcp_tool_policy_decision(
    project_root: Path,
    agent_id: str,
    session_id: str,
    profile: str,
    tool_name: str,
    decision: str,
    reason: str,
    config_override: Optional[Dict[str, Any]] = None,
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
            _, existing, anchor, _, previous_hmac, _ = _read_policy_state_locked(root, key)
            previous = previous_hmac or anchor["last_event_hmac_sha256"]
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
                "previous_event_hmac_sha256": previous,
            }
            signature = hmac.new(key, _canonical_json(body), hashlib.sha256).hexdigest()
            event = dict(body)
            event["event_hmac_sha256"] = signature
            encoded = _canonical_json(event) + b"\n"
            if len(encoded) > MAX_AUDIT_LOG_BYTES:
                raise AgentGuardError("A single MCP policy decision exceeds the configured ledger segment size limit")
            if len(existing) + len(encoded) > MAX_AUDIT_LOG_BYTES:
                try:
                    from fvk.config import FVKConfigError, load_config
                    config = config_override if config_override is not None else load_config(root)
                    configured_dir = config["agent_guard"].get("policy_archive_dir")
                except FVKConfigError as exc:
                    raise AgentGuardError("Invalid MCP policy archive configuration; refusing the tool call") from exc
                if not configured_dir:
                    raise AgentGuardError(
                        "MCP policy audit ledger would exceed 16 MiB; configure agent_guard.policy_archive_dir "
                        "to an existing external archive directory or archive the segment before forwarding more calls"
                    )
                archive_dir = _configured_policy_archive_dir(root, configured_dir)
                _auto_archive_policy_locked(root, key, archive_dir)
                # Rotation preserves the previous HMAC at the new signed anchor.
                _, rotated_raw, rotated_anchor, rotated_count, rotated_hmac, _ = _read_policy_state_locked(root, key)
                if rotated_raw or rotated_count:
                    raise AgentGuardError("MCP policy automatic rotation did not create an empty active segment")
                if (rotated_hmac or rotated_anchor["last_event_hmac_sha256"]) != previous:
                    raise AgentGuardError("MCP policy automatic rotation changed the active chain boundary")
                if len(encoded) > MAX_AUDIT_LOG_BYTES:
                    raise AgentGuardError("A single MCP policy decision exceeds the segment size limit after rotation")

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
    """Verify the active MCP policy segment and its signed global chain anchor."""
    root = Path(project_root).resolve()
    _, key_path, lock_path = _cache_paths(root)
    policy_path = _policy_path(root)
    anchor_path = _policy_state_path(root, "agent-mcp-policy.anchor.json")
    backup_path = _policy_state_path(root, _POLICY_ROTATION_BACKUP)
    journal_path = _policy_state_path(root, "agent-mcp-policy.rotation.json")
    try:
        with _PROCESS_LOCK:
            with _exclusive_lock(lock_path):
                state_exists = any(path.exists() or path.is_symlink() for path in (
                    policy_path, anchor_path, backup_path, journal_path
                ))
                if not state_exists:
                    return {
                        "valid": True, "events": 0, "active_events": 0, "total_events": 0,
                        "allow": 0, "deny": 0, "statistics_scope": "active_segment",
                        "message": "No MCP policy decisions recorded.",
                    }
                key = _load_or_create_key(key_path, create=False)
                _, raw, anchor, count, _, _ = _read_policy_state_locked(root, key)
                events = [json.loads(line.decode("utf-8")) for line in raw.splitlines()]
        decisions = Counter(event["decision"] for event in events)
        reasons = Counter(event["reason"] for event in events)
        profiles = Counter(event["profile"] for event in events)
        total = anchor["event_count"] + count
        return {
            "valid": True,
            "events": count,
            "active_events": count,
            "total_events": total,
            "allow": decisions.get("allow", 0),
            "deny": decisions.get("deny", 0),
            "statistics_scope": "active_segment",
            "reasons": dict(sorted(reasons.items())),
            "profiles": dict(sorted(profiles.items())),
            "message": "Active MCP policy segment and signed global chain anchor are valid.",
        }
    except (AgentGuardError, OSError, TypeError, ValueError) as exc:
        return {"valid": False, "events": 0, "active_events": 0, "total_events": 0, "error": str(exc)}



def summarize_agent_guard_audit(project_root: Path) -> Dict[str, Any]:
    """Return verified aggregate counts without returning payloads or raw tool names."""
    from fvk.agent_guard import _read_ledger_for_update, _recover_rotation

    root = Path(project_root).resolve()
    log_path, key_path, lock_path = _cache_paths(root)
    policy_path = _policy_path(root)
    policy_anchor_path = _policy_state_path(root, "agent-mcp-policy.anchor.json")
    policy_backup_path = _policy_state_path(root, _POLICY_ROTATION_BACKUP)
    policy_journal_path = _policy_state_path(root, "agent-mcp-policy.rotation.json")
    guard_events = []
    policy_events = []
    policy_total = 0
    try:
        with _PROCESS_LOCK:
            with _exclusive_lock(lock_path):
                has_guard = log_path.exists() or log_path.is_symlink()
                has_policy = any(path.exists() or path.is_symlink() for path in (
                    policy_path, policy_anchor_path, policy_backup_path, policy_journal_path
                ))
                if has_policy and not has_guard:
                    raise AgentGuardError("Agent Guard core audit ledger is missing while MCP policy state exists")
                if has_guard or has_policy:
                    key = _load_or_create_key(key_path, create=False)
                    if has_guard:
                        _recover_rotation(root, key)
                        _, raw, _, _, _, _ = _read_ledger_for_update(root, key)
                        guard_events = [json.loads(line.decode("utf-8")) for line in raw.splitlines()]
                    if has_policy:
                        _, policy_raw, policy_anchor, policy_count, _, _ = _read_policy_state_locked(root, key)
                        policy_events = [json.loads(line.decode("utf-8")) for line in policy_raw.splitlines()]
                        policy_total = policy_anchor["event_count"] + policy_count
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
                "active_events": len(policy_events),
                "total_events": policy_total,
                "statistics_scope": "active_segment",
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
    policy_checkpoint_output: Optional[Path] = None,
) -> Dict[str, Any]:
    """Export verified active ledgers and a signed companion checkpoint for the MCP segment."""
    root = Path(project_root).resolve()
    audit_path = _external_destination(root, Path(audit_output), "Agent Guard audit export")
    policy_path = _policy_external_destination(root, Path(policy_output), "MCP policy audit export") if policy_output else None
    if policy_path is not None:
        requested_checkpoint = policy_checkpoint_output or Path(str(policy_path) + ".checkpoint.json")
        policy_checkpoint = _policy_external_destination(root, Path(requested_checkpoint), "MCP policy checkpoint export")
    else:
        if policy_checkpoint_output is not None:
            raise AgentGuardError("A policy checkpoint export requires --policy-out")
        policy_checkpoint = None
    declared_destinations = [
        path for path in (audit_path, policy_path, policy_checkpoint) if path is not None
    ]
    if len(set(declared_destinations)) != len(declared_destinations):
        raise AgentGuardError("Audit ledger and checkpoint exports must use different destinations")
    destinations = [path for path in (audit_path, policy_path) if path is not None]
    for destination in destinations:
        if not destination.parent.is_dir():
            raise AgentGuardError("Audit export directory must already exist")
        if destination.exists() and not overwrite:
            raise AgentGuardError("Refusing to overwrite an existing audit export")

    _, key_path, lock_path = _cache_paths(root)
    with _PROCESS_LOCK:
        with _exclusive_lock(lock_path):
            key = _load_or_create_key(key_path, create=False)
            from fvk.agent_guard import _read_ledger_for_update, _recover_rotation
            _recover_rotation(root, key)
            _, audit_raw, _, audit_count, _, _ = _read_ledger_for_update(root, key)
            policy_raw = b""
            policy_count = 0
            policy_checkpoint_raw = None
            if policy_path is not None:
                _, policy_raw, anchor, policy_count, last_hmac, last_id = _read_policy_state_locked(root, key)
                if anchor["event_count"] + policy_count:
                    checkpoint_body = _policy_checkpoint_body(
                        policy_raw, key, anchor, policy_count, last_hmac, last_id
                    )
                    policy_checkpoint_raw = _canonical_json(
                        _sign_record(checkpoint_body, key, "checkpoint_hmac_sha256")
                    ) + b"\n"

            def read_old_export(path: Path, label: str, limit: int) -> Optional[bytes]:
                if not overwrite:
                    return None
                if path.is_symlink():
                    raise AgentGuardError("Refusing to overwrite a symlinked {0} export".format(label))
                if not path.exists():
                    return None
                metadata = path.stat()
                if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > limit:
                    raise AgentGuardError("Existing {0} export is not regular or exceeds its size limit".format(label))
                descriptor = _open_nofollow(path, os.O_RDONLY)
                try:
                    chunks = []
                    remaining = limit + 1
                    while remaining:
                        chunk = os.read(descriptor, min(64 * 1024, remaining))
                        if not chunk:
                            break
                        chunks.append(chunk)
                        remaining -= len(chunk)
                    raw = b"".join(chunks)
                    if len(raw) > limit:
                        raise AgentGuardError("Existing {0} export exceeds its size limit".format(label))
                    return raw
                finally:
                    os.close(descriptor)

            old_values = {
                audit_path: read_old_export(audit_path, "Agent Guard", MAX_AUDIT_LOG_BYTES),
            }
            if policy_path is not None:
                old_values[policy_path] = read_old_export(policy_path, "MCP policy", MAX_AUDIT_LOG_BYTES)
                if policy_checkpoint is not None and policy_checkpoint_raw is not None:
                    if policy_checkpoint.exists() and not overwrite:
                        raise AgentGuardError("Refusing to overwrite an existing MCP policy checkpoint export")
                    old_values[policy_checkpoint] = read_old_export(
                        policy_checkpoint, "MCP policy checkpoint", 1_000_000
                    )
            payloads = [(audit_path, audit_raw)]
            if policy_path is not None:
                payloads.append((policy_path, policy_raw))
                if policy_checkpoint is not None and policy_checkpoint_raw is not None:
                    payloads.append((policy_checkpoint, policy_checkpoint_raw))
            attempted = []
            try:
                for destination, raw in payloads:
                    attempted.append(destination)
                    _atomic_private_write(destination, raw, overwrite=overwrite)
            except Exception:
                if overwrite:
                    try:
                        for destination in reversed(attempted):
                            previous = old_values[destination]
                            if previous is None:
                                destination.unlink(missing_ok=True)
                            else:
                                _atomic_private_write(destination, previous, overwrite=True)
                    except OSError as restore_error:
                        raise AgentGuardError(
                            "Audit export failed and the previous output set could not be fully restored"
                        ) from restore_error
                raise
    return {
        "valid": True,
        "agent_guard_events": audit_count,
        "policy_events": policy_count,
        "audit_path": str(audit_path),
        "policy_path": str(policy_path) if policy_path is not None else None,
        "policy_checkpoint_path": (
            str(policy_checkpoint) if policy_checkpoint is not None and policy_checkpoint_raw is not None else None
        ),
        "message": "Verified payload-free audit ledgers and their MCP policy segment checkpoint exported.",
    }


__all__ = [
    "POLICY_EVENT_SCHEMA",
    "record_mcp_tool_policy_decision",
    "create_mcp_policy_checkpoint",
    "verify_mcp_policy_checkpoint",
    "verify_mcp_policy_archive_chain",
    "archive_mcp_policy_log",
    "verify_mcp_tool_policy_log",
    "summarize_agent_guard_audit",
    "export_agent_guard_audit",
]
