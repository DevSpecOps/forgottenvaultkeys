"""Local, zero-dependency security gate and tamper-evident audit ledger for AI agents."""

from __future__ import annotations

import errno
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, Optional, Tuple

from fvk.config import FVKConfigError, load_config
from fvk.scanner import scan_content

EVENT_SCHEMA = "fvk.agent-guard.event.v1"
SUPPORTED_STAGES = ("input_context", "tool_arguments", "tool_result", "command_output", "mcp_request", "mcp_response")
MAX_AUDIT_LOG_BYTES = 16 * 1024 * 1024
LOCK_WAIT_SECONDS = 60.0
LOCK_INCOMPLETE_GRACE_SECONDS = 10.0
LOCK_OWNER_UNLINK_RETRY_SECONDS = 2.0
LOCK_OWNER_UNLINK_POLL_SECONDS = 0.01
_ZERO_HMAC = "0" * 64
_LABEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/@+-]{0,63}\Z")
_PROCESS_LOCK = threading.RLock()


class AgentGuardError(RuntimeError):
    """Raised when an agent payload cannot be safely inspected or audited."""


def _canonical_json(value: Dict[str, Any]) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise AgentGuardError("Audit event contains invalid JSON values") from exc


def _safe_label(value: Optional[str], field: str, default: str) -> str:
    if value is None or value == "":
        return default
    if not isinstance(value, str) or not _LABEL_RE.fullmatch(value):
        raise AgentGuardError("{0} must be 1-64 safe ASCII identifier characters".format(field))
    return value


def _cache_paths(project_root: Path) -> Tuple[Path, Path, Path]:
    root = project_root.resolve()
    if not root.is_dir():
        raise AgentGuardError("Project root is not a directory")
    cache = root / ".fvk-cache"
    if cache.is_symlink():
        raise AgentGuardError("Refusing to use a symlink as the FVK cache directory")
    try:
        cache.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name != "nt":
            os.chmod(str(cache), 0o700)
    except OSError as exc:
        raise AgentGuardError("Cannot prepare the private FVK cache directory: {0}".format(exc)) from exc
    return cache / "agent-guard.jsonl", cache / "agent-guard.key", cache / "agent-guard.lock"


def _open_nofollow(path: Path, flags: int, mode: int = 0o600) -> int:
    if path.is_symlink():
        raise AgentGuardError("Refusing to open a symlinked Agent Guard state file")
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    binary = getattr(os, "O_BINARY", 0)
    try:
        # Windows CRT defaults to text mode unless O_BINARY is explicit. A
        # random HMAC key can contain 0x0A, which text mode expands to CRLF.
        return os.open(str(path), flags | nofollow | binary, mode)
    except OSError as exc:
        raise AgentGuardError("Cannot safely open the local Agent Guard state file: {0}".format(exc)) from exc


def _load_or_create_key(key_path: Path, create: bool = True) -> bytes:
    flags = os.O_RDONLY
    try:
        descriptor = _open_nofollow(key_path, flags)
    except AgentGuardError as open_error:
        if not create or key_path.exists() or key_path.is_symlink():
            raise
        try:
            descriptor = _open_nofollow(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except AgentGuardError:
            if key_path.exists():
                descriptor = _open_nofollow(key_path, flags)
            else:
                raise open_error from None
        else:
            key = secrets.token_bytes(32)
            try:
                written = os.write(descriptor, key)
                if written != len(key):
                    raise AgentGuardError("Could not write the complete Agent Guard key")
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            return key

    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size != 32:
            raise AgentGuardError("Agent Guard key file is not a valid 32-byte regular file")
        if os.name != "nt":
            if metadata.st_mode & 0o077:
                try:
                    os.fchmod(descriptor, 0o600)
                except OSError as exc:
                    raise AgentGuardError("Agent Guard key permissions are too broad") from exc
        key = os.read(descriptor, 33)
        if len(key) != 32:
            raise AgentGuardError("Agent Guard key file has an invalid length")
        return key
    finally:
        os.close(descriptor)


def _pid_is_alive(pid: int) -> Optional[bool]:
    """Return False only when the OS confirms that a PID no longer exists."""
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError as exc:
        if exc.errno == errno.ESRCH or getattr(exc, "winerror", None) in {6, 87}:
            return False
        return None
    return True


def _read_lock_owner(owner_path: Path) -> Optional[Dict[str, Any]]:
    if owner_path.is_symlink() or not owner_path.exists():
        return None
    try:
        metadata = owner_path.stat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > 1024:
            return None
        data = json.loads(owner_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return None
    if not isinstance(data, dict):
        return None
    pid = data.get("pid")
    token = data.get("token")
    if isinstance(pid, bool) or not isinstance(pid, int) or not isinstance(token, str):
        return None
    if not re.fullmatch(r"[0-9a-f]{32}", token):
        return None
    return {"pid": pid, "token": token}


def _unlink_lock_owner(owner_path: Path) -> None:
    """Remove a lock marker, tolerating brief Windows reader-handle sharing violations."""
    deadline = time.monotonic() + LOCK_OWNER_UNLINK_RETRY_SECONDS
    while True:
        try:
            owner_path.unlink()
            return
        except PermissionError as exc:
            # Competing Windows processes read owner.json while waiting for the
            # atomic-mkdir lock. Windows may briefly reject unlink while one of
            # those read handles is still closing; retry only that exact error.
            if getattr(exc, "winerror", None) != 32 or time.monotonic() >= deadline:
                raise
            time.sleep(LOCK_OWNER_UNLINK_POLL_SECONDS)


def _try_remove_stale_lock(lock_path: Path, owner_path: Path) -> bool:
    """Remove a lock only when its owner PID is confirmed dead or its marker is abandoned."""
    try:
        try:
            metadata = os.lstat(str(lock_path))
        except FileNotFoundError:
            # Another process may have released the lock between our failed
            # mkdir() and this stale-lock check. Retry acquisition in caller.
            return True
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
            raise AgentGuardError("Agent Guard lock path is not a regular lock directory")
        owner = _read_lock_owner(owner_path)
        if owner is not None:
            alive = _pid_is_alive(owner["pid"])
            if alive is not False:
                return False
            _unlink_lock_owner(owner_path)
            lock_path.rmdir()
            return True
        age = max(0.0, time.time() - metadata.st_mtime)
        if age < LOCK_INCOMPLETE_GRACE_SECONDS:
            return False
        entries = list(lock_path.iterdir())
        if entries:
            raise AgentGuardError("Agent Guard lock directory has an invalid or unexpected owner marker")
        lock_path.rmdir()
        return True
    except FileNotFoundError:
        return True
    except OSError:
        return False


@contextmanager
def _exclusive_lock(lock_path: Path) -> Iterator[None]:
    """Cross-process lock using atomic mkdir, including shared/virtual filesystems."""
    if lock_path.is_symlink():
        raise AgentGuardError("Refusing to use a symlinked Agent Guard lock directory")
    owner_path = lock_path / "owner.json"
    token = secrets.token_hex(16)
    deadline = time.monotonic() + LOCK_WAIT_SECONDS
    acquired = False

    while not acquired:
        try:
            os.mkdir(str(lock_path), 0o700)
            try:
                if os.name != "nt":
                    os.chmod(str(lock_path), 0o700)
                descriptor = _open_nofollow(owner_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                try:
                    owner_payload = _canonical_json({"pid": os.getpid(), "token": token})
                    view = memoryview(owner_payload)
                    while view:
                        count = os.write(descriptor, view)
                        if count <= 0:
                            raise AgentGuardError("Could not write the Agent Guard lock owner marker")
                        view = view[count:]
                    os.fsync(descriptor)
                finally:
                    os.close(descriptor)
                acquired = True
            except Exception:
                try:
                    if owner_path.exists() and not owner_path.is_symlink():
                        _unlink_lock_owner(owner_path)
                    lock_path.rmdir()
                except OSError:
                    pass
                raise
        except FileExistsError:
            try:
                metadata = os.lstat(str(lock_path))
            except FileNotFoundError:
                # The owner may have released the lock just after our mkdir collision.
                continue
            if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
                raise AgentGuardError("Agent Guard lock path exists but is not a lock directory") from None
            _try_remove_stale_lock(lock_path, owner_path)
            if time.monotonic() >= deadline:
                raise AgentGuardError(
                    "Timed out waiting for the Agent Guard audit lock; inspect the lock owner before removing it"
                ) from None
            time.sleep(0.02)
        except OSError as exc:
            raise AgentGuardError("Cannot create the Agent Guard audit lock: {0}".format(exc)) from exc

    try:
        yield
    finally:
        lock_owner = _read_lock_owner(owner_path)
        if lock_owner is None or lock_owner.get("pid") != os.getpid() or lock_owner.get("token") != token:
            raise AgentGuardError("Agent Guard lock ownership changed before release")
        try:
            _unlink_lock_owner(owner_path)
            lock_path.rmdir()
        except OSError as exc:
            raise AgentGuardError("Cannot safely release the Agent Guard audit lock: {0}".format(exc)) from exc


def _verify_bytes(
    raw: bytes, key: bytes, initial_previous: str = _ZERO_HMAC
) -> Tuple[int, Optional[str], Optional[str]]:
    if not raw:
        return 0, None, None
    if not raw.endswith(b"\n"):
        raise AgentGuardError("Audit log ends with an incomplete JSONL event")
    previous = initial_previous
    event_ids = set()
    events = 0
    last_event_id = None
    required = {
        "schema",
        "schema_version",
        "event_id",
        "timestamp_utc",
        "event_type",
        "agent_id",
        "session_id",
        "stage",
        "mode",
        "decision",
        "finding_count",
        "finding_ids",
        "rule_ids",
        "payload_hmac_sha256",  # fvk:ignore reason="HMAC event schema field name, not a credential value"
        "previous_event_hmac_sha256",
        "event_hmac_sha256",
    }
    for number, line in enumerate(raw.splitlines(), start=1):
        try:
            def reject_duplicate_keys(pairs):
                item = {}
                for name, value in pairs:
                    if name in item:
                        raise ValueError("duplicate JSON key")
                    item[name] = value
                return item

            event = json.loads(line.decode("utf-8"), object_pairs_hook=reject_duplicate_keys)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise AgentGuardError("Audit log contains invalid JSON at line {0}".format(number)) from exc
        if not isinstance(event, dict) or set(event) != required:
            raise AgentGuardError("Audit log event schema mismatch at line {0}".format(number))
        if (
            event.get("schema") != EVENT_SCHEMA
            or type(event.get("schema_version")) is not int
            or event.get("schema_version") != 1
        ):
            raise AgentGuardError("Unsupported audit log schema at line {0}".format(number))
        if event.get("event_type") != "agent_payload_inspected":
            raise AgentGuardError("Unsupported audit event type at line {0}".format(number))
        event_id = event.get("event_id")
        if not isinstance(event_id, str) or not re.fullmatch(r"[0-9a-f]{32}", event_id) or event_id in event_ids:
            raise AgentGuardError("Invalid or duplicate audit event ID at line {0}".format(number))
        stage = event.get("stage")
        mode = event.get("mode")
        if (
            not isinstance(stage, str)
            or stage not in SUPPORTED_STAGES
            or not isinstance(mode, str)
            or mode not in {"block", "warn", "audit"}
        ):
            raise AgentGuardError("Invalid stage or mode in audit event at line {0}".format(number))
        if not isinstance(event.get("agent_id"), str) or not _LABEL_RE.fullmatch(event["agent_id"]):
            raise AgentGuardError("Invalid agent identifier in audit event at line {0}".format(number))
        if not isinstance(event.get("session_id"), str) or not _LABEL_RE.fullmatch(event["session_id"]):
            raise AgentGuardError("Invalid session identifier in audit event at line {0}".format(number))
        try:
            timestamp = datetime.fromisoformat(event["timestamp_utc"].replace("Z", "+00:00"))
            if timestamp.tzinfo is None or timestamp.utcoffset() != timezone.utc.utcoffset(timestamp):
                raise ValueError("timestamp must be UTC")
        except (AttributeError, TypeError, ValueError) as exc:
            raise AgentGuardError("Invalid UTC timestamp in audit event at line {0}".format(number)) from exc
        count = event.get("finding_count")
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            raise AgentGuardError("Invalid finding count in audit event at line {0}".format(number))
        finding_ids = event.get("finding_ids")
        rule_ids = event.get("rule_ids")
        if (
            not isinstance(finding_ids, list)
            or not all(isinstance(item, str) and re.fullmatch(r"[0-9a-f]{12}", item) for item in finding_ids)
            or len(set(finding_ids)) != len(finding_ids)
            or not isinstance(rule_ids, list)
            or not all(isinstance(item, str) and re.fullmatch(r"FVK-[A-Z0-9-]+", item) for item in rule_ids)
            or len(set(rule_ids)) != len(rule_ids)
            or (bool(count) and not rule_ids)
        ):
            raise AgentGuardError("Invalid finding metadata in audit event at line {0}".format(number))
        if count < len(finding_ids) or bool(count) != bool(finding_ids):
            raise AgentGuardError("Inconsistent finding count in audit event at line {0}".format(number))
        decision = event.get("decision")
        expected_decisions = {
            "block": "block" if count else "allow",
            "warn": "warn" if count else "allow",
            "audit": "allow",
        }
        if decision != expected_decisions[event["mode"]]:
            raise AgentGuardError("Inconsistent policy decision in audit event at line {0}".format(number))
        payload_mac = event.get("payload_hmac_sha256")  # fvk:ignore reason="HMAC event schema metadata lookup"
        previous_mac = event.get("previous_event_hmac_sha256")
        if not isinstance(payload_mac, str) or not re.fullmatch(r"[0-9a-f]{64}", payload_mac):
            raise AgentGuardError("Invalid payload HMAC in audit event at line {0}".format(number))
        if not isinstance(previous_mac, str) or not re.fullmatch(r"[0-9a-f]{64}", previous_mac):
            raise AgentGuardError("Invalid previous-event HMAC in audit event at line {0}".format(number))
        if event.get("previous_event_hmac_sha256") != previous:
            raise AgentGuardError("Audit chain link mismatch at line {0}".format(number))
        signature = event.get("event_hmac_sha256")
        if not isinstance(signature, str) or not re.fullmatch(r"[0-9a-f]{64}", signature):
            raise AgentGuardError("Invalid event authentication code at line {0}".format(number))
        body = {name: value for name, value in event.items() if name != "event_hmac_sha256"}
        expected = hmac.new(key, _canonical_json(body), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature, expected):
            raise AgentGuardError("Audit event authentication failed at line {0}".format(number))
        event_ids.add(event_id)
        previous = signature
        last_event_id = event_id
        events += 1
    return events, previous if events else None, last_event_id


def _append_audit_event(
    project_root: Path,
    body: Dict[str, Any],
    payload_bytes: bytes,
) -> str:
    log_path, key_path, lock_path = _cache_paths(project_root)
    with _PROCESS_LOCK:
        with _exclusive_lock(lock_path):
            try:
                if log_path.is_symlink():
                    raise AgentGuardError("Refusing to append to a symlinked Agent Guard audit log")
                log_exists = log_path.exists()
                key_exists = key_path.exists() or key_path.is_symlink()
                anchor_path = _cache_state_path(project_root, "agent-guard.anchor.json")
                journal_path = _cache_state_path(project_root, "agent-guard.rotation.json")
                backup_path = _cache_state_path(project_root, _ROTATION_BACKUP)
                recovery_state_exists = any(
                    path.exists() or path.is_symlink()
                    for path in (anchor_path, journal_path, backup_path)
                )
                if log_exists and not key_exists:
                    raise AgentGuardError(
                        "Agent Guard audit key is missing; refusing to create a replacement for an existing log"
                    )
                if not key_exists and recovery_state_exists:
                    raise AgentGuardError(
                        "Agent Guard audit key is missing; refusing to replace an authenticated recovery state"
                    )
                rotation_pending = journal_path.exists() or journal_path.is_symlink()
                if not log_exists and key_exists and not rotation_pending:
                    raise AgentGuardError(
                        "Agent Guard key exists but audit log is missing; refusing to start a replacement chain"
                    )
                key = _load_or_create_key(key_path, create=not key_exists)
                _recover_rotation(project_root, key)
                anchor = _read_anchor(project_root, key)
                log_exists = log_path.exists()
                if log_exists:
                    metadata = log_path.stat()
                    if metadata.st_size == 0 and anchor["event_count"] == 0:
                        raise AgentGuardError(
                            "Agent Guard audit log is empty while its key exists; refusing to restart the chain"
                        )
                    if not stat.S_ISREG(metadata.st_mode):
                        raise AgentGuardError("Agent Guard audit log is not a regular file")
                    if metadata.st_size > MAX_AUDIT_LOG_BYTES:
                        raise AgentGuardError(
                            "Agent Guard audit log exceeded 16 MiB; archive it after successful verification"
                        )
                    existing = log_path.read_bytes()
                else:
                    if anchor["event_count"]:
                        raise AgentGuardError("Agent Guard active audit segment is missing after rotation")
                    existing = b""
            except OSError as exc:
                raise AgentGuardError("Cannot read the Agent Guard audit log: {0}".format(exc)) from exc
            _, previous, _ = _verify_bytes(existing, key, anchor["last_event_hmac_sha256"])
            event_body = dict(body)
            event_body["payload_hmac_sha256"] = hmac.new(key, payload_bytes, hashlib.sha256).hexdigest()  # fvk:ignore reason="HMAC metadata field assignment; value is computed digest"
            event_body["previous_event_hmac_sha256"] = previous or anchor["last_event_hmac_sha256"]
            signature = hmac.new(key, _canonical_json(event_body), hashlib.sha256).hexdigest()
            event = dict(event_body)
            event["event_hmac_sha256"] = signature
            encoded = _canonical_json(event) + b"\n"
            if len(existing) + len(encoded) > MAX_AUDIT_LOG_BYTES:
                raise AgentGuardError(
                    "Agent Guard audit log would exceed 16 MiB; archive it after successful verification"
                )
            flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
            descriptor = _open_nofollow(log_path, flags, 0o600)
            try:
                if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                    raise AgentGuardError("Agent Guard audit log is not a regular file")
                if os.name != "nt":
                    os.fchmod(descriptor, 0o600)
                view = memoryview(encoded)
                while view:
                    count = os.write(descriptor, view)
                    if count <= 0:
                        raise AgentGuardError("Could not append the complete Agent Guard audit event")
                    view = view[count:]
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
    return event["event_id"]



_ANCHOR_SCHEMA = "fvk.agent-guard.anchor.v1"
_CHECKPOINT_SCHEMA = "fvk.agent-guard.checkpoint.v1"
_ROTATION_SCHEMA = "fvk.agent-guard.rotation.v1"
_ROTATION_BACKUP = "agent-guard.rotation.jsonl"
_CHECKPOINT_KEY_CONTEXT = b"fvk.agent-guard.checkpoint-key.v1"


def _cache_state_path(project_root: Path, filename: str) -> Path:
    return project_root.resolve() / ".fvk-cache" / filename


def _sign_record(body: Dict[str, Any], key: bytes, signature_name: str) -> Dict[str, Any]:
    record = dict(body)
    record[signature_name] = hmac.new(key, _canonical_json(body), hashlib.sha256).hexdigest()
    return record


def _verify_signed_record(
    record: Any, key: bytes, signature_name: str, expected_schema: str
) -> Dict[str, Any]:
    if not isinstance(record, dict) or record.get("schema") != expected_schema:
        raise AgentGuardError("Unsupported Agent Guard integrity metadata schema")
    signature = record.get(signature_name)
    if not isinstance(signature, str) or not re.fullmatch(r"[0-9a-f]{64}", signature):
        raise AgentGuardError("Invalid Agent Guard integrity metadata signature")
    body = {name: value for name, value in record.items() if name != signature_name}
    expected = hmac.new(key, _canonical_json(body), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected):
        raise AgentGuardError("Agent Guard integrity metadata authentication failed")
    return body


def _read_json_record(path: Path, label: str) -> Dict[str, Any]:
    if path.is_symlink():
        raise AgentGuardError("Refusing to read a symlinked {0}".format(label))
    try:
        metadata = path.stat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > 1_000_000:
            raise AgentGuardError("{0} is not a regular file or exceeds the size limit".format(label))
        raw = path.read_bytes()
    except OSError as exc:
        raise AgentGuardError("Cannot read {0}: {1}".format(label, exc)) from exc

    def reject_duplicate_keys(pairs):
        item = {}
        for name, value in pairs:
            if name in item:
                raise ValueError("duplicate JSON key")
            item[name] = value
        return item

    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=reject_duplicate_keys)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise AgentGuardError("{0} contains invalid JSON".format(label)) from exc
    if not isinstance(value, dict):
        raise AgentGuardError("{0} must contain a JSON object".format(label))
    return value


def _atomic_private_write(path: Path, raw: bytes, overwrite: bool) -> None:
    """Atomically write a private file in the destination directory."""
    parent = path.parent
    if not parent.is_dir():
        raise AgentGuardError("Destination directory does not exist: {0}".format(parent))
    if path.is_symlink():
        raise AgentGuardError("Refusing to replace a symlinked integrity file")
    if path.exists() and not overwrite:
        raise AgentGuardError("Refusing to overwrite an existing integrity file")
    temporary = parent / ("." + path.name + "." + uuid.uuid4().hex + ".tmp")
    descriptor = None
    try:
        descriptor = os.open(
            str(temporary), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600
        )
        if os.name != "nt":
            os.fchmod(descriptor, 0o600)
        view = memoryview(raw)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise AgentGuardError("Could not write complete integrity metadata")
            view = view[written:]
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = None
        if overwrite:
            os.replace(str(temporary), str(path))
        else:
            # Hard-linking a same-directory temporary file gives atomic no-clobber semantics.
            os.link(str(temporary), str(path))
            temporary.unlink()
        if os.name != "nt":
            directory_fd = os.open(str(parent), os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
    except OSError as exc:
        raise AgentGuardError("Cannot atomically write integrity file: {0}".format(exc)) from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _default_anchor() -> Dict[str, Any]:
    return {
        "schema": _ANCHOR_SCHEMA,
        "schema_version": 1,
        "event_count": 0,
        "last_event_id": None,
        "last_event_hmac_sha256": _ZERO_HMAC,
    }


def _read_anchor(project_root: Path, key: bytes) -> Dict[str, Any]:
    path = _cache_state_path(project_root, "agent-guard.anchor.json")
    if not path.exists() and not path.is_symlink():
        return _default_anchor()
    record = _read_json_record(path, "Agent Guard segment anchor")
    body = _verify_signed_record(record, key, "anchor_hmac_sha256", _ANCHOR_SCHEMA)
    _validate_anchor_body(body)
    return body


def _write_anchor(project_root: Path, anchor: Dict[str, Any], key: bytes) -> None:
    signed = _sign_record(anchor, key, "anchor_hmac_sha256")
    path = _cache_state_path(project_root, "agent-guard.anchor.json")
    _atomic_private_write(path, _canonical_json(signed) + b"\n", overwrite=True)


def _validate_anchor_body(anchor: Dict[str, Any], allow_empty: bool = True) -> None:
    if set(anchor) != {"schema", "schema_version", "event_count", "last_event_id", "last_event_hmac_sha256"}:
        raise AgentGuardError("Agent Guard segment anchor schema mismatch")
    count = anchor.get("event_count")
    last_id = anchor.get("last_event_id")
    last_hmac = anchor.get("last_event_hmac_sha256")
    if (
        anchor.get("schema") != _ANCHOR_SCHEMA
        or type(anchor.get("schema_version")) is not int
        or anchor["schema_version"] != 1
        or isinstance(count, bool)
        or not isinstance(count, int)
        or count < (0 if allow_empty else 1)
        or (count == 0 and (last_id is not None or last_hmac != _ZERO_HMAC))
        or (count > 0 and (not isinstance(last_id, str) or not re.fullmatch(r"[0-9a-f]{32}", last_id)))
        or not isinstance(last_hmac, str)
        or not re.fullmatch(r"[0-9a-f]{64}", last_hmac)
    ):
        raise AgentGuardError("Invalid Agent Guard segment anchor values")


def _external_destination(project_root: Path, requested: Path, label: str) -> Path:
    """Normalize an external file destination without following a final symlink."""
    raw = Path(requested).expanduser().absolute()
    if raw.is_symlink():
        raise AgentGuardError("Refusing to use a symlink as the {0} destination".format(label))
    destination = raw.parent.resolve() / raw.name
    cache = _cache_state_path(project_root, "agent-guard.jsonl").parent
    if destination == cache or cache in destination.parents:
        raise AgentGuardError("{0} must be stored outside .fvk-cache".format(label))
    return destination


def _read_rotation_journal(project_root: Path, key: bytes) -> Optional[Dict[str, Any]]:
    path = _cache_state_path(project_root, "agent-guard.rotation.json")
    if not path.exists() and not path.is_symlink():
        return None
    record = _read_json_record(path, "Agent Guard rotation journal")
    body = _verify_signed_record(record, key, "transaction_hmac_sha256", _ROTATION_SCHEMA)
    expected = {
        "schema", "schema_version", "old_ledger_sha256", "old_anchor", "new_anchor",
        "archive_path", "checkpoint_path",
    }
    if set(body) != expected or type(body.get("schema_version")) is not int or body["schema_version"] != 1:
        raise AgentGuardError("Agent Guard rotation journal schema mismatch")
    if not isinstance(body.get("old_ledger_sha256"), str) or not re.fullmatch(
        r"[0-9a-f]{64}", body["old_ledger_sha256"]
    ):
        raise AgentGuardError("Invalid Agent Guard rotation ledger digest")
    if not isinstance(body.get("archive_path"), str) or not isinstance(body.get("checkpoint_path"), str):
        raise AgentGuardError("Invalid Agent Guard rotation output paths")
    archive = _external_destination(project_root, Path(body["archive_path"]), "archive")
    checkpoint = _external_destination(project_root, Path(body["checkpoint_path"]), "checkpoint")
    if archive == checkpoint:
        raise AgentGuardError("Agent Guard rotation archive and checkpoint paths collide")

    old_anchor = _verify_signed_record(body["old_anchor"], key, "anchor_hmac_sha256", _ANCHOR_SCHEMA)
    new_anchor = _verify_signed_record(body["new_anchor"], key, "anchor_hmac_sha256", _ANCHOR_SCHEMA)
    _validate_anchor_body(old_anchor)
    _validate_anchor_body(new_anchor, allow_empty=False)
    if new_anchor["event_count"] <= old_anchor["event_count"]:
        raise AgentGuardError("Agent Guard rotation does not advance the global event count")
    return body


def _rotation_outputs_match(
    project_root: Path, journal: Dict[str, Any], key: bytes
) -> bool:
    """Confirm both external rotation artifacts preserve the exact old segment."""
    old_anchor = _verify_signed_record(journal["old_anchor"], key, "anchor_hmac_sha256", _ANCHOR_SCHEMA)
    new_anchor = _verify_signed_record(journal["new_anchor"], key, "anchor_hmac_sha256", _ANCHOR_SCHEMA)
    archive = _external_destination(project_root, Path(journal["archive_path"]), "archive")
    checkpoint = _external_destination(project_root, Path(journal["checkpoint_path"]), "checkpoint")
    try:
        metadata = archive.stat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_AUDIT_LOG_BYTES:
            return False
        raw = archive.read_bytes()
        expected_digest = journal["old_ledger_sha256"]
        if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), expected_digest):
            return False
        count, tail_hmac, tail_id = _verify_bytes(raw, key, old_anchor["last_event_hmac_sha256"])
        if (
            old_anchor["event_count"] + count != new_anchor["event_count"]
            or (tail_hmac or old_anchor["last_event_hmac_sha256"]) != new_anchor["last_event_hmac_sha256"]
            or (tail_id or old_anchor["last_event_id"]) != new_anchor["last_event_id"]
        ):
            return False
        checkpoint_record = _read_json_record(checkpoint, "Agent Guard rotation checkpoint")
        checkpoint_body = _verify_signed_record(
            checkpoint_record, key, "checkpoint_hmac_sha256", _CHECKPOINT_SCHEMA
        )
        return bool(
            checkpoint_body.get("schema_version") == 1
            and checkpoint_body.get("event_count") == new_anchor["event_count"]
            and checkpoint_body.get("segment_start_event_count") == old_anchor["event_count"]
            and checkpoint_body.get("segment_start_event_hmac_sha256") == old_anchor["last_event_hmac_sha256"]
            and checkpoint_body.get("segment_event_count") == count
            and checkpoint_body.get("last_event_id") == new_anchor["last_event_id"]
            and checkpoint_body.get("last_event_hmac_sha256") == new_anchor["last_event_hmac_sha256"]
            and checkpoint_body.get("ledger_size_bytes") == len(raw)
            and checkpoint_body.get("ledger_sha256") == expected_digest
        )
    except (AgentGuardError, OSError, TypeError, ValueError):
        return False


def _recover_rotation(project_root: Path, key: bytes) -> None:
    """Complete or roll back an interrupted archive rotation without losing the old segment."""
    log_path = _cache_state_path(project_root, "agent-guard.jsonl")
    journal_path = _cache_state_path(project_root, "agent-guard.rotation.json")
    backup_path = _cache_state_path(project_root, _ROTATION_BACKUP)
    if log_path.is_symlink():
        raise AgentGuardError("Refusing to recover rotation with a symlinked audit log")
    journal = _read_rotation_journal(project_root, key)
    if journal is None:
        # A previous successfully archived segment may remain as a local recovery
        # copy. Without an authenticated transaction journal it is not active state.
        # Retain it until the next rotation replaces it; never read it on each append.
        return
    try:
        if log_path.exists():
            log_metadata = log_path.stat()
            if not stat.S_ISREG(log_metadata.st_mode) or log_metadata.st_size > MAX_AUDIT_LOG_BYTES:
                raise AgentGuardError("Agent Guard active ledger is not regular or exceeds its size limit")
            raw = log_path.read_bytes()
        else:
            raw = b""
        if backup_path.is_symlink():
            raise AgentGuardError("Refusing to recover from a symlinked rotation backup")
        if backup_path.exists():
            backup_metadata = backup_path.stat()
            if not stat.S_ISREG(backup_metadata.st_mode) or backup_metadata.st_size > MAX_AUDIT_LOG_BYTES:
                raise AgentGuardError("Agent Guard rotation backup is not regular or exceeds its size limit")
            backup_raw = backup_path.read_bytes()
        else:
            backup_raw = None
    except OSError as exc:
        raise AgentGuardError("Cannot recover interrupted Agent Guard rotation") from exc

    expected_digest = journal["old_ledger_sha256"]
    if hmac.compare_digest(hashlib.sha256(raw).hexdigest(), expected_digest):
        # The old ledger is intact: no truncation was committed.
        journal_path.unlink()
        if backup_path.exists():
            backup_path.unlink()
        return

    if not raw:
        if _rotation_outputs_match(project_root, journal, key):
            # Both external artifacts are verified; complete the interrupted rotation.
            if not log_path.exists():
                _atomic_private_write(log_path, b"", overwrite=False)
            _atomic_private_write(
                _cache_state_path(project_root, "agent-guard.anchor.json"),
                _canonical_json(journal["new_anchor"]) + b"\n",
                overwrite=True,
            )
            journal_path.unlink()
            # Keep the backup until the next rotation replaces it. This is an
            # additional local recovery copy, not the authoritative archive.
            return
        if backup_raw is not None and hmac.compare_digest(
            hashlib.sha256(backup_raw).hexdigest(), expected_digest
        ):
            old_anchor = _verify_signed_record(
                journal["old_anchor"], key, "anchor_hmac_sha256", _ANCHOR_SCHEMA
            )
            _verify_bytes(backup_raw, key, old_anchor["last_event_hmac_sha256"])
            _atomic_private_write(log_path, backup_raw, overwrite=True)
            _atomic_private_write(
                _cache_state_path(project_root, "agent-guard.anchor.json"),
                _canonical_json(journal["old_anchor"]) + b"\n",
                overwrite=True,
            )
            journal_path.unlink()
            backup_path.unlink()
            return
        raise AgentGuardError(
            "Interrupted Agent Guard rotation has no verifiable archive pair or recovery copy; manual recovery required"
        )
    raise AgentGuardError("Interrupted Agent Guard rotation has an unexpected ledger state; manual recovery required")


def _read_ledger_for_update(project_root: Path, key: bytes) -> Tuple[Path, bytes, Dict[str, Any], int, Optional[str], Optional[str]]:
    log_path = _cache_state_path(project_root, "agent-guard.jsonl")
    anchor = _read_anchor(project_root, key)
    if log_path.is_symlink():
        raise AgentGuardError("Refusing to read a symlinked Agent Guard audit log")
    if not log_path.exists():
        if anchor["event_count"]:
            raise AgentGuardError("Agent Guard active audit segment is missing after rotation")
        raw = b""
    else:
        metadata = log_path.stat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_AUDIT_LOG_BYTES:
            raise AgentGuardError("Agent Guard audit log is not regular or exceeds its verification limit")
        raw = log_path.read_bytes()
        if not raw and anchor["event_count"] == 0:
            raise AgentGuardError("Agent Guard audit log is empty while its key exists; refusing to restart the chain")
    local_count, last_hmac, last_id = _verify_bytes(raw, key, anchor["last_event_hmac_sha256"])
    return log_path, raw, anchor, local_count, last_hmac, last_id


def _checkpoint_body(
    raw: bytes,
    key: bytes,
    anchor: Dict[str, Any],
    local_count: int,
    last_hmac: Optional[str],
    last_id: Optional[str],
) -> Dict[str, Any]:
    total_count = anchor["event_count"] + local_count
    return {
        "schema": _CHECKPOINT_SCHEMA,
        "schema_version": 1,
        "created_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "event_count": total_count,
        "segment_start_event_count": anchor["event_count"],
        "segment_start_event_id": anchor["last_event_id"],
        "segment_start_event_hmac_sha256": anchor["last_event_hmac_sha256"],
        "segment_event_count": local_count,
        "last_event_id": last_id or anchor["last_event_id"],
        "last_event_hmac_sha256": last_hmac or anchor["last_event_hmac_sha256"],
        "ledger_size_bytes": len(raw),
        "ledger_sha256": hashlib.sha256(raw).hexdigest(),
        "key_verifier": hmac.new(key, _CHECKPOINT_KEY_CONTEXT, hashlib.sha256).hexdigest(),
    }


def create_agent_audit_checkpoint(
    project_root: Optional[Path], checkpoint_path: Path, overwrite: bool = False
) -> Dict[str, Any]:
    """Export a signed checkpoint suitable for storage outside the local cache."""
    root = (project_root or Path.cwd()).resolve()
    destination = _external_destination(root, Path(checkpoint_path), "checkpoint")
    log_path, key_path, lock_path = _cache_paths(root)
    with _PROCESS_LOCK:
        with _exclusive_lock(lock_path):
            key = _load_or_create_key(key_path, create=False)
            _recover_rotation(root, key)
            _, raw, anchor, local_count, last_hmac, last_id = _read_ledger_for_update(root, key)
            if anchor["event_count"] + local_count == 0:
                raise AgentGuardError("Cannot checkpoint an empty Agent Guard audit history")
            body = _checkpoint_body(raw, key, anchor, local_count, last_hmac, last_id)
            signed = _sign_record(body, key, "checkpoint_hmac_sha256")
            _atomic_private_write(destination, _canonical_json(signed) + b"\n", overwrite=overwrite)
    return {
        "valid": True,
        "event_count": body["event_count"],
        "last_event_hmac_sha256": body["last_event_hmac_sha256"],
        "checkpoint_path": str(destination),
        "message": "Signed Agent Guard checkpoint created; store this file independently of the local cache.",
    }


def verify_agent_audit_checkpoint(
    project_root: Optional[Path], checkpoint_path: Path, ledger_path: Optional[Path] = None
) -> Dict[str, Any]:
    """Verify a signed checkpoint against the live ledger prefix or an archived segment."""
    root = (project_root or Path.cwd()).resolve()
    try:
        checkpoint = _external_destination(root, Path(checkpoint_path), "checkpoint")
        _, key_path, lock_path = _cache_paths(root)
        with _PROCESS_LOCK:
            with _exclusive_lock(lock_path):
                key = _load_or_create_key(key_path, create=False)
                _recover_rotation(root, key)
                record = _read_json_record(checkpoint, "Agent Guard checkpoint")
                body = _verify_signed_record(record, key, "checkpoint_hmac_sha256", _CHECKPOINT_SCHEMA)
                required = {
                    "schema", "schema_version", "created_at_utc", "event_count",
                    "segment_start_event_count", "segment_start_event_id",
                    "segment_start_event_hmac_sha256", "segment_event_count",
                    "last_event_id", "last_event_hmac_sha256", "ledger_size_bytes",
                    "ledger_sha256", "key_verifier",
                }
                if set(body) != required or type(body.get("schema_version")) is not int or body["schema_version"] != 1:
                    raise AgentGuardError("Agent Guard checkpoint schema mismatch")
                for name in ("event_count", "segment_start_event_count", "segment_event_count", "ledger_size_bytes"):
                    value = body.get(name)
                    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                        raise AgentGuardError("Invalid Agent Guard checkpoint numeric field")
                if body["event_count"] != body["segment_start_event_count"] + body["segment_event_count"]:
                    raise AgentGuardError("Inconsistent Agent Guard checkpoint event counts")
                if body["event_count"] < 1:
                    raise AgentGuardError("Agent Guard checkpoint must reference at least one audit event")
                if not hmac.compare_digest(
                    str(body.get("key_verifier", "")), hmac.new(key, _CHECKPOINT_KEY_CONTEXT, hashlib.sha256).hexdigest()
                ):
                    raise AgentGuardError("Agent Guard checkpoint belongs to a different local audit key")
                base_hmac = body["segment_start_event_hmac_sha256"]
                last_hmac = body["last_event_hmac_sha256"]
                if (
                    not isinstance(base_hmac, str) or not re.fullmatch(r"[0-9a-f]{64}", base_hmac)
                    or not isinstance(last_hmac, str) or not re.fullmatch(r"[0-9a-f]{64}", last_hmac)
                    or not isinstance(body["ledger_sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", body["ledger_sha256"])
                    or (body["segment_start_event_count"] == 0 and body["segment_start_event_id"] is not None)
                    or (body["segment_start_event_count"] > 0 and (
                        not isinstance(body["segment_start_event_id"], str)
                        or not re.fullmatch(r"[0-9a-f]{32}", body["segment_start_event_id"])
                    ))
                    or (body["segment_event_count"] > 0 and (
                        not isinstance(body["last_event_id"], str)
                        or not re.fullmatch(r"[0-9a-f]{32}", body["last_event_id"])
                    ))
                ):
                    raise AgentGuardError("Invalid Agent Guard checkpoint authentication fields")
                try:
                    created = datetime.fromisoformat(body["created_at_utc"].replace("Z", "+00:00"))
                    if created.tzinfo is None or created.utcoffset() != timezone.utc.utcoffset(created):
                        raise ValueError("timestamp must be UTC")
                except (AttributeError, TypeError, ValueError) as exc:
                    raise AgentGuardError("Invalid Agent Guard checkpoint timestamp") from exc
                if body["segment_event_count"] == 0 and (
                    body["last_event_id"] != body["segment_start_event_id"] or last_hmac != base_hmac
                ):
                    raise AgentGuardError("Empty checkpoint segment must retain its preceding chain boundary")

                if ledger_path is not None:
                    archive = Path(ledger_path).expanduser().absolute()
                    if archive.is_symlink():
                        raise AgentGuardError("Refusing to verify a symlinked archived audit ledger")
                    archive_metadata = archive.stat()
                    if not stat.S_ISREG(archive_metadata.st_mode) or archive_metadata.st_size > MAX_AUDIT_LOG_BYTES:
                        raise AgentGuardError("Archived audit ledger is not regular or exceeds the verification limit")
                    raw = archive.read_bytes()
                    if len(raw) != body["ledger_size_bytes"] or not hmac.compare_digest(
                        hashlib.sha256(raw).hexdigest(), body["ledger_sha256"]
                    ):
                        raise AgentGuardError("Archived audit ledger does not match the signed checkpoint snapshot")
                    local_count, tail_hmac, tail_id = _verify_bytes(raw, key, base_hmac)
                    if (
                        local_count != body["segment_event_count"]
                        or (tail_hmac or base_hmac) != last_hmac
                        or (tail_id or body["segment_start_event_id"]) != body["last_event_id"]
                    ):
                        raise AgentGuardError("Archived audit ledger does not reach the checkpoint boundary")
                else:
                    _, live_raw, anchor, live_count, _, _ = _read_ledger_for_update(root, key)
                    if body["event_count"] == anchor["event_count"]:
                        if body["last_event_id"] != anchor["last_event_id"] or body["last_event_hmac_sha256"] != anchor["last_event_hmac_sha256"]:
                            raise AgentGuardError("Live ledger anchor differs from the signed checkpoint")
                    elif body["segment_start_event_count"] == anchor["event_count"]:
                        if live_count < body["segment_event_count"]:
                            raise AgentGuardError("Live ledger was truncated before the signed checkpoint")
                        prefix_lines = live_raw.splitlines(keepends=True)[: body["segment_event_count"]]
                        prefix = b"".join(prefix_lines)
                        if (
                            len(prefix) != body["ledger_size_bytes"]
                            or not hmac.compare_digest(hashlib.sha256(prefix).hexdigest(), body["ledger_sha256"])
                        ):
                            raise AgentGuardError("Live ledger bytes no longer match the signed checkpoint snapshot")
                        prefix_count, prefix_hmac, prefix_id = _verify_bytes(
                            prefix, key, anchor["last_event_hmac_sha256"]
                        )
                        if (
                            prefix_count != body["segment_event_count"]
                            or prefix_hmac != (last_hmac if prefix_count else None)
                            or prefix_id != (body["last_event_id"] if prefix_count else None)
                        ):
                            raise AgentGuardError("Live ledger no longer contains the signed checkpoint prefix")
                    else:
                        raise AgentGuardError("Checkpoint belongs to an archived segment; provide its archived ledger path")
        return {
            "valid": True,
            "event_count": body["event_count"],
            "last_event_hmac_sha256": body["last_event_hmac_sha256"],
            "message": "Signed Agent Guard checkpoint matches the verified ledger history.",
        }
    except (AgentGuardError, OSError, TypeError, ValueError) as exc:
        return {"valid": False, "error": str(exc)}


def archive_agent_audit_log(
    project_root: Optional[Path], archive_path: Path, checkpoint_path: Path, overwrite: bool = False
) -> Dict[str, Any]:
    """Archive and rotate the active JSONL segment while preserving its HMAC chain anchor."""
    root = (project_root or Path.cwd()).resolve()
    archive = _external_destination(root, Path(archive_path), "archive")
    checkpoint = _external_destination(root, Path(checkpoint_path), "checkpoint")
    if archive == checkpoint:
        raise AgentGuardError("Archive and checkpoint must use different paths")
    for destination in (archive, checkpoint):
        if not destination.parent.is_dir():
            raise AgentGuardError("Archive and checkpoint parent directories must already exist")
        if destination.exists() and not overwrite:
            raise AgentGuardError("Refusing to overwrite an existing archive or checkpoint")
    _, key_path, lock_path = _cache_paths(root)
    with _PROCESS_LOCK:
        with _exclusive_lock(lock_path):
            key = _load_or_create_key(key_path, create=False)
            _recover_rotation(root, key)
            log_path, raw, anchor, local_count, last_hmac, last_id = _read_ledger_for_update(root, key)
            if not local_count:
                raise AgentGuardError("There are no active ledger events to archive")
            body = _checkpoint_body(raw, key, anchor, local_count, last_hmac, last_id)
            signed_checkpoint = _sign_record(body, key, "checkpoint_hmac_sha256")
            old_archive = None
            old_checkpoint = None
            if overwrite:
                for destination, label in ((archive, "archive"), (checkpoint, "checkpoint")):
                    if destination.is_symlink():
                        raise AgentGuardError("Refusing to overwrite a symlinked Agent Guard {0}".format(label))
                    if destination.exists():
                        metadata = destination.stat()
                        limit = MAX_AUDIT_LOG_BYTES if label == "archive" else 1_000_000
                        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > limit:
                            raise AgentGuardError("Existing Agent Guard {0} is not regular or exceeds its size limit".format(label))
                        if label == "archive":
                            old_archive = destination.read_bytes()
                        else:
                            old_checkpoint = destination.read_bytes()
            try:
                _atomic_private_write(archive, raw, overwrite=overwrite)
                _atomic_private_write(checkpoint, _canonical_json(signed_checkpoint) + b"\n", overwrite=overwrite)
            except Exception:
                if overwrite:
                    # `--force` replaces an archive/checkpoint pair as one logical unit.
                    # Restore the previous pair if either atomic file update fails.
                    try:
                        if old_archive is None:
                            if archive.exists() and not archive.is_symlink():
                                archive.unlink()
                        else:
                            _atomic_private_write(archive, old_archive, overwrite=True)
                        if old_checkpoint is None:
                            if checkpoint.exists() and not checkpoint.is_symlink():
                                checkpoint.unlink()
                        else:
                            _atomic_private_write(checkpoint, old_checkpoint, overwrite=True)
                    except OSError as restore_error:
                        raise AgentGuardError(
                            "Archive replacement failed and the prior pair could not be fully restored"
                        ) from restore_error
                raise

            new_anchor_body = {
                "schema": _ANCHOR_SCHEMA,
                "schema_version": 1,
                "event_count": body["event_count"],
                "last_event_id": body["last_event_id"],
                "last_event_hmac_sha256": body["last_event_hmac_sha256"],
            }
            new_anchor = _sign_record(new_anchor_body, key, "anchor_hmac_sha256")
            old_anchor = _sign_record(anchor, key, "anchor_hmac_sha256")
            journal_body = {
                "schema": _ROTATION_SCHEMA,
                "schema_version": 1,
                "old_ledger_sha256": hashlib.sha256(raw).hexdigest(),
                "old_anchor": old_anchor,
                "new_anchor": new_anchor,
                "archive_path": str(archive),
                "checkpoint_path": str(checkpoint),
            }
            journal = _sign_record(journal_body, key, "transaction_hmac_sha256")
            journal_path = _cache_state_path(root, "agent-guard.rotation.json")
            backup_path = _cache_state_path(root, _ROTATION_BACKUP)
            _atomic_private_write(backup_path, raw, overwrite=True)
            _atomic_private_write(journal_path, _canonical_json(journal) + b"\n", overwrite=False)
            _atomic_private_write(log_path, b"", overwrite=True)
            _write_anchor(root, new_anchor_body, key)
            if not _rotation_outputs_match(root, journal_body, key):
                raise AgentGuardError("Archived ledger/checkpoint pair failed post-write verification; rotation is pending recovery")
            journal_path.unlink()
            # Keep the last complete pre-rotation copy until a subsequent rotation
            # safely replaces it; this protects against late external-artifact loss.
    return {
        "valid": True,
        "archived_events": body["segment_event_count"],
        "total_events": body["event_count"],
        "archive_path": str(archive),
        "checkpoint_path": str(checkpoint),
        "message": "Ledger segment archived and rotated; the next segment is HMAC-linked to this signed checkpoint.",
    }

def inspect_agent_payload(
    payload: str,
    stage: str,
    agent_id: str = "generic",
    session_id: Optional[str] = None,
    project_root: Optional[Path] = None,
    config: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Inspect untrusted agent content in memory and append a secret-free HMAC event."""
    if stage not in SUPPORTED_STAGES:
        raise AgentGuardError("Unsupported stage; choose one of: {0}".format(", ".join(SUPPORTED_STAGES)))
    safe_agent = _safe_label(agent_id, "agent_id", "generic")
    safe_session = _safe_label(session_id, "session_id", uuid.uuid4().hex)
    if not isinstance(payload, str) or not payload:
        raise AgentGuardError("Agent payload must be non-empty UTF-8 text")
    if "\x00" in payload:
        raise AgentGuardError("Agent payload contains a NUL character and was rejected")

    root = (project_root or Path.cwd()).resolve()
    if config is None:
        try:
            config = load_config(root)
        except FVKConfigError as exc:
            raise AgentGuardError("Invalid FVK policy; refusing agent payload") from exc
    guard_config = config.get("agent_guard", {})
    raw_max_bytes = guard_config.get("max_payload_bytes", 1_000_000)
    if isinstance(raw_max_bytes, bool) or not isinstance(raw_max_bytes, int) or not 1 <= raw_max_bytes <= 10_000_000:
        raise AgentGuardError("agent_guard.max_payload_bytes must be an integer between 1 and 10000000")
    max_bytes = raw_max_bytes
    if len(payload) > max_bytes:
        raise AgentGuardError("Agent payload exceeds agent_guard.max_payload_bytes")
    try:
        payload_bytes = payload.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise AgentGuardError("Agent payload is not valid UTF-8 text") from exc
    if len(payload_bytes) > max_bytes:
        raise AgentGuardError("Agent payload exceeds agent_guard.max_payload_bytes")
    mode = guard_config.get("mode", "block")
    if not isinstance(mode, str) or mode not in {"block", "warn", "audit"}:
        raise AgentGuardError("Invalid Agent Guard mode; refusing to inspect payload")

    scan_config = config.get("scan", {})
    raw_scan_limit = scan_config.get("max_file_size", 2_000_000)
    if isinstance(raw_scan_limit, bool) or not isinstance(raw_scan_limit, int) or raw_scan_limit < 1:
        raise AgentGuardError("scan.max_file_size must be a positive integer")
    scan_limit = raw_scan_limit
    if len(payload_bytes) > scan_limit:
        raise AgentGuardError(
            "Agent payload exceeds scan.max_file_size; refusing to allow an incompletely inspected payload"
        )
    findings = scan_content(
        payload,
        display_path="agent_guard_{0}.txt".format(stage),
        entropy_threshold=float(scan_config.get("entropy_threshold", 4.6)),
        ll_threshold=float(scan_config.get("ll_threshold", -4.45)),
        config=config,
        project_root=root,
        honor_inline_ignores=False,
        use_adaptive_profile=False,
    )
    summaries = [
        {
            "id": item["finding_id"],
            "rule_id": item["rule_id"],
            "line": item["line"],
            "evidence_kind": item.get("evidence", {}).get("kind", "unknown"),
            "confidence": item.get("evidence", {}).get("confidence", "unknown"),
        }
        for item in findings
    ]
    rule_ids = sorted({item["rule_id"] for item in findings})
    if not findings:
        decision = "allow"
    elif mode == "block":
        decision = "block"
    elif mode == "warn":
        decision = "warn"
    else:
        decision = "allow"

    event_body = {
        "schema": EVENT_SCHEMA,
        "schema_version": 1,
        "event_id": uuid.uuid4().hex,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "event_type": "agent_payload_inspected",
        "agent_id": safe_agent,
        "session_id": safe_session,
        "stage": stage,
        "mode": mode,
        "decision": decision,
        "finding_count": len(findings),
        "finding_ids": sorted({item["id"] for item in summaries}),
        "rule_ids": rule_ids,
    }
    event_id = _append_audit_event(root, event_body, payload_bytes)
    return {
        "schema": EVENT_SCHEMA,
        "event_id": event_id,
        "agent_id": safe_agent,
        "session_id": safe_session,
        "stage": stage,
        "mode": mode,
        "decision": decision,
        "blocked": decision == "block",
        "finding_count": len(summaries),
        "findings": summaries,
        "audit_log": ".fvk-cache/agent-guard.jsonl",
        "payload_recorded": False,
    }


def verify_agent_audit_log(
    project_root: Optional[Path] = None,
) -> Dict[str, Any]:
    """Verify the active segment and its signed continuity anchor."""
    root = (project_root or Path.cwd()).resolve()
    log_path, key_path, lock_path = _cache_paths(root)
    try:
        with _PROCESS_LOCK:
            with _exclusive_lock(lock_path):
                anchor_path = _cache_state_path(root, "agent-guard.anchor.json")
                journal_path = _cache_state_path(root, "agent-guard.rotation.json")
                backup_path = _cache_state_path(root, _ROTATION_BACKUP)
                if (
                    not log_path.exists()
                    and not key_path.exists()
                    and not anchor_path.exists()
                    and not journal_path.exists()
                    and not backup_path.exists()
                    and not backup_path.is_symlink()
                ):
                    return {
                        "valid": True,
                        "events": 0,
                        "message": "No Agent Guard audit events exist yet.",
                        "limitation": "A missing or fully deleted local ledger cannot be distinguished from a never-used ledger without an independently stored signed checkpoint.",
                    }
                key = _load_or_create_key(key_path, create=False)
                _recover_rotation(root, key)
                anchor = _read_anchor(root, key)
                if log_path.is_symlink():
                    raise AgentGuardError("Refusing to verify a symlinked Agent Guard audit log")
                if not log_path.exists():
                    raise AgentGuardError("Agent Guard active audit segment is missing (key exists but audit log is missing)")
                metadata = log_path.stat()
                if not stat.S_ISREG(metadata.st_mode):
                    raise AgentGuardError("Agent Guard audit log is not a regular file")
                if metadata.st_size > MAX_AUDIT_LOG_BYTES:
                    raise AgentGuardError("Agent Guard audit log exceeds the 16 MiB verification limit")
                raw = log_path.read_bytes()
                if not raw and anchor["event_count"] == 0:
                    raise AgentGuardError(
                        "Agent Guard audit log is empty while its key exists; the ledger may have been truncated"
                    )
        active_events, active_signature, active_id = _verify_bytes(
            raw, key, anchor["last_event_hmac_sha256"]
        )
        return {
            "valid": True,
            "events": anchor["event_count"] + active_events,
            "active_segment_events": active_events,
            "archived_events": anchor["event_count"],
            "last_event_id": active_id or anchor["last_event_id"],
            "last_event_hmac_sha256": active_signature or anchor["last_event_hmac_sha256"],
            "message": "Agent Guard audit chain and segment continuity anchor are valid.",
            "limitation": "The active segment detects internal edits and breaks. Detecting valid-tail truncation requires periodically exporting the signed checkpoint to independent/off-host storage.",
        }
    except (AgentGuardError, OSError, TypeError, ValueError) as exc:
        return {"valid": False, "events": 0, "error": str(exc)}
