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
SUPPORTED_STAGES = ("input_context", "tool_arguments", "tool_result", "command_output")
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


def _verify_bytes(raw: bytes, key: bytes) -> Tuple[int, Optional[str]]:
    if not raw:
        return 0, None
    if not raw.endswith(b"\n"):
        raise AgentGuardError("Audit log ends with an incomplete JSONL event")
    previous = _ZERO_HMAC
    event_ids = set()
    events = 0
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
        events += 1
    return events, previous if events else None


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
                if log_exists and not key_exists:
                    raise AgentGuardError(
                        "Agent Guard audit key is missing; refusing to create a replacement for an existing log"
                    )
                if not log_exists and key_exists:
                    raise AgentGuardError(
                        "Agent Guard key exists but audit log is missing; refusing to start a replacement chain"
                    )
                key = _load_or_create_key(key_path, create=True)
                if log_exists:
                    metadata = log_path.stat()
                    if metadata.st_size == 0:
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
                    existing = b""
            except OSError as exc:
                raise AgentGuardError("Cannot read the Agent Guard audit log: {0}".format(exc)) from exc
            _, previous = _verify_bytes(existing, key)
            event_body = dict(body)
            event_body["payload_hmac_sha256"] = hmac.new(key, payload_bytes, hashlib.sha256).hexdigest()  # fvk:ignore reason="HMAC metadata field assignment; value is computed digest"
            event_body["previous_event_hmac_sha256"] = previous or _ZERO_HMAC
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
    """Verify JSONL event sequence, chain links and HMACs using the local key."""
    root = (project_root or Path.cwd()).resolve()
    log_path, key_path, lock_path = _cache_paths(root)
    try:
        with _PROCESS_LOCK:
            with _exclusive_lock(lock_path):
                if log_path.is_symlink():
                    raise AgentGuardError("Refusing to verify a symlinked Agent Guard audit log")
                if not log_path.exists():
                    if key_path.exists() or key_path.is_symlink():
                        raise AgentGuardError(
                            "Agent Guard key exists but audit log is missing; the ledger may have been deleted"
                        )
                    return {
                        "valid": True,
                        "events": 0,
                        "message": "No Agent Guard audit events exist yet.",
                        "limitation": "A missing or fully deleted local ledger cannot be distinguished from a never-used ledger without an external checkpoint.",
                    }
                key = _load_or_create_key(key_path, create=False)
                if log_path.is_symlink():
                    raise AgentGuardError("Refusing to verify a symlinked Agent Guard audit log")
                metadata = log_path.stat()
                if metadata.st_size == 0:
                    raise AgentGuardError(
                        "Agent Guard audit log is empty while its key exists; the ledger may have been truncated"
                    )
                if not stat.S_ISREG(metadata.st_mode):
                    raise AgentGuardError("Agent Guard audit log is not a regular file")
                if metadata.st_size > MAX_AUDIT_LOG_BYTES:
                    raise AgentGuardError("Agent Guard audit log exceeds the 16 MiB verification limit")
                raw = log_path.read_bytes()
        events, last_signature = _verify_bytes(raw, key)
        return {
            "valid": True,
            "events": events,
            "last_event_hmac_sha256": last_signature,
            "message": "Agent Guard audit chain is valid.",
            "limitation": "A local HMAC chain detects modified/reordered/internal gaps, but cannot independently detect tail truncation or full-ledger deletion without an external checkpoint.",
        }
    except (AgentGuardError, OSError, TypeError, ValueError) as exc:
        return {"valid": False, "events": 0, "error": str(exc)}
