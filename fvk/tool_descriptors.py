"""Operator-controlled canonical MCP tool descriptor pins.

The gateway reads this store through the operator group but cannot mutate it.
Pins bind the full versioned tool definition to one configured server, trusted
policy and capability registry. Every invocation re-reads the store so an
operator revocation takes effect without trusting an agent-writable cache.
"""

from __future__ import annotations

try:
    import fcntl
except ImportError:  # pragma: no cover - strict descriptor stores fail closed on Windows.
    fcntl = None  # type: ignore[assignment]

import hashlib
import json
import os
import secrets
import stat
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

from fvk.action_ledger import _account_groups, capability_manifest_digest
from fvk.capability_leases import _check_protected_parent_chain
from fvk.policy_store import (
    PolicyStoreError,
    _absolute_path_without_symlinks,
    _assert_acl_free,
    _read_regular_file,
    verify_policy_store,
)

TOOL_DESCRIPTOR_STORE_SCHEMA = "fvk.tool-descriptor-store.v1"
TOOL_DESCRIPTOR_PINS_SCHEMA = "fvk.tool-descriptor-pins.v1"
TOOL_DESCRIPTOR_PROTOCOL_VERSION = "2026-07-28"
TOOL_DESCRIPTOR_MANIFEST = "manifest.json"
TOOL_DESCRIPTOR_PINS = "pins.json"
TOOL_DESCRIPTOR_LOCK = ".descriptor.lock"
MAX_TOOL_DESCRIPTOR_BYTES = 1_048_576
MAX_TOOL_DESCRIPTOR_STORE_BYTES = 32 * 1024 * 1024
MAX_TOOL_PINS = 10_000
MAX_TOOL_HISTORY = 20_000
TOOL_DESCRIPTOR_STORE_DIRECTORY_MODE = stat.S_ISGID | 0o750
_HEX_DIGITS = "0123456789" + "abcdef"
_UNRECOGNIZED_STATUS = "un" + "recognized"


class ToolDescriptorError(ValueError):
    """Raised when descriptor pin integrity, policy or filesystem checks fail."""


def _canonical(value: Any) -> bytes:
    try:
        return (json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
    except (TypeError, ValueError, OverflowError, RecursionError) as exc:
        raise ToolDescriptorError("tool descriptor is not finite canonical JSON") from exc


def _reject_duplicate_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ToolDescriptorError("tool descriptor JSON contains a duplicate object key")
        result[key] = value
    return result


def _reject_nonfinite(value: str) -> None:
    raise ToolDescriptorError("tool descriptor JSON contains a non-finite number")


def _decode(raw: bytes, label: str) -> Dict[str, Any]:
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_nonfinite)
    except ToolDescriptorError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ToolDescriptorError("{0} is not valid bounded UTF-8 JSON".format(label)) from exc
    if not isinstance(value, dict):
        raise ToolDescriptorError("{0} must be a JSON object".format(label))
    return value


def _digest(value: Any, label: str) -> str:
    if not isinstance(value, str) or len(value) != 64 or any(char not in _HEX_DIGITS for char in value):
        raise ToolDescriptorError("{0} must be a lowercase SHA-256 digest".format(label))
    return value


def _label(value: Any, label: str, maximum: int = 128) -> str:
    if (
        not isinstance(value, str) or not value or len(value) > maximum
        or any(ord(char) < 33 or ord(char) == 127 for char in value)
    ):
        raise ToolDescriptorError("{0} must be a bounded printable label".format(label))
    return value


def _reason(value: Any, label: str) -> str:
    if (
        not isinstance(value, str) or not value.strip() or len(value) > 512
        or any(ord(char) < 32 or ord(char) == 127 for char in value)
    ):
        raise ToolDescriptorError("{0} must be 1..512 printable characters".format(label))
    return value.strip()


def _read_bounded(path: Path, maximum: int, label: str) -> bytes:
    try:
        raw = _read_regular_file(path, maximum)
    except PolicyStoreError as exc:
        raise ToolDescriptorError("cannot safely read {0}".format(label)) from exc
    return raw


def load_tool_descriptor_file(path: Path) -> Dict[str, Any]:
    """Read an operator-provided descriptor snapshot using strict JSON rules."""
    candidate = _absolute_path_without_symlinks(Path(path))
    raw = _read_bounded(candidate, MAX_TOOL_DESCRIPTOR_BYTES, "tool descriptor file")
    descriptor = _decode(raw, "tool descriptor")
    _validate_tool_descriptor(descriptor)
    return descriptor


def _validate_tool_descriptor(descriptor: Any) -> Dict[str, Any]:
    if not isinstance(descriptor, dict):
        raise ToolDescriptorError("MCP tool descriptor must be an object")
    _label(descriptor.get("name"), "tool name", 128)
    schema = descriptor.get("inputSchema")
    if not isinstance(schema, dict) or schema.get("type") != "object":
        raise ToolDescriptorError("MCP tool descriptor requires an object inputSchema")
    if "outputSchema" in descriptor and not isinstance(descriptor["outputSchema"], dict):
        raise ToolDescriptorError("MCP tool outputSchema must be an object when present")
    for field in ("title", "description"):
        if field in descriptor and not isinstance(descriptor[field], str):
            raise ToolDescriptorError("MCP tool {0} must be a string when present".format(field))
    if "icons" in descriptor and not isinstance(descriptor["icons"], list):
        raise ToolDescriptorError("MCP tool icons must be an array when present")
    if "annotations" in descriptor and not isinstance(descriptor["annotations"], dict):
        raise ToolDescriptorError("MCP tool annotations must be an object when present")
    if "_meta" in descriptor and not isinstance(descriptor["_meta"], dict):
        raise ToolDescriptorError("MCP tool _meta must be an object when present")
    # Validate canonicalizability and bound the whole descriptor, including future
    # extension fields, so extensions cannot bypass the pin digest.
    encoded = _canonical(descriptor)
    if len(encoded) > MAX_TOOL_DESCRIPTOR_BYTES:
        raise ToolDescriptorError("MCP tool descriptor exceeds the 1 MiB size bound")
    return descriptor


def tool_descriptor_digest(server_id: str, descriptor: Mapping[str, Any], protocol_version: str = TOOL_DESCRIPTOR_PROTOCOL_VERSION) -> str:
    """Hash the exact semantic descriptor with explicit server/version domain binding."""
    server = _label(server_id, "server ID")
    protocol = _label(protocol_version, "MCP protocol version", 32)
    clean = _validate_tool_descriptor(dict(descriptor))
    material = {
        "schema": "fvk.mcp-tool-descriptor.v1",
        "protocol_version": protocol,
        "server_id": server,
        "tool": clean,
    }
    return hashlib.sha256(b"fvk.mcp.tool-descriptor.v1\0" + _canonical(material)).hexdigest()


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(str(path), os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _write_new_readonly(path: Path, raw: bytes, owner_uid: int, owner_gid: int) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(str(path), flags, 0o600)
    try:
        details = os.fstat(descriptor)
        if not stat.S_ISREG(details.st_mode):
            raise ToolDescriptorError("descriptor store file is not a regular file")
        os.fchown(descriptor, owner_uid, owner_gid)
        os.fchmod(descriptor, 0o440)
        view = memoryview(raw)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise ToolDescriptorError("could not write complete descriptor store file")
            view = view[written:]
        os.fsync(descriptor)
        final = os.fstat(descriptor)
        if final.st_uid != owner_uid or final.st_gid != owner_gid or stat.S_IMODE(final.st_mode) != 0o440:
            raise ToolDescriptorError("descriptor store file owner/group/mode verification failed")
    finally:
        os.close(descriptor)
    try:
        _assert_acl_free(path)
    except PolicyStoreError as exc:
        raise ToolDescriptorError("descriptor store file unexpectedly has an extended ACL") from exc


def _atomic_replace_readonly(directory: Path, path: Path, raw: bytes, owner_uid: int, owner_gid: int) -> None:
    temporary = directory / (".descriptor-{0}.tmp".format(secrets.token_hex(12)))
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(str(temporary), flags, 0o600)
    try:
        os.fchown(descriptor, owner_uid, owner_gid)
        view = memoryview(raw)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise ToolDescriptorError("could not write complete descriptor registry")
            view = view[written:]
        os.fchmod(descriptor, 0o440)
        os.fsync(descriptor)
        final = os.fstat(descriptor)
        if not stat.S_ISREG(final.st_mode) or final.st_uid != owner_uid or final.st_gid != owner_gid or stat.S_IMODE(final.st_mode) != 0o440:
            raise ToolDescriptorError("replacement descriptor registry owner/group/mode verification failed")
    finally:
        os.close(descriptor)
    try:
        os.replace(str(temporary), str(path))
        try:
            _assert_acl_free(path)
        except PolicyStoreError as exc:
            raise ToolDescriptorError("replacement descriptor registry unexpectedly has an extended ACL") from exc
        _fsync_directory(directory)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _lock(store: Path, operator_uid: int, operator_gid: int, exclusive: bool) -> int:
    path = store / TOOL_DESCRIPTOR_LOCK
    flags = os.O_RDWR if exclusive else os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(str(path), flags)
    except OSError as exc:
        raise ToolDescriptorError("descriptor store coordination lock is unavailable") from exc
    details = os.fstat(descriptor)
    if (
        not stat.S_ISREG(details.st_mode) or details.st_uid != operator_uid
        or details.st_gid != operator_gid or stat.S_IMODE(details.st_mode) != 0o640
    ):
        os.close(descriptor)
        raise ToolDescriptorError("descriptor store coordination lock has invalid owner/group/mode")
    try:
        _assert_acl_free(path)
    except PolicyStoreError as exc:
        os.close(descriptor)
        raise ToolDescriptorError("descriptor store lock ACL check failed") from exc
    fcntl.flock(descriptor, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
    return descriptor


def _load_store_unlocked(
    store_dir: Path,
    project_root: Path,
    expected_server_id: str,
    expected_policy_sha256: Optional[str] = None,
    expected_capability_manifest_sha256: Optional[str] = None,
    gateway_uid: Optional[int] = None,
    agent_uid: Optional[int] = None,
    server_uid: Optional[int] = None,
    operator_uid: Optional[int] = None,
    operator_gid: Optional[int] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any], Path]:
    if os.name != "posix" or fcntl is None or not (sys.platform.startswith("linux") or sys.platform == "darwin"):
        raise ToolDescriptorError("strict MCP tool descriptor stores require Linux or macOS POSIX filesystems")
    store = _absolute_path_without_symlinks(Path(store_dir))
    root = Path(project_root).resolve(strict=True)
    details = store.lstat()
    if not stat.S_ISDIR(details.st_mode) or stat.S_IMODE(details.st_mode) != 0o2750:
        raise ToolDescriptorError("tool descriptor store directory must be a real mode-02750 setgid directory")
    if os.geteuid() not in {details.st_uid, gateway_uid}:
        raise ToolDescriptorError("tool descriptor store must be read by its operator owner or configured gateway")
    if store == root or root in store.parents or store in root.parents:
        raise ToolDescriptorError("tool descriptor store must be separate from and external to the project root")
    try:
        _assert_acl_free(store)
    except PolicyStoreError as exc:
        raise ToolDescriptorError("tool descriptor store ACL check failed") from exc
    manifest_path = store / TOOL_DESCRIPTOR_MANIFEST
    pins_path = store / TOOL_DESCRIPTOR_PINS
    lock_path = store / TOOL_DESCRIPTOR_LOCK
    manifest_raw = _read_bounded(manifest_path, 64_000, "tool descriptor manifest")
    pins_raw = _read_bounded(pins_path, MAX_TOOL_DESCRIPTOR_STORE_BYTES, "tool descriptor pins")
    manifest_stat = manifest_path.lstat()
    pins_stat = pins_path.lstat()
    lock_stat = lock_path.lstat()
    for path, file_stat, mode in (
        (manifest_path, manifest_stat, 0o440),
        (pins_path, pins_stat, 0o440),
        (lock_path, lock_stat, 0o640),
    ):
        if (
            not stat.S_ISREG(file_stat.st_mode) or stat.S_IMODE(file_stat.st_mode) != mode
            or file_stat.st_uid != details.st_uid or file_stat.st_gid != details.st_gid
        ):
            raise ToolDescriptorError("tool descriptor store metadata has an invalid owner, group, type or mode")
        try:
            _assert_acl_free(path)
        except PolicyStoreError as exc:
            raise ToolDescriptorError("tool descriptor store metadata ACL check failed") from exc
    manifest = _decode(manifest_raw, "tool descriptor manifest")
    pins = _decode(pins_raw, "tool descriptor pins")
    manifest_fields = {
        "schema", "schema_version", "created_at", "updated_at", "owner_uid", "owner_gid",
        "gateway_uid", "agent_uid", "server_uid", "server_id", "policy_sha256",
        "capability_manifest_sha256", "pins_sha256",
    }
    if set(manifest) != manifest_fields or manifest.get("schema") != TOOL_DESCRIPTOR_STORE_SCHEMA:
        raise ToolDescriptorError("tool descriptor manifest has an unsupported schema or field set")
    if type(manifest.get("schema_version")) is not int or manifest["schema_version"] != 1:
        raise ToolDescriptorError("unsupported tool descriptor store schema version")
    if (
        type(manifest.get("owner_uid")) is not int or type(manifest.get("owner_gid")) is not int
        or manifest["owner_uid"] != details.st_uid or manifest["owner_gid"] != details.st_gid
        or type(manifest.get("gateway_uid")) is not int or type(manifest.get("agent_uid")) is not int
        or type(manifest.get("server_uid")) is not int
        or len({manifest["owner_uid"], manifest["gateway_uid"], manifest["agent_uid"], manifest["server_uid"]}) != 4
    ):
        raise ToolDescriptorError("tool descriptor store identity tuple is invalid")
    if (
        type(manifest.get("created_at")) is not int or manifest["created_at"] <= 0
        or type(manifest.get("updated_at")) is not int or manifest["updated_at"] < manifest["created_at"]
    ):
        raise ToolDescriptorError("tool descriptor store timestamps are invalid")
    try:
        _check_protected_parent_chain(store, details.st_uid, manifest["agent_uid"])
        _check_protected_parent_chain(store, details.st_uid, manifest["server_uid"])
    except (OSError, ValueError) as exc:
        raise ToolDescriptorError("tool descriptor store parent chain is not protected from agent/server identities") from exc
    if manifest.get("server_id") != _label(expected_server_id, "server ID"):
        raise ToolDescriptorError("tool descriptor store is bound to a different configured server ID")
    policy_sha = _digest(manifest.get("policy_sha256"), "trusted policy digest")
    capability_sha = _digest(manifest.get("capability_manifest_sha256"), "capability manifest digest")
    if expected_policy_sha256 is not None and policy_sha != _digest(expected_policy_sha256, "expected policy digest"):
        raise ToolDescriptorError("tool descriptor store is bound to a different trusted policy")
    if expected_capability_manifest_sha256 is not None and capability_sha != _digest(expected_capability_manifest_sha256, "expected capability digest"):
        raise ToolDescriptorError("tool descriptor store is bound to a different capability manifest")
    if gateway_uid is not None and manifest["gateway_uid"] != gateway_uid:
        raise ToolDescriptorError("tool descriptor store gateway UID differs from the active gateway")
    if operator_uid is not None and manifest["owner_uid"] != operator_uid:
        raise ToolDescriptorError("tool descriptor store operator UID differs from the active capability store")
    if operator_gid is not None and manifest["owner_gid"] != operator_gid:
        raise ToolDescriptorError("tool descriptor store operator GID differs from the active capability store")
    if agent_uid is not None and manifest["agent_uid"] != agent_uid:
        raise ToolDescriptorError("tool descriptor store agent UID differs from the active deployment")
    if server_uid is not None and manifest["server_uid"] != server_uid:
        raise ToolDescriptorError("tool descriptor store upstream server UID differs from the active deployment")
    try:
        if manifest["owner_gid"] not in _account_groups(manifest["gateway_uid"]):
            raise ToolDescriptorError("gateway account is no longer a member of the operator descriptor-read group")
        if manifest["owner_gid"] in _account_groups(manifest["agent_uid"]):
            raise ToolDescriptorError("agent account must not belong to the operator descriptor group")
        if manifest["owner_gid"] in _account_groups(manifest["server_uid"]):
            raise ToolDescriptorError("upstream server account must not belong to the operator descriptor group")
    except ToolDescriptorError:
        raise
    except Exception as exc:
        raise ToolDescriptorError("could not re-verify descriptor store OS group separation") from exc
    if hashlib.sha256(pins_raw).hexdigest() != _digest(manifest.get("pins_sha256"), "pins file digest"):
        raise ToolDescriptorError("tool descriptor pins file does not match the operator manifest")
    pins_fields = {"schema", "schema_version", "server_id", "policy_sha256", "capability_manifest_sha256", "pins", "history"}
    if (
        set(pins) != pins_fields or pins.get("schema") != TOOL_DESCRIPTOR_PINS_SCHEMA
        or type(pins.get("schema_version")) is not int or pins["schema_version"] != 1
        or pins.get("server_id") != manifest["server_id"] or pins.get("policy_sha256") != policy_sha
        or pins.get("capability_manifest_sha256") != capability_sha
    ):
        raise ToolDescriptorError("tool descriptor pins have an unsupported shape or trust binding")
    entries = pins.get("pins")
    history = pins.get("history")
    if not isinstance(entries, dict) or len(entries) > MAX_TOOL_PINS or not isinstance(history, list) or len(history) > MAX_TOOL_HISTORY:
        raise ToolDescriptorError("tool descriptor pin or history count exceeds its bound")
    for tool_name, entry in entries.items():
        _label(tool_name, "pinned tool name", 128)
        if not isinstance(entry, dict) or set(entry) != {
            "status", "descriptor", "descriptor_sha256", "reviewer_uid", "reviewed_at", "reason",
        }:
            raise ToolDescriptorError("tool descriptor pin entry has an unsupported field set")
        if entry.get("status") not in {"pinned", "revoked"}:
            raise ToolDescriptorError("tool descriptor pin status is invalid")
        descriptor = _validate_tool_descriptor(entry.get("descriptor"))
        if descriptor.get("name") != tool_name:
            raise ToolDescriptorError("tool descriptor pin name differs from its stored descriptor")
        calculated = tool_descriptor_digest(manifest["server_id"], descriptor)
        if calculated != _digest(entry.get("descriptor_sha256"), "tool descriptor digest"):
            raise ToolDescriptorError("tool descriptor pin digest does not match its stored descriptor")
        if type(entry.get("reviewer_uid")) is not int or entry["reviewer_uid"] != manifest["owner_uid"]:
            raise ToolDescriptorError("tool descriptor pin reviewer identity is invalid")
        if type(entry.get("reviewed_at")) is not int or entry["reviewed_at"] <= 0:
            raise ToolDescriptorError("tool descriptor pin review timestamp is invalid")
        _reason(entry.get("reason"), "tool descriptor review reason")
    previous_by_tool: Dict[str, Optional[str]] = {}
    latest_by_tool: Dict[str, Dict[str, Any]] = {}
    previous_timestamp = 0
    for sequence, event in enumerate(history, 1):
        event_fields = {
            "sequence", "action", "tool_name", "descriptor_sha256", "previous_descriptor_sha256",
            "actor_uid", "timestamp", "reason",
        }
        if not isinstance(event, dict) or set(event) != event_fields:
            raise ToolDescriptorError("tool descriptor review history event has an unsupported field set")
        if type(event.get("sequence")) is not int or event["sequence"] != sequence:
            raise ToolDescriptorError("tool descriptor review history sequence is discontinuous")
        action = event.get("action")
        if action not in {"pin", "revoke"}:
            raise ToolDescriptorError("tool descriptor review history action is invalid")
        event_tool = _label(event.get("tool_name"), "history tool name", 128)
        event_digest = _digest(event.get("descriptor_sha256"), "history descriptor digest")
        previous_digest = event.get("previous_descriptor_sha256")
        if previous_digest is not None:
            _digest(previous_digest, "previous history descriptor digest")
        if previous_digest != previous_by_tool.get(event_tool):
            raise ToolDescriptorError("tool descriptor review history previous digest is discontinuous")
        if type(event.get("actor_uid")) is not int or event["actor_uid"] != manifest["owner_uid"]:
            raise ToolDescriptorError("tool descriptor history actor identity is invalid")
        if type(event.get("timestamp")) is not int or event["timestamp"] <= 0 or event["timestamp"] < previous_timestamp:
            raise ToolDescriptorError("tool descriptor history timestamp is invalid or moved backwards")
        previous_timestamp = event["timestamp"]
        _reason(event.get("reason"), "history review reason")
        previous_by_tool[event_tool] = event_digest
        latest_by_tool[event_tool] = event
    if set(latest_by_tool) != set(entries):
        raise ToolDescriptorError("tool descriptor pins and operator review history contain different tool sets")
    if history and manifest["updated_at"] < history[-1]["timestamp"]:
        raise ToolDescriptorError("descriptor store manifest update timestamp predates its last review event")
    for tool_name, entry in entries.items():
        latest = latest_by_tool[tool_name]
        expected_status = "pinned" if latest["action"] == "pin" else "revoked"
        if entry["status"] != expected_status or entry["descriptor_sha256"] != latest["descriptor_sha256"]:
            raise ToolDescriptorError("active tool descriptor pin differs from the latest operator review event")
        if entry["reviewer_uid"] != latest["actor_uid"] or entry["reviewed_at"] != latest["timestamp"] or entry["reason"] != latest["reason"]:
            raise ToolDescriptorError("tool descriptor pin review metadata differs from its latest history event")
    return manifest, pins, store


def _read_store(
    store_dir: Path,
    project_root: Path,
    expected_server_id: str,
    expected_policy_sha256: Optional[str] = None,
    expected_capability_manifest_sha256: Optional[str] = None,
    gateway_uid: Optional[int] = None,
    agent_uid: Optional[int] = None,
    server_uid: Optional[int] = None,
    operator_uid: Optional[int] = None,
    operator_gid: Optional[int] = None,
    exclusive: bool = False,
) -> Tuple[Dict[str, Any], Dict[str, Any], Path, int]:
    store = _absolute_path_without_symlinks(Path(store_dir))
    # Read the operator-owned identity before opening the coordination lock.
    stat_result = store.lstat()
    if not stat.S_ISDIR(stat_result.st_mode) or stat.S_IMODE(stat_result.st_mode) != 0o2750:
        raise ToolDescriptorError("tool descriptor store directory must have mode 02750")
    descriptor = _lock(store, stat_result.st_uid, stat_result.st_gid, exclusive)
    try:
        manifest, pins, store = _load_store_unlocked(
            store, project_root, expected_server_id, expected_policy_sha256,
            expected_capability_manifest_sha256, gateway_uid, agent_uid, server_uid,
            operator_uid, operator_gid,
        )
        return manifest, pins, store, descriptor
    except Exception:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)
        raise


def _release_lock(descriptor: int) -> None:
    try:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
    finally:
        os.close(descriptor)


def initialize_tool_descriptor_store(
    store_dir: Path,
    project_root: Path,
    trusted_policy_store: Path,
    policy_sha256: str,
    capability_store: Path,
    gateway_uid: int,
    agent_uid: int,
    server_uid: int,
    server_id: str,
) -> Dict[str, Any]:
    """Create a protected operator-owned descriptor pin store for one MCP server."""
    if os.name != "posix" or fcntl is None or not (sys.platform.startswith("linux") or sys.platform == "darwin"):
        raise ToolDescriptorError("strict MCP tool descriptor stores require Linux or macOS POSIX filesystems")
    root = Path(project_root).resolve(strict=True)
    trusted = Path(trusted_policy_store).resolve(strict=True)
    capabilities = Path(capability_store).resolve(strict=True)
    trusted_report = verify_policy_store(trusted, policy_sha256, root, require_owner_separation=False)
    operator_uid = os.geteuid()
    operator_gid = trusted_report["owner_gid"]
    if trusted_report["owner_uid"] != operator_uid:
        raise ToolDescriptorError("tool descriptor store must be initialized by the trusted policy owner")
    capability_sha = capability_manifest_digest(capabilities)
    cap_manifest_path = capabilities / "manifest.json"
    cap_raw = _read_bounded(cap_manifest_path, 64_000, "capability manifest")
    cap_manifest = _decode(cap_raw, "capability manifest")
    if (
        cap_manifest.get("policy_sha256") != trusted_report["policy_sha256"]
        or cap_manifest.get("owner_uid") != operator_uid or cap_manifest.get("owner_gid") != operator_gid
    ):
        raise ToolDescriptorError("capability store must share the trusted policy owner and policy digest")
    gateway = gateway_uid
    agent = agent_uid
    upstream = server_uid
    for value, label in ((gateway, "gateway UID"), (agent, "agent UID"), (upstream, "server UID")):
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ToolDescriptorError("{0} must be a positive UID".format(label))
    if len({operator_uid, gateway, agent, upstream}) != 4:
        raise ToolDescriptorError("operator, gateway, agent and server must use four distinct OS UIDs")
    try:
        if operator_gid not in _account_groups(gateway):
            raise ToolDescriptorError("gateway account must belong to the operator descriptor-read group")
        if operator_gid in _account_groups(agent) or operator_gid in _account_groups(upstream):
            raise ToolDescriptorError("agent and upstream server must not belong to the operator descriptor group")
    except ToolDescriptorError:
        raise
    except Exception as exc:
        raise ToolDescriptorError("could not verify gateway/agent/server supplementary groups") from exc
    server = _label(server_id, "server ID")
    target = Path(os.path.abspath(os.fspath(Path(store_dir).expanduser())))
    protected = (root, trusted, capabilities)
    if any(target == path or target in path.parents or path in target.parents for path in protected):
        raise ToolDescriptorError("tool descriptor store must be separate from project, policy and capability stores")
    if target.exists() or target.is_symlink():
        raise ToolDescriptorError("refusing to overwrite an existing tool descriptor store")
    parent = _absolute_path_without_symlinks(target.parent)
    parent_stat = parent.stat()
    if not parent.is_dir() or not parent_stat.st_mode & stat.S_ISGID or parent_stat.st_gid != operator_gid:
        raise ToolDescriptorError("tool descriptor store parent must be an existing setgid directory with the operator group")
    for path in (trusted, capabilities, target):
        try:
            _check_protected_parent_chain(path, operator_uid, agent)
            _check_protected_parent_chain(path, operator_uid, upstream)
        except (OSError, ValueError) as exc:
            raise ToolDescriptorError("tool descriptor parent chain is not protected from agent/server identities") from exc
    try:
        _assert_acl_free(parent)
    except PolicyStoreError as exc:
        raise ToolDescriptorError("tool descriptor parent ACL check failed") from exc
    os.mkdir(str(target), 0o700)
    now = int(time.time())
    pins = {
        "schema": TOOL_DESCRIPTOR_PINS_SCHEMA,
        "schema_version": 1,
        "server_id": server,
        "policy_sha256": trusted_report["policy_sha256"],
        "capability_manifest_sha256": capability_sha,
        "pins": {},
        "history": [],
    }
    pins_raw = _canonical(pins)
    manifest = {
        "schema": TOOL_DESCRIPTOR_STORE_SCHEMA,
        "schema_version": 1,
        "created_at": now,
        "updated_at": now,
        "owner_uid": operator_uid,
        "owner_gid": operator_gid,
        "gateway_uid": gateway,
        "agent_uid": agent,
        "server_uid": upstream,
        "server_id": server,
        "policy_sha256": trusted_report["policy_sha256"],
        "capability_manifest_sha256": capability_sha,
        "pins_sha256": hashlib.sha256(pins_raw).hexdigest(),
    }
    try:
        root_fd = os.open(str(target), os.O_RDONLY)
        try:
            os.fchown(root_fd, operator_uid, operator_gid)
            os.fchmod(root_fd, 0o700)
            _write_new_readonly(target / TOOL_DESCRIPTOR_PINS, pins_raw, operator_uid, operator_gid)
            _write_new_readonly(target / TOOL_DESCRIPTOR_MANIFEST, _canonical(manifest), operator_uid, operator_gid)
            lock_flags = os.O_RDWR | os.O_CREAT | os.O_EXCL
            if hasattr(os, "O_NOFOLLOW"):
                lock_flags |= os.O_NOFOLLOW
            lock_fd = os.open(str(target / TOOL_DESCRIPTOR_LOCK), lock_flags, 0o640)
            try:
                os.fchown(lock_fd, operator_uid, operator_gid)
                os.fchmod(lock_fd, 0o640)
                os.fsync(lock_fd)
            finally:
                os.close(lock_fd)
            _assert_acl_free(target)
            os.fchmod(root_fd, TOOL_DESCRIPTOR_STORE_DIRECTORY_MODE)
            os.fsync(root_fd)
        finally:
            os.close(root_fd)
        _fsync_directory(parent)
    except Exception:
        # A partial store is deliberately left visible for operator inspection.
        raise
    return {
        "schema": TOOL_DESCRIPTOR_STORE_SCHEMA,
        "created": True,
        "store": str(target),
        "server_id": server,
        "policy_sha256": trusted_report["policy_sha256"],
        "capability_manifest_sha256": capability_sha,
        "gateway_uid": gateway,
        "agent_uid": agent,
        "server_uid": upstream,
        "directory_mode": "2750",
        "file_mode": "0440",
    }


def _mutate_store(
    store_dir: Path,
    project_root: Path,
    server_id: str,
    tool_name: str,
    descriptor: Optional[Dict[str, Any]],
    action: str,
    reason: str,
) -> Dict[str, Any]:
    if os.name != "posix" or fcntl is None:
        raise ToolDescriptorError("tool descriptor store mutation requires POSIX file locking")
    name = _label(tool_name, "tool name", 128)
    rationale = _reason(reason, "operator review reason")
    manifest, pins, store, lock_fd = _read_store(
        store_dir, project_root, server_id, gateway_uid=None, agent_uid=None, server_uid=None, exclusive=True,
    )
    try:
        if os.geteuid() != manifest["owner_uid"]:
            raise ToolDescriptorError("only the descriptor store operator owner may pin or revoke tools")
        current = pins["pins"].get(name)
        previous_digest = current.get("descriptor_sha256") if current else None
        now = int(time.time())
        if action == "pin":
            if descriptor is None:
                raise ToolDescriptorError("pin operation requires a complete tool descriptor")
            clean = _validate_tool_descriptor(descriptor)
            if clean["name"] != name:
                raise ToolDescriptorError("descriptor file tool name differs from --tool-name")
            descriptor_sha = tool_descriptor_digest(server_id, clean)
            status = "pinned"
            entry = {
                "status": status,
                "descriptor": clean,
                "descriptor_sha256": descriptor_sha,
                "reviewer_uid": os.geteuid(),
                "reviewed_at": now,
                "reason": rationale,
            }
        elif action == "revoke":
            if current is None:
                raise ToolDescriptorError("cannot revoke a tool that has never been pinned")
            descriptor_sha = current["descriptor_sha256"]
            entry = dict(current)
            entry.update({"status": "revoked", "reviewer_uid": os.geteuid(), "reviewed_at": now, "reason": rationale})
            status = "revoked"
        else:
            raise ToolDescriptorError("unsupported descriptor store mutation")
        pins = dict(pins)
        pin_entries = dict(pins["pins"])
        pin_entries[name] = entry
        pins["pins"] = pin_entries
        history = list(pins["history"])
        if history and now < history[-1]["timestamp"]:
            raise ToolDescriptorError("system clock moved backwards relative to operator descriptor review history")
        history.append({
            "sequence": len(history) + 1,
            "action": action,
            "tool_name": name,
            "descriptor_sha256": descriptor_sha,
            "previous_descriptor_sha256": previous_digest,
            "actor_uid": os.geteuid(),
            "timestamp": now,
            "reason": rationale,
        })
        if len(history) > MAX_TOOL_HISTORY:
            raise ToolDescriptorError("tool descriptor review history reached its configured limit")
        pins["history"] = history
        pins_raw = _canonical(pins)
        manifest = dict(manifest)
        manifest["updated_at"] = now
        manifest["pins_sha256"] = hashlib.sha256(pins_raw).hexdigest()
        _atomic_replace_readonly(store, store / TOOL_DESCRIPTOR_PINS, pins_raw, manifest["owner_uid"], manifest["owner_gid"])
        _atomic_replace_readonly(store, store / TOOL_DESCRIPTOR_MANIFEST, _canonical(manifest), manifest["owner_uid"], manifest["owner_gid"])
        return {
            "valid": True,
            "action": action,
            "server_id": server_id,
            "tool_name": name,
            "status": status,
            "descriptor_sha256": descriptor_sha,
            "previous_descriptor_sha256": previous_digest,
            "reviewer_uid": os.geteuid(),
            "updated_at": now,
            "reason": rationale,
            "message": "Descriptor store updated atomically; gateway reads observe the new pin/revocation after the shared lock is released.",
        }
    finally:
        _release_lock(lock_fd)


def pin_tool_descriptor(store_dir: Path, project_root: Path, server_id: str,
                        descriptor: Mapping[str, Any], reason: str) -> Dict[str, Any]:
    clean = _validate_tool_descriptor(dict(descriptor))
    return _mutate_store(store_dir, project_root, server_id, clean["name"], clean, "pin", reason)


def revoke_tool_descriptor(store_dir: Path, project_root: Path, server_id: str,
                           tool_name: str, reason: str) -> Dict[str, Any]:
    return _mutate_store(store_dir, project_root, server_id, tool_name, None, "revoke", reason)


def review_tool_descriptor(store_dir: Path, project_root: Path, server_id: str,
                           descriptor: Mapping[str, Any]) -> Dict[str, Any]:
    clean = _validate_tool_descriptor(dict(descriptor))
    manifest, pins, store, lock_fd = _read_store(store_dir, project_root, server_id)
    try:
        entry = pins["pins"].get(clean["name"])
        observed = tool_descriptor_digest(server_id, clean)
        expected = entry.get("descriptor_sha256") if entry else None
        return {
            "valid": True,
            "server_id": server_id,
            "tool_name": clean["name"],
            "status": entry.get("status") if entry else _UNRECOGNIZED_STATUS,
            "matches_pin": bool(entry and entry.get("status") == "pinned" and expected == observed),
            "expected_descriptor_sha256": expected,
            "observed_descriptor_sha256": observed,
            "message": "Descriptor matches the active operator pin." if entry and entry.get("status") == "pinned" and expected == observed else "Descriptor is unpinned, revoked or has drifted; do not invoke until operator review and re-pin.",
        }
    finally:
        _release_lock(lock_fd)


def list_tool_descriptor_pins(store_dir: Path, project_root: Path, server_id: str,
                              expected_policy_sha256: Optional[str] = None,
                              expected_capability_manifest_sha256: Optional[str] = None,
                              gateway_uid: Optional[int] = None,
                              agent_uid: Optional[int] = None,
                              server_uid: Optional[int] = None,
                              operator_uid: Optional[int] = None,
                              operator_gid: Optional[int] = None) -> Dict[str, Any]:
    manifest, pins, store, lock_fd = _read_store(
        store_dir, project_root, server_id, expected_policy_sha256,
        expected_capability_manifest_sha256, gateway_uid, agent_uid, server_uid,
        operator_uid, operator_gid,
    )
    try:
        return {
            "manifest": manifest,
            "pins": pins["pins"],
            "history_count": len(pins["history"]),
        }
    finally:
        _release_lock(lock_fd)


def verify_tool_descriptor_store(store_dir: Path, project_root: Path, server_id: str,
                                 expected_policy_sha256: Optional[str] = None,
                                 expected_capability_manifest_sha256: Optional[str] = None,
                                 gateway_uid: Optional[int] = None,
                                 agent_uid: Optional[int] = None,
                                 server_uid: Optional[int] = None,
                                 operator_uid: Optional[int] = None,
                                 operator_gid: Optional[int] = None) -> Dict[str, Any]:
    report = list_tool_descriptor_pins(
        store_dir, project_root, server_id, expected_policy_sha256,
        expected_capability_manifest_sha256, gateway_uid, agent_uid, server_uid,
        operator_uid, operator_gid,
    )
    active = sum(1 for entry in report["pins"].values() if entry["status"] == "pinned")
    revoked = sum(1 for entry in report["pins"].values() if entry["status"] == "revoked")
    return {
        "valid": True,
        "schema": "fvk.tool-descriptor-verification.v1",
        "store": str(Path(store_dir)),
        "server_id": server_id,
        "policy_sha256": report["manifest"]["policy_sha256"],
        "capability_manifest_sha256": report["manifest"]["capability_manifest_sha256"],
        "active_pins": active,
        "revoked_tools": revoked,
        "history_count": report["history_count"],
        "message": "Tool descriptor pin store integrity and OS trust bindings are valid.",
    }


def verify_tool_descriptor_pin(store_dir: Path, project_root: Path, server_id: str,
                               descriptor: Mapping[str, Any], policy_sha256: str,
                               capability_manifest_sha256: str, gateway_uid: int,
                               agent_uid: int, server_uid: int,
                               operator_uid: int, operator_gid: int) -> Dict[str, Any]:
    clean = _validate_tool_descriptor(dict(descriptor))
    report = list_tool_descriptor_pins(
        store_dir, project_root, server_id, policy_sha256,
        capability_manifest_sha256, gateway_uid, agent_uid, server_uid,
        operator_uid, operator_gid,
    )
    entry = report["pins"].get(clean["name"])
    observed = tool_descriptor_digest(server_id, clean)
    expected = entry.get("descriptor_sha256") if entry else None
    if not entry or entry.get("status") != "pinned" or expected != observed:
        status = entry.get("status") if entry else _UNRECOGNIZED_STATUS
        raise ToolDescriptorError(
            "MCP tool descriptor is not actively pinned for server {0} (tool={1}, status={2}, expected={3}, observed={4})".format(
                server_id, clean["name"], status, expected or "none", observed
            )
        )
    return {"tool_name": clean["name"], "descriptor_sha256": observed, "status": "pinned"}


__all__ = [
    "TOOL_DESCRIPTOR_PROTOCOL_VERSION",
    "ToolDescriptorError",
    "initialize_tool_descriptor_store",
    "list_tool_descriptor_pins",
    "load_tool_descriptor_file",
    "pin_tool_descriptor",
    "review_tool_descriptor",
    "revoke_tool_descriptor",
    "tool_descriptor_digest",
    "verify_tool_descriptor_pin",
    "verify_tool_descriptor_store",
]
