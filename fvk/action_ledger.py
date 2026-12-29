"""Operator-owned, checkpointed action receipts for strict MCP stdio gateways.

The gateway never receives the receipt HMAC key and cannot write receipt or
checkpoint files. It submits payloads over a peer-credential-checked Unix socket;
the operator process stores only keyed digests and bounded metadata.
"""

from __future__ import annotations

try:
    import fcntl
except ImportError:  # pragma: no cover - strict receipt mode fails closed on Windows.
    fcntl = None  # type: ignore[assignment]

try:
    import pwd
except ImportError:  # pragma: no cover - strict receipt mode fails closed on Windows.
    pwd = None  # type: ignore[assignment]

import ctypes
import errno
import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import stat
import struct
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple
from urllib.parse import urlsplit

from fvk.capability_leases import _check_protected_parent_chain
from fvk.policy_store import (
    PolicyStoreError,
    _absolute_path_without_symlinks,
    _assert_acl_free,
    _read_regular_file,
    verify_policy_store,
)

ACTION_LEDGER_MANIFEST_SCHEMA = "fvk.action-ledger-store.v1"
ACTION_RECEIPT_SCHEMA = "fvk.action-receipt.v1"
ACTION_CHECKPOINT_SCHEMA = "fvk.action-checkpoint.v1"
ACTION_LEDGER_PROTOCOL = "fvk.action-ledger-socket.v1"
ACTION_LEDGER_KEY = "receipt.key"
ACTION_LEDGER_MANIFEST = "manifest.json"
ACTION_LEDGER_RECORDS = "records"
ACTION_LEDGER_CHECKPOINTS = "checkpoints"
MAX_ACTION_LEDGER_MESSAGE_BYTES = 16 * 1024 * 1024 + 128 * 1024
MAX_ACTION_LEDGER_RECORDS = 100_000
MAX_ACTION_LATENCY_MS = 86_400_000
_HEX32 = set("0123456789" + "abcdef")
_HEX64 = _HEX32
_ACTION_OUTCOMES = frozenset({
    "completed", "upstream_error", "suppressed", "late_after_cancel", "late_after_timeout",
    "operator_reconciled_completed", "operator_reconciled_not_executed", "operator_reconciled_unknown",
})
_ERROR_CATEGORIES = frozenset({
    "none", "upstream_rpc_error", "upstream_tool_error", "response_blocked", "response_invalid",
    "response_audit_error", "operator_reconciliation",
})


class ActionLedgerError(ValueError):
    """Raised when the action ledger trust, persistence or protocol boundary fails."""


@dataclass
class ActionLedgerRuntimeState:
    """Validated in-memory append state, rebuilt on startup or external change."""

    next_sequence: int
    previous_receipt_hmac_sha256: str
    previous_checkpoint_id: Optional[str]
    prefix_chain_sha256: str
    actions: Dict[str, Dict[str, Any]]
    records_directory_snapshot: Tuple[int, int, int, int]
    checkpoints_directory_snapshot: Tuple[int, int, int, int]
    dirty: bool = False


@dataclass
class ActionLedgerContext:
    store_dir: Path
    policy_store: Path
    capability_store: Path
    project_root: Path
    operator_uid: int
    operator_gid: int
    gateway_uid: int
    agent_uid: int
    server_uid: int
    policy_sha256: str
    capability_manifest_sha256: str
    key: bytes = dataclass_field(repr=False)
    manifest: Mapping[str, Any] = dataclass_field(repr=False)
    runtime_state: Optional[ActionLedgerRuntimeState] = dataclass_field(default=None, repr=False, compare=False)


def _canonical(value: Any) -> bytes:
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, OverflowError, RecursionError) as exc:
        raise ActionLedgerError("action receipt data is not finite canonical JSON") from exc


def _reject_duplicate_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ActionLedgerError("action ledger JSON contains a duplicate object key")
        result[key] = value
    return result


def _reject_nonfinite(value: str) -> None:
    raise ActionLedgerError("action ledger JSON contains a non-finite number")


def _decode(raw: bytes, label: str) -> Dict[str, Any]:
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_nonfinite)
    except ActionLedgerError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ActionLedgerError("{0} is not valid bounded UTF-8 JSON".format(label)) from exc
    if not isinstance(value, dict):
        raise ActionLedgerError("{0} must be a JSON object".format(label))
    return value


def _digest(value: Any, label: str) -> str:
    if not isinstance(value, str) or len(value) != 64 or any(char not in _HEX64 for char in value):
        raise ActionLedgerError("{0} must be a lowercase SHA-256 digest".format(label))
    return value


def _label(value: Any, label: str, maximum: int = 128) -> str:
    if not isinstance(value, str) or not value or len(value) > maximum or any(ord(char) < 33 or ord(char) == 127 for char in value):
        raise ActionLedgerError("{0} must be a bounded non-empty printable label".format(label))
    return value


def _credential_audience(value: Any) -> str:
    if (
        not isinstance(value, str) or not value or len(value) > 2048 or not value.isascii()
        or any(ord(char) < 33 or ord(char) == 127 for char in value)
        or re.search(r'[\s<>"{}|\\^`]', value)
        or re.search(r"%(?![0-9A-Fa-f]{2})", value)
    ):
        raise ActionLedgerError("credential audience must be a bounded HTTPS URI")
    try:
        parsed = urlsplit(value)
        if (
            parsed.scheme.lower() != "https" or not parsed.hostname
            or parsed.username is not None or parsed.password is not None
            or parsed.query or parsed.fragment
        ):
            raise ValueError("unsafe audience URI")
        port = parsed.port
        if port is not None and not 1 <= port <= 65535:
            raise ValueError("audience port is outside the valid range")
    except ValueError as exc:
        raise ActionLedgerError("credential audience must be an absolute HTTPS URI without credentials/query/fragment") from exc
    return value


def _uid(value: Any, label: str, allow_zero: bool = True) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < (0 if allow_zero else 1):
        raise ActionLedgerError("{0} must be a valid non-negative UID".format(label))
    return value


def _fsync_dir(path: Path) -> None:
    descriptor = os.open(str(path), os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _write_immutable(path: Path, raw: bytes, owner_uid: int, owner_gid: int) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = -1
    try:
        descriptor = os.open(str(path), flags, 0o600)
        details = os.fstat(descriptor)
        if not stat.S_ISREG(details.st_mode):
            raise ActionLedgerError("action ledger destination is not a regular file")
        if details.st_uid != owner_uid or details.st_gid != owner_gid:
            os.fchown(descriptor, owner_uid, owner_gid)
        os.fchmod(descriptor, 0o400)
        view = memoryview(raw)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise ActionLedgerError("could not write complete action ledger record")
            view = view[written:]
        os.fsync(descriptor)
        final = os.fstat(descriptor)
        if final.st_uid != owner_uid or final.st_gid != owner_gid or stat.S_IMODE(final.st_mode) != 0o400:
            raise ActionLedgerError("action ledger record owner/group/mode verification failed")
    except FileExistsError as exc:
        raise ActionLedgerError("refusing to overwrite an existing action ledger record") from exc
    except OSError as exc:
        raise ActionLedgerError("could not durably write action ledger record ({0})".format(type(exc).__name__)) from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    try:
        _assert_acl_free(path)
    except PolicyStoreError as exc:
        raise ActionLedgerError("new action ledger record has an unexpected ACL") from exc
    _fsync_dir(path.parent)


def _file_bytes(path: Path, maximum: int = MAX_ACTION_LEDGER_MESSAGE_BYTES) -> bytes:
    try:
        raw = _read_regular_file(path, maximum)
    except PolicyStoreError as exc:
        raise ActionLedgerError("cannot safely read action ledger file: {0}".format(exc)) from exc
    return raw


def _account_groups(uid: int) -> set:
    if pwd is None or not hasattr(os, "getgrouplist"):
        raise ActionLedgerError("cannot verify supplementary OS groups for strict action ledger identities")
    try:
        account = pwd.getpwuid(uid)
        return set(os.getgrouplist(account.pw_name, account.pw_gid))
    except (KeyError, OSError) as exc:
        raise ActionLedgerError("configured action ledger UID must resolve to a local OS account") from exc


def _assert_runtime_groups(gateway_uid: int, agent_uid: int, server_uid: int, operator_gid: int) -> None:
    if len({os.geteuid(), gateway_uid, agent_uid, server_uid}) != 4:
        raise ActionLedgerError("operator, gateway, agent and server must use four distinct OS UIDs")
    if operator_gid not in _account_groups(gateway_uid):
        raise ActionLedgerError("gateway account must belong to the operator-controlled receipt group")
    for uid, label in ((agent_uid, "agent"), (server_uid, "server")):
        if operator_gid in _account_groups(uid):
            raise ActionLedgerError("{0} account must not belong to the operator-controlled receipt group".format(label))


def _capability_manifest(capability_store: Path) -> Tuple[Dict[str, Any], bytes]:
    manifest_path = capability_store / "manifest.json"
    try:
        _assert_acl_free(capability_store)
        _assert_acl_free(manifest_path)
        raw = _file_bytes(manifest_path, 64_000)
        manifest = _decode(raw, "capability store manifest")
        details = manifest_path.lstat()
        store_details = capability_store.lstat()
    except (OSError, ActionLedgerError, PolicyStoreError) as exc:
        raise ActionLedgerError("cannot safely inspect capability store manifest") from exc
    if (
        not stat.S_ISDIR(store_details.st_mode)
        or stat.S_IMODE(store_details.st_mode) != 0o2750
        or not stat.S_ISREG(details.st_mode)
        or stat.S_IMODE(details.st_mode) != 0o440
        or details.st_uid != store_details.st_uid
        or details.st_gid != store_details.st_gid
        or manifest.get("schema") != "fvk.capability-store.v1"
        or type(manifest.get("schema_version")) is not int
        or manifest.get("schema_version") != 1
        or manifest.get("owner_uid") != store_details.st_uid
        or manifest.get("owner_gid") != store_details.st_gid
    ):
        raise ActionLedgerError("capability store manifest has an unsupported owner, mode or schema")
    return manifest, raw


def capability_manifest_digest(capability_store: Path) -> str:
    """Return the SHA-256 pin of the currently verified capability-store manifest bytes."""
    _, raw = _capability_manifest(Path(capability_store))
    return hashlib.sha256(raw).hexdigest()


def initialize_action_ledger_store(
    store_dir: Path,
    project_root: Path,
    policy_store: Path,
    policy_sha256: str,
    capability_store: Path,
    gateway_uid: int,
    agent_uid: int,
    server_uid: int,
) -> Dict[str, Any]:
    """Create a new private operator-owned receipt store bound to strict policy and identities."""
    if os.name != "posix" or fcntl is None or not (sys.platform.startswith("linux") or sys.platform == "darwin"):
        raise ActionLedgerError("strict action receipt stores require Linux or macOS POSIX filesystems")
    root = Path(project_root).resolve(strict=True)
    trusted = Path(policy_store).resolve(strict=True)
    capabilities = Path(capability_store).resolve(strict=True)
    expected_policy = _digest(policy_sha256, "trusted policy SHA-256")
    trusted_report = verify_policy_store(trusted, expected_policy, root, require_owner_separation=False)
    operator_uid = os.geteuid()
    if trusted_report["owner_uid"] != operator_uid:
        raise ActionLedgerError("action ledger must be initialized by the trusted policy store owner")
    operator_gid = trusted_report["owner_gid"]
    cap_manifest, cap_raw = _capability_manifest(capabilities)
    if cap_manifest.get("policy_sha256") != expected_policy:
        raise ActionLedgerError("capability store is not bound to the selected trusted policy digest")
    if type(cap_manifest.get("owner_uid")) is not int or type(cap_manifest.get("owner_gid")) is not int:
        raise ActionLedgerError("capability store owner identities must be integers")
    if cap_manifest.get("owner_uid") != operator_uid or cap_manifest.get("owner_gid") != operator_gid:
        raise ActionLedgerError("capability and trusted policy stores must have the same operator owner/group")
    gateway = _uid(gateway_uid, "gateway UID", allow_zero=False)
    agent = _uid(agent_uid, "agent UID", allow_zero=False)
    server = _uid(server_uid, "server UID", allow_zero=False)
    _assert_runtime_groups(gateway, agent, server, operator_gid)
    for trusted_path in (trusted, capabilities):
        try:
            _check_protected_parent_chain(trusted_path, operator_uid, agent)
            _check_protected_parent_chain(trusted_path, operator_uid, server)
        except (OSError, ValueError) as exc:
            raise ActionLedgerError("trusted policy/capability parent chain is not protected from agent/server identities") from exc

    target = Path(os.path.abspath(os.fspath(Path(store_dir).expanduser())))
    if target.exists() or target.is_symlink():
        raise ActionLedgerError("refusing to overwrite an existing action ledger store")
    protected_roots = (root, trusted, capabilities)
    if any(target == protected or target in protected.parents or protected in target.parents for protected in protected_roots):
        raise ActionLedgerError("action ledger store must be separate from and external to project, trusted policy and capability stores")
    if (
        trusted == root or root in trusted.parents or trusted in root.parents
        or capabilities == root or root in capabilities.parents or capabilities in root.parents
        or capabilities == trusted or trusted in capabilities.parents or capabilities in trusted.parents
    ):
        raise ActionLedgerError("trusted policy and capability stores must be separate from each other and the project root")
    parent = _absolute_path_without_symlinks(target.parent)
    try:
        _check_protected_parent_chain(target, operator_uid, agent)
        _check_protected_parent_chain(target, operator_uid, server)
    except (OSError, ValueError) as exc:
        raise ActionLedgerError("action ledger parent chain is not protected from agent/server identities") from exc
    parent_stat = parent.stat()
    if not parent.is_dir() or not parent_stat.st_mode & stat.S_ISGID or parent_stat.st_gid != operator_gid:
        raise ActionLedgerError("action ledger parent must be an existing setgid directory owned by the operator group")
    try:
        _assert_acl_free(parent)
    except PolicyStoreError as exc:
        raise ActionLedgerError("action ledger parent ACL check failed") from exc

    os.mkdir(str(target), 0o700)
    try:
        root_fd = os.open(str(target), os.O_RDONLY)
        try:
            os.fchown(root_fd, operator_uid, operator_gid)
            os.fchmod(root_fd, 0o700)
            os.fsync(root_fd)
        finally:
            os.close(root_fd)
        for name in (ACTION_LEDGER_RECORDS, ACTION_LEDGER_CHECKPOINTS):
            child = target / name
            os.mkdir(str(child), 0o700)
            child_fd = os.open(str(child), os.O_RDONLY)
            try:
                os.fchown(child_fd, operator_uid, operator_gid)
                os.fchmod(child_fd, 0o700)
                os.fsync(child_fd)
            finally:
                os.close(child_fd)
        key = secrets.token_bytes(32)
        key_path = target / ACTION_LEDGER_KEY
        key_fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
        try:
            os.fchown(key_fd, operator_uid, operator_gid)
            os.fchmod(key_fd, 0o400)
            view = memoryview(key)
            while view:
                written = os.write(key_fd, view)
                if written <= 0:
                    raise ActionLedgerError("could not write complete action ledger HMAC key")
                view = view[written:]
            os.fsync(key_fd)
            key_details = os.fstat(key_fd)
            if (
                not stat.S_ISREG(key_details.st_mode) or key_details.st_uid != operator_uid
                or key_details.st_gid != operator_gid or stat.S_IMODE(key_details.st_mode) != 0o400
                or key_details.st_size != 32
            ):
                raise ActionLedgerError("action ledger HMAC key owner/group/mode/size verification failed")
        finally:
            os.close(key_fd)
        manifest = {
            "schema": ACTION_LEDGER_MANIFEST_SCHEMA,
            "schema_version": 1,
            "created_at": int(time.time()),
            "operator_uid": operator_uid,
            "operator_gid": operator_gid,
            "gateway_uid": gateway,
            "agent_uid": agent,
            "server_uid": server,
            "policy_store": str(trusted),
            "policy_sha256": expected_policy,
            "capability_store": str(capabilities),
            "capability_manifest_sha256": hashlib.sha256(cap_raw).hexdigest(),
        }
        _write_immutable(target / ACTION_LEDGER_MANIFEST, _canonical(manifest) + b"\n", operator_uid, operator_gid)
        _assert_acl_free(key_path)
        _assert_acl_free(target)
        for dirname in (ACTION_LEDGER_RECORDS, ACTION_LEDGER_CHECKPOINTS):
            _assert_acl_free(target / dirname)
        _fsync_dir(target)
    except Exception:
        # Do not recursively erase a partially initialized security store. It is
        # deliberately left visible for operator inspection and explicit cleanup.
        raise
    return {"schema": ACTION_LEDGER_MANIFEST_SCHEMA, "store": str(target), "policy_sha256": expected_policy,
            "capability_manifest_sha256": hashlib.sha256(cap_raw).hexdigest(), "operator_uid": operator_uid,
            "operator_gid": operator_gid, "gateway_uid": gateway, "agent_uid": agent, "server_uid": server}


def load_action_ledger_context(store_dir: Path, project_root: Path) -> ActionLedgerContext:
    """Load and verify the operator-owned receipt store, trusted policy and capability binding."""
    if os.name != "posix" or fcntl is None or not (sys.platform.startswith("linux") or sys.platform == "darwin"):
        raise ActionLedgerError("strict action receipt stores require Linux or macOS POSIX filesystems")
    store = _absolute_path_without_symlinks(Path(store_dir))
    root = Path(project_root).resolve(strict=True)
    store_stat = store.lstat()
    if not stat.S_ISDIR(store_stat.st_mode) or stat.S_IMODE(store_stat.st_mode) != 0o700:
        raise ActionLedgerError("action ledger store directory must be an operator-owned mode-0700 directory")
    if store_stat.st_uid != os.geteuid():
        raise ActionLedgerError("action ledger store must be opened by its operator owner")
    try:
        _assert_acl_free(store)
    except PolicyStoreError as exc:
        raise ActionLedgerError("action ledger store ACL check failed") from exc
    for dirname in (ACTION_LEDGER_RECORDS, ACTION_LEDGER_CHECKPOINTS):
        child = store / dirname
        child_stat = child.lstat()
        if not stat.S_ISDIR(child_stat.st_mode) or stat.S_IMODE(child_stat.st_mode) != 0o700 or child_stat.st_uid != os.geteuid() or child_stat.st_gid != store_stat.st_gid:
            raise ActionLedgerError("action ledger internal directories must be operator-owned mode 0700")
        try:
            _assert_acl_free(child)
        except PolicyStoreError as exc:
            raise ActionLedgerError("action ledger internal directory ACL check failed") from exc
    manifest_path = store / ACTION_LEDGER_MANIFEST
    key_path = store / ACTION_LEDGER_KEY
    manifest_raw = _file_bytes(manifest_path, 64_000)
    manifest_stat = manifest_path.lstat()
    key_stat = key_path.lstat()
    if (
        stat.S_IMODE(manifest_stat.st_mode) != 0o400 or manifest_stat.st_uid != os.geteuid() or manifest_stat.st_gid != store_stat.st_gid
        or stat.S_IMODE(key_stat.st_mode) != 0o400 or key_stat.st_uid != os.geteuid() or key_stat.st_gid != store_stat.st_gid
    ):
        raise ActionLedgerError("action ledger manifest and HMAC key must be operator-owned mode-0400 files")
    try:
        _assert_acl_free(manifest_path)
        _assert_acl_free(key_path)
    except PolicyStoreError as exc:
        raise ActionLedgerError("action ledger metadata ACL check failed") from exc
    manifest = _decode(manifest_raw, "action ledger manifest")
    required = {
        "schema", "schema_version", "created_at", "operator_uid", "operator_gid", "gateway_uid", "agent_uid", "server_uid",
        "policy_store", "policy_sha256", "capability_store", "capability_manifest_sha256",
    }
    if (
        set(manifest) != required
        or manifest.get("schema") != ACTION_LEDGER_MANIFEST_SCHEMA
        or type(manifest.get("schema_version")) is not int
        or manifest.get("schema_version") != 1
    ):
        raise ActionLedgerError("unsupported action ledger manifest schema or shape")
    operator_uid = _uid(manifest["operator_uid"], "operator UID")
    operator_gid = _uid(manifest["operator_gid"], "operator GID")
    gateway_uid = _uid(manifest["gateway_uid"], "gateway UID", allow_zero=False)
    agent_uid = _uid(manifest["agent_uid"], "agent UID", allow_zero=False)
    server_uid = _uid(manifest["server_uid"], "server UID", allow_zero=False)
    if operator_uid != os.geteuid() or operator_gid != store_stat.st_gid or len({operator_uid, gateway_uid, agent_uid, server_uid}) != 4:
        raise ActionLedgerError("action ledger must be verified by the operator under the four-identity deployment model")
    if store == root or root in store.parents or store in root.parents:
        raise ActionLedgerError("action ledger store must remain separate from and external to the project root")
    try:
        _check_protected_parent_chain(store, operator_uid, agent_uid)
        _check_protected_parent_chain(store, operator_uid, server_uid)
    except (OSError, ValueError) as exc:
        raise ActionLedgerError("action ledger store parent chain is no longer protected") from exc
    if type(manifest["created_at"]) is not int or manifest["created_at"] < 0:
        raise ActionLedgerError("action ledger creation timestamp is invalid")
    policy_sha = _digest(manifest["policy_sha256"], "policy digest")
    capability_sha = _digest(manifest["capability_manifest_sha256"], "capability manifest digest")
    for path_field in ("policy_store", "capability_store"):
        raw_path = manifest[path_field]
        if not isinstance(raw_path, str) or not raw_path.startswith("/") or len(raw_path) > 4096 or any(ord(char) < 32 or ord(char) == 127 for char in raw_path):
            raise ActionLedgerError("action ledger manifest contains an invalid trusted store path")
    policy_store = Path(manifest["policy_store"])
    capability_store = Path(manifest["capability_store"])
    for protected in (policy_store, capability_store):
        if store == protected or store in protected.parents or protected in store.parents:
            raise ActionLedgerError("action ledger store must remain separate from trusted policy and capability stores")
    if (
        capability_store == root or root in capability_store.parents or capability_store in root.parents
        or capability_store == policy_store or capability_store in policy_store.parents or policy_store in capability_store.parents
    ):
        raise ActionLedgerError("capability store must remain external to and separate from the project and policy stores")
    trusted_report = verify_policy_store(policy_store, policy_sha, root, require_owner_separation=False)
    if trusted_report["owner_uid"] != operator_uid or trusted_report["owner_gid"] != operator_gid:
        raise ActionLedgerError("action ledger and trusted policy operator identities differ")
    for trusted_path in (policy_store, capability_store):
        try:
            _check_protected_parent_chain(trusted_path, operator_uid, agent_uid)
            _check_protected_parent_chain(trusted_path, operator_uid, server_uid)
        except (OSError, ValueError) as exc:
            raise ActionLedgerError("trusted policy/capability parent chain is no longer protected") from exc
    cap_manifest, cap_raw = _capability_manifest(capability_store)
    if hashlib.sha256(cap_raw).hexdigest() != capability_sha or cap_manifest.get("policy_sha256") != policy_sha:
        raise ActionLedgerError("action ledger capability store binding changed")
    if cap_manifest.get("owner_uid") != operator_uid or cap_manifest.get("owner_gid") != operator_gid:
        raise ActionLedgerError("action ledger and capability store operator identities differ")
    if trusted_report["owner_uid"] != operator_uid or trusted_report["owner_gid"] != operator_gid:
        raise ActionLedgerError("action ledger and trusted policy owner identities differ")
    _assert_runtime_groups(gateway_uid, agent_uid, server_uid, operator_gid)
    key = _file_bytes(key_path, 64)
    if len(key) != 32:
        raise ActionLedgerError("action ledger HMAC key must contain exactly 32 bytes")
    return ActionLedgerContext(store, policy_store, capability_store, root, operator_uid, operator_gid,
                               gateway_uid, agent_uid, server_uid, policy_sha, capability_sha, key, manifest)


def _hmac(key: bytes, purpose: str, value: Any) -> str:
    return hmac.new(key, purpose.encode("ascii") + b"\0" + _canonical(value), hashlib.sha256).hexdigest()


def _sign(body: Mapping[str, Any], key: bytes) -> Dict[str, Any]:
    record = dict(body)
    record["receipt_hmac_sha256"] = hmac.new(key, b"fvk.action.receipt.v1\0" + _canonical(record), hashlib.sha256).hexdigest()
    return record


def _verify_receipt(record: Dict[str, Any], key: bytes) -> None:
    signature = _digest(record.get("receipt_hmac_sha256"), "receipt HMAC")
    body = dict(record)
    del body["receipt_hmac_sha256"]
    expected = hmac.new(key, b"fvk.action.receipt.v1\0" + _canonical(body), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected):
        raise ActionLedgerError("action receipt HMAC verification failed")


def _read_store_record(context: ActionLedgerContext, path: Path, maximum: int) -> bytes:
    details = path.lstat()
    if not stat.S_ISREG(details.st_mode) or stat.S_IMODE(details.st_mode) != 0o400:
        raise ActionLedgerError("action receipt/checkpoint files must be regular mode-0400 files")
    if details.st_uid != context.operator_uid or details.st_gid != context.operator_gid:
        raise ActionLedgerError("action receipt/checkpoint owner or group changed")
    try:
        _assert_acl_free(path)
    except PolicyStoreError as exc:
        raise ActionLedgerError("action receipt/checkpoint ACL verification failed") from exc
    return _file_bytes(path, maximum)


def _record_files(context: ActionLedgerContext) -> List[Tuple[Path, bytes, Dict[str, Any]]]:
    entries: List[Tuple[Path, bytes, Dict[str, Any]]] = []
    paths = sorted((context.store_dir / ACTION_LEDGER_RECORDS).iterdir(), key=lambda item: item.name)
    if len(paths) > MAX_ACTION_LEDGER_RECORDS:
        raise ActionLedgerError("action receipt count exceeds the configured bound")
    for path in paths:
        if path.name.startswith(".") or not path.name.endswith(".json"):
            raise ActionLedgerError("unexpected file in action receipt directory")
        raw = _read_store_record(context, path, MAX_ACTION_LEDGER_MESSAGE_BYTES)
        entries.append((path, raw, _decode(raw, "action receipt")))
    return entries


def _checkpoint_files(context: ActionLedgerContext) -> List[Tuple[Path, bytes, Dict[str, Any]]]:
    entries: List[Tuple[Path, bytes, Dict[str, Any]]] = []
    paths = sorted((context.store_dir / ACTION_LEDGER_CHECKPOINTS).iterdir(), key=lambda item: item.name)
    if len(paths) > MAX_ACTION_LEDGER_RECORDS:
        raise ActionLedgerError("action checkpoint count exceeds the configured bound")
    for path in paths:
        if path.name.startswith(".") or not path.name.endswith(".json"):
            raise ActionLedgerError("unexpected file in action checkpoint directory")
        raw = _read_store_record(context, path, 64_000)
        entries.append((path, raw, _decode(raw, "action checkpoint")))
    return entries


def _validate_receipt_chain(context: ActionLedgerContext) -> Tuple[List[Dict[str, Any]], List[Tuple[Path, bytes, Dict[str, Any]]]]:
    entries = _record_files(context)
    records: List[Dict[str, Any]] = []
    previous = "0" * 64
    for expected_seq, (path, _raw, record) in enumerate(entries, 1):
        if path.name != "{0:012d}.json".format(expected_seq):
            raise ActionLedgerError("action receipt sequence has a gap, duplicate or reordered file")
        required = {
            "schema", "schema_version", "sequence", "record_id", "timestamp_utc", "operator_uid", "gateway_uid",
            "agent_uid", "server_uid", "phase", "action_id", "principal", "task_id", "session_id",
            "server_id", "method", "target_hmac_sha256", "policy_sha256", "lease_id", "lease_sha256",
            "lease_expires_at", "delegation_parent_lease_ids", "delegation_parent_lease_digests", "approval_provider_id", "approval_id", "approver_uid",
            "approved_at", "descriptor_sha256", "decision", "reason", "matched_rule_hmac_sha256",
            "request_hmac_sha256", "response_hmac_sha256", "outcome_class", "latency_ms", "error_category",
            "intent_record_id", "previous_receipt_hmac_sha256", "receipt_hmac_sha256",
        }
        credential_fields = {"credential_provider_id", "credential_audience"}
        caller_fields = {"caller_subject_hmac_sha256", "caller_client_id_hmac_sha256"}
        allowed_record_fields = {
            frozenset(required),
            frozenset(required | {"transport"}),
            frozenset(required | credential_fields),
            frozenset(required | {"transport"} | credential_fields),
            frozenset(required | caller_fields),
            frozenset(required | {"transport"} | caller_fields),
            frozenset(required | credential_fields | caller_fields),
            frozenset(required | {"transport"} | credential_fields | caller_fields),
        }
        if frozenset(record) not in allowed_record_fields or record.get("schema") != ACTION_RECEIPT_SCHEMA or type(record.get("schema_version")) is not int or record["schema_version"] != 1 or type(record.get("sequence")) is not int or record["sequence"] != expected_seq:
            raise ActionLedgerError("action receipt has an unsupported schema, field set or sequence")
        if record.get("previous_receipt_hmac_sha256") != previous:
            raise ActionLedgerError("action receipt chain is discontinuous")
        expected_identities = {
            "operator_uid": context.operator_uid,
            "gateway_uid": context.gateway_uid,
            "agent_uid": context.agent_uid,
            "server_uid": context.server_uid,
        }
        if any(type(record.get(field)) is not int or record[field] != expected for field, expected in expected_identities.items()):
            raise ActionLedgerError("action receipt OS identity binding changed")
        # Historical v1.15 receipts predate the transport field and are stdio by default.
        transport = record.get("transport", "mcp-stdio")
        if not isinstance(transport, str) or transport not in {"mcp-stdio", "mcp-streamable-http"} or record.get("policy_sha256") != context.policy_sha256 or record.get("decision") != "allow":
            raise ActionLedgerError("action receipt transport, policy or decision binding is invalid")
        if record.get("method") not in {"tools/call", "resources/read", "prompts/get", "subscriptions/listen"} or record.get("reason") not in {"profile_allow", "capability_lease_allow"}:
            raise ActionLedgerError("action receipt method or policy reason is invalid")
        for field in ("record_id", "action_id"):
            value = record.get(field)
            if not isinstance(value, str) or len(value) != 32 or any(char not in _HEX32 for char in value):
                raise ActionLedgerError("action receipt {0} is invalid".format(field))
        for field in ("principal", "task_id", "session_id", "server_id"):
            _label(record.get(field), field)
        for field in ("target_hmac_sha256", "lease_sha256", "request_hmac_sha256"):
            _digest(record.get(field), field)
        if not isinstance(record.get("lease_id"), str) or len(record["lease_id"]) != 32 or any(char not in _HEX32 for char in record["lease_id"]):
            raise ActionLedgerError("action receipt lease ID is invalid")
        if type(record.get("lease_expires_at")) is not int or record["lease_expires_at"] <= 0:
            raise ActionLedgerError("action receipt lease expiry is invalid")
        parents = record.get("delegation_parent_lease_ids")
        if not isinstance(parents, list) or len(parents) > 32:
            raise ActionLedgerError("action receipt delegation parent list is invalid")
        for parent_id in parents:
            if not isinstance(parent_id, str) or len(parent_id) != 32 or any(char not in _HEX32 for char in parent_id):
                raise ActionLedgerError("action receipt delegation parent lease ID is invalid")
        if len(parents) != len(set(parents)) or record["lease_id"] in parents:
            raise ActionLedgerError("action receipt delegation parent list contains duplicate/current lease IDs")
        parent_digests = record.get("delegation_parent_lease_digests")
        if not isinstance(parent_digests, list) or len(parent_digests) != len(parents):
            raise ActionLedgerError("action receipt delegation parent digest list is invalid")
        for parent_digest in parent_digests:
            _digest(parent_digest, "delegation parent lease digest")
        approval_fields = ("approval_provider_id", "approval_id", "approver_uid", "approved_at")
        if record["approval_id"] is None:
            if any(record[field] is not None for field in approval_fields):
                raise ActionLedgerError("action receipt approval fields are inconsistent")
        else:
            _label(record["approval_provider_id"], "approval provider ID")
            if not isinstance(record["approval_id"], str) or len(record["approval_id"]) != 32 or any(char not in _HEX32 for char in record["approval_id"]):
                raise ActionLedgerError("action receipt approval ID is invalid")
            if type(record["approver_uid"]) is not int or record["approver_uid"] != context.operator_uid or type(record["approved_at"]) is not int or record["approved_at"] <= 0:
                raise ActionLedgerError("action receipt approval identity or timestamp is invalid")
        if record["descriptor_sha256"] is not None:
            _digest(record["descriptor_sha256"], "descriptor digest")
        if credential_fields.issubset(record):
            provider_id = record["credential_provider_id"]
            audience = record["credential_audience"]
            if provider_id is None and audience is None:
                pass
            elif provider_id is not None and audience is not None:
                if transport != "mcp-streamable-http":
                    raise ActionLedgerError("upstream credential provider provenance requires Streamable HTTP transport")
                _label(provider_id, "credential provider ID")
                _credential_audience(audience)
            else:
                raise ActionLedgerError("credential provider ID and audience receipt fields must be both present or both null")
        if caller_fields.issubset(record):
            subject_digest = record["caller_subject_hmac_sha256"]
            client_digest = record["caller_client_id_hmac_sha256"]
            if subject_digest is None and client_digest is None:
                pass
            elif subject_digest is not None and client_digest is not None:
                if transport != "mcp-streamable-http":
                    raise ActionLedgerError("downstream OAuth caller provenance requires Streamable HTTP transport")
                _digest(subject_digest, "caller subject HMAC")
                _digest(client_digest, "caller client ID HMAC")
            else:
                raise ActionLedgerError("caller subject and client ID HMACs must be both present or both null")
        if record["matched_rule_hmac_sha256"] is not None:
            _digest(record["matched_rule_hmac_sha256"], "matched rule HMAC")
        try:
            timestamp = record["timestamp_utc"]
            if not isinstance(timestamp, str) or not timestamp.endswith("Z"):
                raise ValueError("timestamp is not UTC Z form")
            parsed_timestamp = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
            if parsed_timestamp.utcoffset() != timezone.utc.utcoffset(parsed_timestamp):
                raise ValueError("non-UTC timestamp")
        except (AttributeError, TypeError, ValueError) as exc:
            raise ActionLedgerError("action receipt timestamp is not a UTC ISO-8601 value") from exc
        if record["phase"] == "intent":
            if parsed_timestamp.timestamp() > record["lease_expires_at"]:
                raise ActionLedgerError("action intent timestamp is later than the capability lease expiry")
            if record["approval_id"] is not None and record["approved_at"] > int(parsed_timestamp.timestamp()):
                raise ActionLedgerError("action intent predates its claimed operator approval")
            if any(record[field] is not None for field in ("response_hmac_sha256", "outcome_class", "latency_ms", "error_category", "intent_record_id")):
                raise ActionLedgerError("intent receipt contains outcome-only fields")
        elif record["phase"] == "outcome":
            if record["outcome_class"] not in _ACTION_OUTCOMES or record["error_category"] not in _ERROR_CATEGORIES:
                raise ActionLedgerError("outcome receipt classification is invalid")
            allowed_errors = {
                "completed": {"none"},
                "upstream_error": {"upstream_rpc_error", "upstream_tool_error"},
                "suppressed": {"response_blocked", "response_invalid", "response_audit_error"},
                "late_after_cancel": {"none", "upstream_rpc_error", "upstream_tool_error"},
                "late_after_timeout": {"none", "upstream_rpc_error", "upstream_tool_error"},
                "operator_reconciled_completed": {"operator_reconciliation"},
                "operator_reconciled_not_executed": {"operator_reconciliation"},
                "operator_reconciled_unknown": {"operator_reconciliation"},
            }
            if record["error_category"] not in allowed_errors[record["outcome_class"]]:
                raise ActionLedgerError("outcome receipt category does not match its outcome class")
            if record["response_hmac_sha256"] is not None:
                _digest(record["response_hmac_sha256"], "response HMAC")
            if record["latency_ms"] is not None and (type(record["latency_ms"]) is not int or not 0 <= record["latency_ms"] <= MAX_ACTION_LATENCY_MS):
                raise ActionLedgerError("outcome receipt latency is invalid")
            if not isinstance(record["intent_record_id"], str) or len(record["intent_record_id"]) != 32 or any(char not in _HEX32 for char in record["intent_record_id"]):
                raise ActionLedgerError("outcome receipt intent reference is invalid")
            if record["outcome_class"].startswith("operator_reconciled_"):
                if record["response_hmac_sha256"] is not None or record["latency_ms"] is not None:
                    raise ActionLedgerError("operator reconciliation must not fabricate a response digest or latency")
            elif record["response_hmac_sha256"] is None:
                raise ActionLedgerError("gateway outcome receipt must include the keyed response digest")
        else:
            raise ActionLedgerError("action receipt phase is invalid")
        _verify_receipt(record, context.key)
        previous = record["receipt_hmac_sha256"]
        records.append(record)
    return records, entries


def _advance_prefix_chain(previous_digest: str, record_bytes: bytes) -> str:
    """Incrementally bind each exact immutable receipt byte string into the prefix chain."""
    previous = bytes.fromhex(_digest(previous_digest, "previous receipt prefix digest"))
    return hashlib.sha256(b"fvk.action.prefix.v1\0" + previous + record_bytes).hexdigest()


def _checkpoint_body(context: ActionLedgerContext, record: Mapping[str, Any], prefix_chain_sha256: str, previous_id: Optional[str]) -> Dict[str, Any]:
    return {
        "schema": ACTION_CHECKPOINT_SCHEMA,
        "schema_version": 1,
        "checkpoint_id": uuid.uuid4().hex,
        "sequence": record["sequence"],
        "record_id": record["record_id"],
        "record_hmac_sha256": record["receipt_hmac_sha256"],
        "prefix_chain_sha256": _digest(prefix_chain_sha256, "receipt prefix chain digest"),
        "previous_checkpoint_id": previous_id,
        "created_at": int(time.time()),
    }


def _sign_checkpoint(body: Mapping[str, Any], key: bytes) -> Dict[str, Any]:
    result = dict(body)
    result["checkpoint_hmac_sha256"] = hmac.new(key, b"fvk.action.checkpoint.v1\0" + _canonical(result), hashlib.sha256).hexdigest()
    return result


def _verify_checkpoints(context: ActionLedgerContext, records: List[Dict[str, Any]], record_entries: List[Tuple[Path, bytes, Dict[str, Any]]]) -> List[Dict[str, Any]]:
    entries = _checkpoint_files(context)
    if len(entries) != len(records):
        raise ActionLedgerError("operator checkpoint count does not match the receipt chain")
    checkpoints: List[Dict[str, Any]] = []
    previous_id: Optional[str] = None
    prefix_chain_sha256 = "0" * 64
    for expected_seq, ((path, _raw, checkpoint), record, (_, record_raw, _)) in enumerate(zip(entries, records, record_entries), 1):
        prefix_chain_sha256 = _advance_prefix_chain(prefix_chain_sha256, record_raw)
        expected_name = "{0:012d}.json".format(expected_seq)
        if path.name != expected_name:
            raise ActionLedgerError("checkpoint sequence has a gap, duplicate or reordered file")
        required_checkpoint_fields = {
            "schema", "schema_version", "checkpoint_id", "sequence", "record_id", "record_hmac_sha256",
            "prefix_chain_sha256", "previous_checkpoint_id", "created_at", "checkpoint_hmac_sha256",
        }
        if set(checkpoint) != required_checkpoint_fields or checkpoint.get("schema") != ACTION_CHECKPOINT_SCHEMA or type(checkpoint.get("schema_version")) is not int or checkpoint["schema_version"] != 1:
            raise ActionLedgerError("unsupported action checkpoint schema or field set")
        checkpoint_id = checkpoint.get("checkpoint_id")
        if not isinstance(checkpoint_id, str) or len(checkpoint_id) != 32 or any(char not in _HEX32 for char in checkpoint_id):
            raise ActionLedgerError("action checkpoint ID is invalid")
        if (
            type(checkpoint.get("sequence")) is not int
            or checkpoint["sequence"] != expected_seq
            or checkpoint.get("record_id") != record["record_id"]
            or checkpoint.get("record_hmac_sha256") != record["receipt_hmac_sha256"]
        ):
            raise ActionLedgerError("action checkpoint does not identify its receipt")
        if checkpoint.get("prefix_chain_sha256") != prefix_chain_sha256:
            raise ActionLedgerError("action checkpoint receipt prefix hash chain is discontinuous")
        if checkpoint.get("previous_checkpoint_id") != previous_id:
            raise ActionLedgerError("action checkpoint chain is discontinuous")
        signature = _digest(checkpoint.get("checkpoint_hmac_sha256"), "checkpoint HMAC")
        body = dict(checkpoint)
        del body["checkpoint_hmac_sha256"]
        expected = hmac.new(context.key, b"fvk.action.checkpoint.v1\0" + _canonical(body), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature, expected):
            raise ActionLedgerError("action checkpoint HMAC verification failed")
        if type(checkpoint.get("created_at")) is not int or checkpoint["created_at"] < 0:
            raise ActionLedgerError("action checkpoint timestamp is invalid")
        previous_id = checkpoint["checkpoint_id"]
        checkpoints.append(checkpoint)
    return checkpoints


def _append_checkpoint(context: ActionLedgerContext, record: Mapping[str, Any], prefix_chain_sha256: str, previous_id: Optional[str]) -> Dict[str, Any]:
    body = _checkpoint_body(context, record, prefix_chain_sha256, previous_id)
    checkpoint = _sign_checkpoint(body, context.key)
    path = context.store_dir / ACTION_LEDGER_CHECKPOINTS / "{0:012d}.json".format(record["sequence"])
    _write_immutable(path, _canonical(checkpoint) + b"\n", context.operator_uid, context.operator_gid)
    return checkpoint


def _recover_missing_checkpoints(context: ActionLedgerContext, records: List[Dict[str, Any]], record_entries: List[Tuple[Path, bytes, Dict[str, Any]]]) -> None:
    checkpoint_entries = _checkpoint_files(context)
    if len(checkpoint_entries) > len(records):
        raise ActionLedgerError("action checkpoint tail is ahead of the receipt chain")
    if checkpoint_entries:
        existing = _verify_checkpoints(context, records[:len(checkpoint_entries)], record_entries[:len(checkpoint_entries)])
        previous_id = existing[-1]["checkpoint_id"]
    else:
        previous_id = None
    prefix_chain_sha256 = "0" * 64
    for count, (record, (_, record_raw, _)) in enumerate(zip(records, record_entries)):
        prefix_chain_sha256 = _advance_prefix_chain(prefix_chain_sha256, record_raw)
        if count < len(checkpoint_entries):
            continue
        checkpoint = _append_checkpoint(context, record, prefix_chain_sha256, previous_id)
        previous_id = checkpoint["checkpoint_id"]


def _action_index(records: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    actions: Dict[str, Dict[str, Any]] = {}
    seen_record_ids: set = set()
    for record in records:
        record_id = record.get("record_id")
        if record_id in seen_record_ids:
            raise ActionLedgerError("action receipt record ID is duplicated")
        seen_record_ids.add(record_id)
        action_id = record.get("action_id")
        if not isinstance(action_id, str) or len(action_id) != 32 or any(char not in _HEX32 for char in action_id):
            raise ActionLedgerError("action receipt contains an invalid action ID")
        action = actions.setdefault(action_id, {"intent": None, "outcome": None})
        phase = record.get("phase")
        if phase == "intent":
            if action["intent"] is not None or action["outcome"] is not None:
                raise ActionLedgerError("action ID has duplicate or out-of-order intent receipts")
            action["intent"] = record
        elif phase == "outcome":
            if action["intent"] is None or action["outcome"] is not None:
                raise ActionLedgerError("action outcome has no unique preceding intent")
            intent = action["intent"]
            if record.get("intent_record_id") != intent.get("record_id"):
                raise ActionLedgerError("action outcome references a different intent receipt")
            try:
                intent_time = datetime.fromisoformat(intent["timestamp_utc"].replace("Z", "+00:00"))
                outcome_time = datetime.fromisoformat(record["timestamp_utc"].replace("Z", "+00:00"))
            except (AttributeError, TypeError, ValueError) as exc:
                raise ActionLedgerError("action receipt timestamps cannot be compared") from exc
            if outcome_time < intent_time:
                raise ActionLedgerError("action outcome timestamp predates its intent")
            for field in (
                "principal", "task_id", "session_id", "server_id", "transport", "credential_provider_id",
                "credential_audience", "caller_subject_hmac_sha256", "caller_client_id_hmac_sha256",
                "method", "target_hmac_sha256",
                "policy_sha256", "lease_id", "lease_sha256", "lease_expires_at", "delegation_parent_lease_ids",
                "delegation_parent_lease_digests", "approval_provider_id", "approval_id", "approver_uid", "approved_at", "descriptor_sha256",
                "decision", "reason", "matched_rule_hmac_sha256", "request_hmac_sha256",
            ):
                expected_value = intent.get(field, "mcp-stdio" if field == "transport" else None)
                if record.get(field, "mcp-stdio" if field == "transport" else None) != expected_value:
                    raise ActionLedgerError("action outcome metadata differs from its intent receipt")
            action["outcome"] = record
        else:
            raise ActionLedgerError("action receipt phase is invalid")
    return actions


def _directory_snapshot(path: Path) -> Tuple[int, int, int, int]:
    details = path.lstat()
    if not stat.S_ISDIR(details.st_mode):
        raise ActionLedgerError("action ledger record/checkpoint path is no longer a directory")
    return (details.st_dev, details.st_ino, details.st_mtime_ns, details.st_ctime_ns)


def _load_runtime_state_locked(context: ActionLedgerContext) -> ActionLedgerRuntimeState:
    """Perform one complete startup/recovery scan and build the operator append index."""
    records, entries = _validate_receipt_chain(context)
    _recover_missing_checkpoints(context, records, entries)
    checkpoints = _verify_checkpoints(context, records, entries)
    actions = _action_index(records)
    prefix_chain_sha256 = "0" * 64
    for _, record_raw, _ in entries:
        prefix_chain_sha256 = _advance_prefix_chain(prefix_chain_sha256, record_raw)
    return ActionLedgerRuntimeState(
        next_sequence=len(records) + 1,
        previous_receipt_hmac_sha256=records[-1]["receipt_hmac_sha256"] if records else "0" * 64,
        previous_checkpoint_id=checkpoints[-1]["checkpoint_id"] if checkpoints else None,
        prefix_chain_sha256=prefix_chain_sha256,
        actions=actions,
        records_directory_snapshot=_directory_snapshot(context.store_dir / ACTION_LEDGER_RECORDS),
        checkpoints_directory_snapshot=_directory_snapshot(context.store_dir / ACTION_LEDGER_CHECKPOINTS),
    )


def _runtime_state_locked(context: ActionLedgerContext) -> ActionLedgerRuntimeState:
    """Return a validated append index, rebuilding it after restart, recovery or external append."""
    state = context.runtime_state
    if state is not None and not state.dirty:
        records_snapshot = _directory_snapshot(context.store_dir / ACTION_LEDGER_RECORDS)
        checkpoints_snapshot = _directory_snapshot(context.store_dir / ACTION_LEDGER_CHECKPOINTS)
        if (
            records_snapshot == state.records_directory_snapshot
            and checkpoints_snapshot == state.checkpoints_directory_snapshot
        ):
            return state
    state = _load_runtime_state_locked(context)
    context.runtime_state = state
    return state


def verify_action_ledger(store_dir: Path, project_root: Path) -> Dict[str, Any]:
    """Operator-side verification of receipts, checkpoint chain and unresolved intents."""
    context = load_action_ledger_context(store_dir, project_root)
    with _store_lock(context):
        records, record_entries = _validate_receipt_chain(context)
        checkpoints = _verify_checkpoints(context, records, record_entries)
        actions = _action_index(records)
    unresolved = sorted(action_id for action_id, pair in actions.items() if pair["intent"] is not None and pair["outcome"] is None)
    outcomes: Dict[str, int] = {}
    for pair in actions.values():
        if pair["outcome"] is not None:
            name = pair["outcome"]["outcome_class"]
            outcomes[name] = outcomes.get(name, 0) + 1
    return {
        "valid": True,
        "schema": "fvk.action-ledger-verification.v1",
        "records": len(records),
        "checkpoints": len(checkpoints),
        "actions": len(actions),
        "intents": sum(1 for pair in actions.values() if pair["intent"] is not None),
        "completed_outcomes": sum(1 for pair in actions.values() if pair["outcome"] is not None),
        "unresolved_action_ids": unresolved,
        "unresolved_intents": len(unresolved),
        "outcomes": dict(sorted(outcomes.items())),
        "last_receipt_hmac_sha256": records[-1]["receipt_hmac_sha256"] if records else "0" * 64,
        "last_checkpoint_id": checkpoints[-1]["checkpoint_id"] if checkpoints else None,
        "message": "Action receipt chain and operator-controlled checkpoints are valid." if not unresolved else "Action receipt chain is valid; unresolved intents require operator reconciliation.",
    }


class _StoreLock:
    def __init__(self, path: Path):
        self.path = path
        self.fd = -1

    def __enter__(self) -> "_StoreLock":
        flags = os.O_RDWR | os.O_CREAT
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        self.fd = os.open(str(self.path), flags, 0o600)
        details = os.fstat(self.fd)
        if not stat.S_ISREG(details.st_mode) or details.st_uid != os.geteuid():
            os.close(self.fd)
            self.fd = -1
            raise ActionLedgerError("action ledger lock file has an invalid owner or type")
        if details.st_gid != self.path.parent.stat().st_gid:
            os.fchown(self.fd, os.geteuid(), self.path.parent.stat().st_gid)
        os.fchmod(self.fd, 0o600)
        final = os.fstat(self.fd)
        if final.st_uid != os.geteuid() or final.st_gid != self.path.parent.stat().st_gid or stat.S_IMODE(final.st_mode) != 0o600:
            os.close(self.fd)
            self.fd = -1
            raise ActionLedgerError("action ledger lock file has an invalid owner, group or mode")
        try:
            _assert_acl_free(self.path)
        except PolicyStoreError as exc:
            os.close(self.fd)
            self.fd = -1
            raise ActionLedgerError("action ledger lock ACL check failed") from exc
        fcntl.flock(self.fd, fcntl.LOCK_EX)
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        fcntl.flock(self.fd, fcntl.LOCK_UN)
        os.close(self.fd)
        self.fd = -1


def _store_lock(context: ActionLedgerContext) -> _StoreLock:
    return _StoreLock(context.store_dir / ".receipt.lock")


def _validate_intent_metadata(context: ActionLedgerContext, metadata: Any) -> Dict[str, Any]:
    required = {
        "principal", "task_id", "session_id", "server_id", "method", "target", "policy_sha256",
        "lease_id", "lease_sha256", "lease_expires_at", "delegation_parent_lease_ids", "delegation_parent_lease_digests", "approval_provider_id", "approval_id",
        "approver_uid", "approved_at", "descriptor_sha256", "decision", "reason", "matched_rule",
    }
    optional_fields = {
        "transport", "credential_provider_id", "credential_audience",
        "caller_subject", "caller_client_id",
    }
    if not isinstance(metadata, dict):
        raise ActionLedgerError("action intent metadata has an unsupported field set")
    supplied_optional = set(metadata) - required
    allowed_optional = {
        frozenset(),
        frozenset({"transport"}),
        frozenset({"credential_provider_id", "credential_audience"}),
        frozenset({"caller_subject", "caller_client_id"}),
        frozenset({"transport", "credential_provider_id", "credential_audience"}),
        frozenset({"transport", "caller_subject", "caller_client_id"}),
        frozenset({"credential_provider_id", "credential_audience", "caller_subject", "caller_client_id"}),
        frozenset(optional_fields),
    }
    if set(metadata) - (required | optional_fields) or frozenset(supplied_optional) not in allowed_optional or not required.issubset(metadata):
        raise ActionLedgerError("action intent metadata has an unsupported field set")
    transport = metadata.get("transport", "mcp-stdio")
    if not isinstance(transport, str) or transport not in {"mcp-stdio", "mcp-streamable-http"}:
        raise ActionLedgerError("action receipt transport is unsupported")
    clean: Dict[str, Any] = {
        "transport": transport,
        "credential_provider_id": metadata.get("credential_provider_id"),
        "credential_audience": metadata.get("credential_audience"),
        "caller_subject_hmac_sha256": None,
        "caller_client_id_hmac_sha256": None,
        "principal": _label(metadata["principal"], "principal"),
        "task_id": _label(metadata["task_id"], "task ID"),
        "session_id": _label(metadata["session_id"], "session ID"),
        "server_id": _label(metadata["server_id"], "server ID"),
        "method": metadata["method"],
        "target": _label(metadata["target"], "MCP target", 8192),
        "policy_sha256": _digest(metadata["policy_sha256"], "policy digest"),
        "lease_id": metadata["lease_id"],
        "lease_sha256": _digest(metadata["lease_sha256"], "lease digest"),
        "lease_expires_at": metadata["lease_expires_at"],
        "delegation_parent_lease_ids": metadata["delegation_parent_lease_ids"],
        "delegation_parent_lease_digests": metadata["delegation_parent_lease_digests"],
        "approval_provider_id": metadata["approval_provider_id"],
        "approval_id": metadata["approval_id"],
        "approver_uid": metadata["approver_uid"],
        "approved_at": metadata["approved_at"],
        "descriptor_sha256": metadata["descriptor_sha256"],
        "decision": metadata["decision"],
        "reason": _label(metadata["reason"], "policy reason", 64),
        "matched_rule": metadata["matched_rule"],
    }
    if not isinstance(clean["method"], str) or clean["method"] not in {"tools/call", "resources/read", "prompts/get", "subscriptions/listen"}:
        raise ActionLedgerError("action receipt method is unsupported")
    provider_id = clean["credential_provider_id"]
    audience = clean["credential_audience"]
    if (provider_id is None) != (audience is None):
        raise ActionLedgerError("credential provider ID and audience must be supplied together")
    if provider_id is not None:
        if transport != "mcp-streamable-http":
            raise ActionLedgerError("upstream credential provider provenance requires Streamable HTTP transport")
        _label(provider_id, "credential provider ID")
        clean["credential_audience"] = _credential_audience(audience)
    caller_subject = metadata.get("caller_subject")
    caller_client_id = metadata.get("caller_client_id")
    if (caller_subject is None) != (caller_client_id is None):
        raise ActionLedgerError("caller subject and client ID must be supplied together")
    if caller_subject is not None and caller_client_id is not None:
        if transport != "mcp-streamable-http":
            raise ActionLedgerError("downstream OAuth caller provenance requires Streamable HTTP transport")
        caller_subject = _label(caller_subject, "downstream OAuth subject", 256)
        caller_client_id = _label(caller_client_id, "downstream OAuth client ID", 256)
        clean["caller_subject_hmac_sha256"] = _hmac(context.key, "fvk.action.caller-subject.v1", caller_subject)
        clean["caller_client_id_hmac_sha256"] = _hmac(context.key, "fvk.action.caller-client.v1", caller_client_id)
    if clean["policy_sha256"] != context.policy_sha256 or clean["decision"] != "allow":
        raise ActionLedgerError("action receipt policy binding or decision is invalid")
    if clean["reason"] not in {"profile_allow", "capability_lease_allow"}:
        raise ActionLedgerError("action receipt policy reason is not an allowed stable reason code")
    if not isinstance(clean["lease_id"], str) or len(clean["lease_id"]) != 32 or any(c not in _HEX32 for c in clean["lease_id"]):
        raise ActionLedgerError("action receipt lease ID is invalid")
    if isinstance(clean["lease_expires_at"], bool) or not isinstance(clean["lease_expires_at"], int) or clean["lease_expires_at"] <= 0:
        raise ActionLedgerError("action receipt lease expiry is invalid")
    parent_ids = clean["delegation_parent_lease_ids"]
    if not isinstance(parent_ids, list) or len(parent_ids) > 32:
        raise ActionLedgerError("action receipt delegation parent list is invalid")
    for parent_id in parent_ids:
        if not isinstance(parent_id, str) or len(parent_id) != 32 or any(char not in _HEX32 for char in parent_id):
            raise ActionLedgerError("action receipt delegation parent lease ID is invalid")
    if len(parent_ids) != len(set(parent_ids)) or clean["lease_id"] in parent_ids:
        raise ActionLedgerError("action receipt delegation parent chain contains duplicate/current lease IDs")
    parent_digests = clean["delegation_parent_lease_digests"]
    if not isinstance(parent_digests, list) or len(parent_digests) != len(parent_ids):
        raise ActionLedgerError("action receipt delegation parent digest list does not match the lease ancestry")
    for parent_digest in parent_digests:
        _digest(parent_digest, "delegation parent lease digest")
    approval_fields = ("approval_provider_id", "approval_id", "approver_uid", "approved_at")
    if any(clean[name] is not None for name in approval_fields):
        if not all(clean[name] is not None for name in approval_fields):
            raise ActionLedgerError("action receipt approval metadata is incomplete")
        _label(clean["approval_provider_id"], "approval provider ID")
        if not isinstance(clean["approval_id"], str) or len(clean["approval_id"]) != 32 or any(c not in _HEX32 for c in clean["approval_id"]):
            raise ActionLedgerError("action receipt approval ID is invalid")
        clean["approver_uid"] = _uid(clean["approver_uid"], "approver UID")
        if clean["approver_uid"] != context.operator_uid or isinstance(clean["approved_at"], bool) or not isinstance(clean["approved_at"], int) or clean["approved_at"] <= 0:
            raise ActionLedgerError("action receipt approval identity or timestamp is invalid")
    if clean["descriptor_sha256"] is not None:
        clean["descriptor_sha256"] = _digest(clean["descriptor_sha256"], "descriptor digest")
    if clean["matched_rule"] is not None:
        clean["matched_rule"] = _label(clean["matched_rule"], "matched policy rule", 256)
    return clean


def _append_record(context: ActionLedgerContext, body: Mapping[str, Any]) -> Dict[str, Any]:
    """Commit one immutable receipt and checkpoint using the validated incremental append state.

    Callers hold the inter-process store lock. A receipt without its checkpoint marks
    the in-memory state dirty; the next request performs full verification/recovery.
    """
    state = _runtime_state_locked(context)
    sequence = state.next_sequence
    if sequence > MAX_ACTION_LEDGER_RECORDS:
        raise ActionLedgerError("action receipt store reached its configured record limit")
    receipt_body = dict(body)
    receipt_body.update({
        "schema": ACTION_RECEIPT_SCHEMA,
        "schema_version": 1,
        "sequence": sequence,
        "record_id": uuid.uuid4().hex,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "operator_uid": context.operator_uid,
        "gateway_uid": context.gateway_uid,
        "agent_uid": context.agent_uid,
        "server_uid": context.server_uid,
        "transport": receipt_body.get("transport", "mcp-stdio"),
        "previous_receipt_hmac_sha256": state.previous_receipt_hmac_sha256,
    })
    receipt = _sign(receipt_body, context.key)
    path = context.store_dir / ACTION_LEDGER_RECORDS / "{0:012d}.json".format(sequence)
    encoded = _canonical(receipt) + b"\n"
    _write_immutable(path, encoded, context.operator_uid, context.operator_gid)
    prefix_chain_sha256 = _advance_prefix_chain(state.prefix_chain_sha256, encoded)
    try:
        checkpoint = _append_checkpoint(
            context, receipt, prefix_chain_sha256, state.previous_checkpoint_id
        )
    except (OSError, ActionLedgerError) as exc:
        state.dirty = True
        raise ActionLedgerError(
            "receipt was written but its operator checkpoint did not commit; action must remain blocked or unresolved"
        ) from exc

    action_id = receipt["action_id"]
    action = state.actions.setdefault(action_id, {"intent": None, "outcome": None})
    if receipt["phase"] == "intent":
        if action["intent"] is not None or action["outcome"] is not None:
            state.dirty = True
            raise ActionLedgerError("action append state detected a duplicate intent after durable commit")
        action["intent"] = receipt
    else:
        if action["intent"] is None or action["outcome"] is not None:
            state.dirty = True
            raise ActionLedgerError("action append state detected an invalid outcome after durable commit")
        action["outcome"] = receipt

    state.next_sequence += 1
    state.previous_receipt_hmac_sha256 = receipt["receipt_hmac_sha256"]
    state.previous_checkpoint_id = checkpoint["checkpoint_id"]
    state.prefix_chain_sha256 = prefix_chain_sha256
    state.records_directory_snapshot = _directory_snapshot(context.store_dir / ACTION_LEDGER_RECORDS)
    state.checkpoints_directory_snapshot = _directory_snapshot(context.store_dir / ACTION_LEDGER_CHECKPOINTS)
    return receipt


def _append_intent(context: ActionLedgerContext, action_id: str, metadata: Dict[str, Any], request: Any) -> Dict[str, Any]:
    if not isinstance(action_id, str) or len(action_id) != 32 or any(c not in _HEX32 for c in action_id):
        raise ActionLedgerError("action ID must be 32 lowercase hexadecimal characters")
    if not isinstance(request, dict):
        raise ActionLedgerError("action request context must be a JSON object")
    request_hmac = _hmac(context.key, "fvk.action.request.v1", request)
    metadata_clean = _validate_intent_metadata(context, metadata)
    with _store_lock(context):
        state = _runtime_state_locked(context)
        previous = state.actions.get(action_id)
        if previous is not None:
            existing = previous["intent"]
            expected_metadata = {
                "principal": metadata_clean["principal"],
                "task_id": metadata_clean["task_id"],
                "session_id": metadata_clean["session_id"],
                "server_id": metadata_clean["server_id"],
                "transport": metadata_clean["transport"],
                "credential_provider_id": metadata_clean["credential_provider_id"],
                "credential_audience": metadata_clean["credential_audience"],
                "caller_subject_hmac_sha256": metadata_clean["caller_subject_hmac_sha256"],
                "caller_client_id_hmac_sha256": metadata_clean["caller_client_id_hmac_sha256"],
                "method": metadata_clean["method"],
                "target_hmac_sha256": _hmac(context.key, "fvk.action.target.v1", metadata_clean["target"]),
                "policy_sha256": metadata_clean["policy_sha256"],
                "lease_id": metadata_clean["lease_id"],
                "lease_sha256": metadata_clean["lease_sha256"],
                "lease_expires_at": metadata_clean["lease_expires_at"],
                "delegation_parent_lease_ids": metadata_clean["delegation_parent_lease_ids"],
                "delegation_parent_lease_digests": metadata_clean["delegation_parent_lease_digests"],
                "approval_provider_id": metadata_clean["approval_provider_id"],
                "approval_id": metadata_clean["approval_id"],
                "approver_uid": metadata_clean["approver_uid"],
                "approved_at": metadata_clean["approved_at"],
                "descriptor_sha256": metadata_clean["descriptor_sha256"],
                "decision": metadata_clean["decision"],
                "reason": metadata_clean["reason"],
                "matched_rule_hmac_sha256": _hmac(context.key, "fvk.action.rule.v1", metadata_clean["matched_rule"]) if metadata_clean["matched_rule"] else None,
            }
            if (
                existing is None
                or existing.get("request_hmac_sha256") != request_hmac
                or any(
                    existing.get(field, "mcp-stdio" if field == "transport" else None) != value
                    for field, value in expected_metadata.items()
                )
            ):
                raise ActionLedgerError("action ID was already used for a different invocation or authorization context")
            if previous["outcome"] is not None:
                raise ActionLedgerError("action ID already has a terminal outcome")
            return {"record_id": existing["record_id"], "sequence": existing["sequence"], "action_id": action_id, "committed": True}
        body = {
            "phase": "intent",
            "action_id": action_id,
            "principal": metadata_clean["principal"],
            "task_id": metadata_clean["task_id"],
            "session_id": metadata_clean["session_id"],
            "server_id": metadata_clean["server_id"],
            "transport": metadata_clean["transport"],
            "credential_provider_id": metadata_clean["credential_provider_id"],
            "credential_audience": metadata_clean["credential_audience"],
            "caller_subject_hmac_sha256": metadata_clean["caller_subject_hmac_sha256"],
            "caller_client_id_hmac_sha256": metadata_clean["caller_client_id_hmac_sha256"],
            "method": metadata_clean["method"],
            "target_hmac_sha256": _hmac(context.key, "fvk.action.target.v1", metadata_clean["target"]),
            "policy_sha256": metadata_clean["policy_sha256"],
            "lease_id": metadata_clean["lease_id"],
            "lease_sha256": metadata_clean["lease_sha256"],
            "lease_expires_at": metadata_clean["lease_expires_at"],
            "delegation_parent_lease_ids": metadata_clean["delegation_parent_lease_ids"],
            "delegation_parent_lease_digests": metadata_clean["delegation_parent_lease_digests"],
            "approval_provider_id": metadata_clean["approval_provider_id"],
            "approval_id": metadata_clean["approval_id"],
            "approver_uid": metadata_clean["approver_uid"],
            "approved_at": metadata_clean["approved_at"],
            "descriptor_sha256": metadata_clean["descriptor_sha256"],
            "decision": metadata_clean["decision"],
            "reason": metadata_clean["reason"],
            "matched_rule_hmac_sha256": _hmac(context.key, "fvk.action.rule.v1", metadata_clean["matched_rule"]) if metadata_clean["matched_rule"] else None,
            "request_hmac_sha256": request_hmac,
            "response_hmac_sha256": None,
            "outcome_class": None,
            "latency_ms": None,
            "error_category": None,
            "intent_record_id": None,
        }
        receipt = _append_record(context, body)
        return {"record_id": receipt["record_id"], "sequence": receipt["sequence"], "action_id": action_id, "committed": True}


def _append_outcome(context: ActionLedgerContext, action_id: str, outcome_class: str, response: Any, latency_ms: int, error_category: str) -> Dict[str, Any]:
    if not isinstance(action_id, str) or len(action_id) != 32 or any(c not in _HEX32 for c in action_id):
        raise ActionLedgerError("action ID must be 32 lowercase hexadecimal characters")
    if outcome_class not in _ACTION_OUTCOMES or error_category not in _ERROR_CATEGORIES:
        raise ActionLedgerError("action outcome class or error category is unsupported")
    allowed_errors = {
        "completed": {"none"},
        "upstream_error": {"upstream_rpc_error", "upstream_tool_error"},
        "suppressed": {"response_blocked", "response_invalid", "response_audit_error"},
        "late_after_cancel": {"none", "upstream_rpc_error", "upstream_tool_error"},
        "late_after_timeout": {"none", "upstream_rpc_error", "upstream_tool_error"},
        "operator_reconciled_completed": {"operator_reconciliation"},
        "operator_reconciled_not_executed": {"operator_reconciliation"},
        "operator_reconciled_unknown": {"operator_reconciliation"},
    }
    if error_category not in allowed_errors[outcome_class]:
        raise ActionLedgerError("action outcome class and error category are inconsistent")
    if outcome_class.startswith("operator_reconciled_") and response is not None:
        raise ActionLedgerError("operator reconciliation cannot claim a captured upstream response")
    if isinstance(latency_ms, bool) or not isinstance(latency_ms, int) or not 0 <= latency_ms <= MAX_ACTION_LATENCY_MS:
        raise ActionLedgerError("action latency must be a bounded non-negative integer number of milliseconds")
    response_hmac = None if response is None else _hmac(context.key, "fvk.action.response.v1", response)
    with _store_lock(context):
        state = _runtime_state_locked(context)
        pair = state.actions.get(action_id)
        if pair is None or pair["intent"] is None:
            raise ActionLedgerError("action outcome has no committed intent receipt")
        if pair["outcome"] is not None:
            existing = pair["outcome"]
            if (
                existing.get("outcome_class") == outcome_class
                and existing.get("response_hmac_sha256") == response_hmac
                and existing.get("latency_ms") == latency_ms
                and existing.get("error_category") == error_category
            ):
                return {"record_id": existing["record_id"], "sequence": existing["sequence"], "action_id": action_id, "committed": True, "idempotent": True}
            raise ActionLedgerError("action already has a different terminal outcome")
        intent = pair["intent"]
        body = {
            "phase": "outcome",
            "action_id": action_id,
            "principal": intent["principal"],
            "task_id": intent["task_id"],
            "session_id": intent["session_id"],
            "server_id": intent["server_id"],
            "transport": intent.get("transport", "mcp-stdio"),
            "credential_provider_id": intent.get("credential_provider_id"),
            "credential_audience": intent.get("credential_audience"),
            "caller_subject_hmac_sha256": intent.get("caller_subject_hmac_sha256"),
            "caller_client_id_hmac_sha256": intent.get("caller_client_id_hmac_sha256"),
            "method": intent["method"],
            "target_hmac_sha256": intent["target_hmac_sha256"],
            "policy_sha256": intent["policy_sha256"],
            "lease_id": intent["lease_id"],
            "lease_sha256": intent["lease_sha256"],
            "lease_expires_at": intent["lease_expires_at"],
            "delegation_parent_lease_ids": intent["delegation_parent_lease_ids"],
            "delegation_parent_lease_digests": intent["delegation_parent_lease_digests"],
            "approval_provider_id": intent["approval_provider_id"],
            "approval_id": intent["approval_id"],
            "approver_uid": intent["approver_uid"],
            "approved_at": intent["approved_at"],
            "descriptor_sha256": intent["descriptor_sha256"],
            "decision": intent["decision"],
            "reason": intent["reason"],
            "matched_rule_hmac_sha256": intent["matched_rule_hmac_sha256"],
            "request_hmac_sha256": intent["request_hmac_sha256"],
            "response_hmac_sha256": response_hmac,
            "outcome_class": outcome_class,
            "latency_ms": latency_ms,
            "error_category": error_category,
            "intent_record_id": intent["record_id"],
        }
        receipt = _append_record(context, body)
        return {"record_id": receipt["record_id"], "sequence": receipt["sequence"], "action_id": action_id, "committed": True, "idempotent": False}


def _peer_credentials(connection: socket.socket) -> Tuple[int, int, Optional[int]]:
    if sys.platform.startswith("linux") and hasattr(socket, "SO_PEERCRED"):
        raw = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        pid, uid, gid = struct.unpack("3i", raw)
        return uid, gid, pid
    if sys.platform == "darwin":
        libc = ctypes.CDLL(None, use_errno=True)
        getpeereid = getattr(libc, "getpeereid", None)
        if getpeereid is None:
            raise ActionLedgerError("macOS getpeereid is unavailable; refusing unauthenticated receipt socket")
        getpeereid.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_uint), ctypes.POINTER(ctypes.c_uint)]
        getpeereid.restype = ctypes.c_int
        uid_value = ctypes.c_uint()
        gid_value = ctypes.c_uint()
        if getpeereid(connection.fileno(), ctypes.byref(uid_value), ctypes.byref(gid_value)) != 0:
            raise ActionLedgerError("could not authenticate Unix socket peer credentials")
        return int(uid_value.value), int(gid_value.value), None
    raise ActionLedgerError("peer-credential authenticated action ledger sockets require Linux or macOS")


def _validate_socket_parent(context: ActionLedgerContext, socket_path: Path) -> Path:
    candidate = Path(os.path.abspath(os.fspath(socket_path.expanduser())))
    parent = _absolute_path_without_symlinks(candidate.parent)
    details = parent.lstat()
    if (
        not stat.S_ISDIR(details.st_mode) or details.st_uid != context.operator_uid or details.st_gid != context.operator_gid
        or stat.S_IMODE(details.st_mode) != 0o2750
    ):
        raise ActionLedgerError("receipt socket parent must be operator-owned mode 02750 with the trusted operator group")
    protected_paths = (context.store_dir, context.project_root, context.policy_store, context.capability_store)
    if any(candidate == protected or candidate in protected.parents or protected in candidate.parents for protected in protected_paths):
        raise ActionLedgerError("receipt socket must be external to project and all protected operator stores")
    if len(os.fsencode(candidate)) >= 104:
        raise ActionLedgerError("receipt Unix socket path exceeds the platform path limit")
    try:
        _check_protected_parent_chain(candidate, context.operator_uid, context.agent_uid)
        _check_protected_parent_chain(candidate, context.operator_uid, context.server_uid)
    except (OSError, ValueError) as exc:
        raise ActionLedgerError("receipt socket parent chain is not protected from agent/server identities") from exc
    try:
        _assert_acl_free(parent)
    except PolicyStoreError as exc:
        raise ActionLedgerError("receipt socket parent ACL check failed") from exc
    return candidate


def _handle_request(context: ActionLedgerContext, peer_uid: int, raw: bytes) -> Dict[str, Any]:
    request = _decode(raw, "action ledger socket request")
    operation = request.get("op")
    if operation == "hello":
        if set(request) != {"op"}:
            raise ActionLedgerError("receipt socket hello request has an unsupported field set")
        if peer_uid != context.gateway_uid:
            raise ActionLedgerError("only the bound gateway UID may connect to the receipt API")
        return {
            "ok": True,
            "protocol": ACTION_LEDGER_PROTOCOL,
            "operator_uid": context.operator_uid,
            "operator_gid": context.operator_gid,
            "gateway_uid": context.gateway_uid,
            "agent_uid": context.agent_uid,
            "server_uid": context.server_uid,
            "policy_sha256": context.policy_sha256,
            "capability_manifest_sha256": context.capability_manifest_sha256,
        }
    if peer_uid != context.gateway_uid:
        raise ActionLedgerError("only the bound gateway UID may submit action receipts")
    if operation == "intent":
        required = {"op", "action_id", "metadata", "request"}
        if set(request) != required:
            raise ActionLedgerError("intent socket request has an unsupported field set")
        return {"ok": True, **_append_intent(context, request["action_id"], request["metadata"], request["request"])}
    if operation == "outcome":
        required = {"op", "action_id", "outcome_class", "response", "latency_ms", "error_category"}
        if set(request) != required:
            raise ActionLedgerError("outcome socket request has an unsupported field set")
        return {"ok": True, **_append_outcome(context, request["action_id"], request["outcome_class"], request["response"], request["latency_ms"], request["error_category"])}
    raise ActionLedgerError("unsupported action ledger socket operation")


class ActionLedgerClient:
    """Gateway client for an operator-owned receipt sink; no HMAC key is exposed."""

    def __init__(self, socket_path: Path, operator_uid: int, operator_gid: int, gateway_uid: int,
                 agent_uid: int, server_uid: int, policy_sha256: str, capability_manifest_sha256: str,
                 timeout_seconds: float = 10.0):
        self.socket_path = Path(socket_path)
        self.operator_uid = operator_uid
        self.operator_gid = operator_gid
        self.gateway_uid = gateway_uid
        self.agent_uid = agent_uid
        self.server_uid = server_uid
        self.policy_sha256 = _digest(policy_sha256, "policy digest")
        self.capability_manifest_sha256 = _digest(capability_manifest_sha256, "capability manifest digest")
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)) or not 0.1 <= timeout_seconds <= 60.0:
            raise ActionLedgerError("action ledger socket timeout must be between 0.1 and 60 seconds")
        self.timeout_seconds = float(timeout_seconds)
        self._hello_verified = False

    def _request(self, payload: Mapping[str, Any]) -> Dict[str, Any]:
        try:
            _absolute_path_without_symlinks(self.socket_path)
            details = self.socket_path.lstat()
            parent = self.socket_path.parent.lstat()
            if (
                not stat.S_ISDIR(parent.st_mode) or parent.st_uid != self.operator_uid
                or parent.st_gid != self.operator_gid or stat.S_IMODE(parent.st_mode) != 0o2750
            ):
                raise ActionLedgerError("receipt socket parent has an invalid owner, group or mode")
            _assert_acl_free(self.socket_path.parent)
            if (
                not stat.S_ISSOCK(details.st_mode) or details.st_uid != self.operator_uid
                or details.st_gid != self.operator_gid or stat.S_IMODE(details.st_mode) != 0o660
            ):
                raise ActionLedgerError("receipt socket has an invalid type, owner, group or mode")
            encoded = _canonical(dict(payload)) + b"\n"
            if len(encoded) > MAX_ACTION_LEDGER_MESSAGE_BYTES:
                raise ActionLedgerError("receipt socket request exceeds the configured size limit")
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                connection.settimeout(self.timeout_seconds)
                connection.connect(str(self.socket_path))
                peer_uid, _, _ = _peer_credentials(connection)
                if peer_uid != self.operator_uid:
                    raise ActionLedgerError("receipt socket peer is not the trusted operator identity")
                connection.sendall(encoded)
                with connection.makefile("rb") as response_file:
                    response_raw = response_file.readline(MAX_ACTION_LEDGER_MESSAGE_BYTES + 1)
            if not response_raw or len(response_raw) > MAX_ACTION_LEDGER_MESSAGE_BYTES or not response_raw.endswith(b"\n"):
                raise ActionLedgerError("receipt socket returned an incomplete or oversized response")
            response = _decode(response_raw, "action ledger socket response")
            if response.get("ok") is not True:
                raise ActionLedgerError(response.get("error", "operator receipt sink refused the request"))
            return response
        except ActionLedgerError:
            raise
        except (OSError, ValueError, TypeError) as exc:
            raise ActionLedgerError("operator action receipt sink is unavailable ({0})".format(type(exc).__name__)) from exc

    def verify_peer(self) -> None:
        response = self._request({"op": "hello"})
        expected = {
            "protocol": ACTION_LEDGER_PROTOCOL,
            "operator_uid": self.operator_uid,
            "operator_gid": self.operator_gid,
            "gateway_uid": self.gateway_uid,
            "agent_uid": self.agent_uid,
            "server_uid": self.server_uid,
            "policy_sha256": self.policy_sha256,
            "capability_manifest_sha256": self.capability_manifest_sha256,
        }
        if any(response.get(key) != value for key, value in expected.items()):
            raise ActionLedgerError("operator receipt sink identity or trust binding differs from gateway configuration")
        self._hello_verified = True

    def record_intent(self, action_id: str, metadata: Mapping[str, Any], request: Mapping[str, Any]) -> Dict[str, Any]:
        if not self._hello_verified:
            self.verify_peer()
        payload = {"op": "intent", "action_id": action_id, "metadata": dict(metadata), "request": dict(request)}
        try:
            response = self._request(payload)
        except ActionLedgerError:
            response = self._request(payload)
        return {key: value for key, value in response.items() if key != "ok"}

    def record_outcome(self, action_id: str, outcome_class: str, response: Any, latency_ms: int,
                       error_category: str = "none") -> Dict[str, Any]:
        if not self._hello_verified:
            self.verify_peer()
        payload = {
            "op": "outcome", "action_id": action_id, "outcome_class": outcome_class,
            "response": response, "latency_ms": latency_ms, "error_category": error_category,
        }
        try:
            result = self._request(payload)
        except ActionLedgerError:
            result = self._request(payload)
        return {key: value for key, value in result.items() if key != "ok"}


class ActionLedgerServer:
    """Single-process operator sink. It authenticates every client via kernel peer credentials."""

    def __init__(self, store_dir: Path, project_root: Path, socket_path: Path):
        self.context = load_action_ledger_context(store_dir, project_root)
        self.socket_path = _validate_socket_parent(self.context, socket_path)
        self.socket: Optional[socket.socket] = None
        self.socket_lock_fd: Optional[int] = None
        self.socket_identity: Optional[Tuple[int, int]] = None
        self.stop_event = threading.Event()

    def _acquire_socket_lock(self) -> None:
        lock_path = self.socket_path.with_name("." + self.socket_path.name + ".lock")
        flags = os.O_RDWR | os.O_CREAT
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(str(lock_path), flags, 0o600)
        try:
            details = os.fstat(descriptor)
            if not stat.S_ISREG(details.st_mode) or details.st_uid != self.context.operator_uid:
                raise ActionLedgerError("receipt service lock has an invalid owner or file type")
            if details.st_gid != self.context.operator_gid:
                os.fchown(descriptor, self.context.operator_uid, self.context.operator_gid)
            os.fchmod(descriptor, 0o600)
            final = os.fstat(descriptor)
            if final.st_uid != self.context.operator_uid or final.st_gid != self.context.operator_gid or stat.S_IMODE(final.st_mode) != 0o600:
                raise ActionLedgerError("receipt service lock owner/group/mode verification failed")
            try:
                _assert_acl_free(lock_path)
            except PolicyStoreError as exc:
                raise ActionLedgerError("receipt service lock ACL check failed") from exc
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise ActionLedgerError("another operator action receipt service already owns this socket") from exc
            self.socket_lock_fd = descriptor
        except Exception:
            os.close(descriptor)
            raise

    def _release_socket_lock(self) -> None:
        if self.socket_lock_fd is not None:
            try:
                fcntl.flock(self.socket_lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(self.socket_lock_fd)
                self.socket_lock_fd = None

    def start(self) -> None:
        if self.socket is not None:
            return
        self._acquire_socket_lock()
        server: Optional[socket.socket] = None
        try:
            if self.socket_path.exists() or self.socket_path.is_symlink():
                details = self.socket_path.lstat()
                if not stat.S_ISSOCK(details.st_mode) or details.st_uid != self.context.operator_uid or details.st_gid != self.context.operator_gid:
                    raise ActionLedgerError("refusing to replace an existing non-owned receipt socket path")
                probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    probe.settimeout(0.5)
                    probe_result = probe.connect_ex(str(self.socket_path))
                finally:
                    probe.close()
                if probe_result == 0:
                    raise ActionLedgerError("an action receipt service is already listening on this socket")
                if probe_result not in {errno.ECONNREFUSED, errno.ENOENT}:
                    raise ActionLedgerError("could not establish whether the existing receipt socket is stale")
                self.socket_path.unlink()
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            previous_umask = os.umask(0o117)
            try:
                server.bind(str(self.socket_path))
            finally:
                os.umask(previous_umask)
            self.socket = server
            details = self.socket_path.lstat()
            self.socket_identity = (details.st_dev, details.st_ino)
            try:
                _assert_acl_free(self.socket_path)
            except PolicyStoreError as exc:
                raise ActionLedgerError("receipt socket ACL verification failed") from exc
            if not stat.S_ISSOCK(details.st_mode) or details.st_uid != self.context.operator_uid or details.st_gid != self.context.operator_gid or stat.S_IMODE(details.st_mode) != 0o660:
                raise ActionLedgerError("could not establish protected receipt socket permissions")
            server.listen(32)
            server.settimeout(0.2)
            # Recover a receipt whose process died after fsync but before checkpoint ACK.
            with _store_lock(self.context):
                self.context.runtime_state = _load_runtime_state_locked(self.context)
        except Exception:
            if server is not None:
                server.close()
            self.socket = None
            try:
                details = self.socket_path.lstat()
                if (
                    self.socket_identity == (details.st_dev, details.st_ino)
                    and stat.S_ISSOCK(details.st_mode) and details.st_uid == self.context.operator_uid
                ):
                    self.socket_path.unlink()
                    _fsync_dir(self.socket_path.parent)
            except FileNotFoundError:
                pass
            self.socket_identity = None
            self._release_socket_lock()
            raise

    def serve_forever(self) -> None:
        if self.socket is None:
            self.start()
        server_socket = self.socket
        if server_socket is None:
            raise ActionLedgerError("operator action receipt socket failed to start")
        try:
            while not self.stop_event.is_set():
                try:
                    connection, _ = server_socket.accept()
                except socket.timeout:
                    continue
                except OSError:
                    if self.stop_event.is_set():
                        break
                    raise
                with connection:
                    connection.settimeout(30.0)
                    try:
                        peer_uid, _, _ = _peer_credentials(connection)
                        raw = bytearray()
                        while len(raw) <= MAX_ACTION_LEDGER_MESSAGE_BYTES:
                            chunk = connection.recv(min(65536, MAX_ACTION_LEDGER_MESSAGE_BYTES + 1 - len(raw)))
                            if not chunk:
                                break
                            raw.extend(chunk)
                            if b"\n" in chunk:
                                break
                        if len(raw) > MAX_ACTION_LEDGER_MESSAGE_BYTES or not raw.endswith(b"\n") or raw.count(b"\n") != 1:
                            raise ActionLedgerError("receipt socket request must contain exactly one bounded JSON line")
                        request_raw = bytes(raw[:-1])
                        response = _handle_request(self.context, peer_uid, request_raw)
                    except (ActionLedgerError, OSError, ValueError, TypeError, RecursionError) as exc:
                        response = {"ok": False, "error": str(exc)[:512]}
                    encoded = _canonical(response) + b"\n"
                    try:
                        connection.sendall(encoded)
                    except OSError:
                        # The receipt/checkpoint may already be durable. A retry is
                        # idempotent and must not terminate the operator sink.
                        continue
        finally:
            self.close()

    def close(self) -> None:
        self.stop_event.set()
        if self.socket is not None:
            self.socket.close()
            self.socket = None
        try:
            details = self.socket_path.lstat()
            if (
                self.socket_lock_fd is not None
                and self.socket_identity == (details.st_dev, details.st_ino)
                and stat.S_ISSOCK(details.st_mode) and details.st_uid == self.context.operator_uid
            ):
                self.socket_path.unlink()
                _fsync_dir(self.socket_path.parent)
        except FileNotFoundError:
            pass
        finally:
            self.socket_identity = None
            self._release_socket_lock()


def serve_action_ledger(store_dir: Path, project_root: Path, socket_path: Path) -> None:
    """Run the blocking operator receipt sink until interrupted."""
    server = ActionLedgerServer(store_dir, project_root, socket_path)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.close()


def reconcile_action(store_dir: Path, project_root: Path, action_id: str, outcome: str,
                     confirm_action_id: str, terminal_is_tty: bool) -> Dict[str, Any]:
    """Operator-only explicit reconciliation of an intent whose upstream result was lost."""
    if not terminal_is_tty:
        raise ActionLedgerError("action reconciliation requires an interactive operator TTY")
    if action_id != confirm_action_id:
        raise ActionLedgerError("operator confirmation must exactly match the full action ID")
    choices = {
        "completed": "operator_reconciled_completed",
        "not-executed": "operator_reconciled_not_executed",
        "unknown": "operator_reconciled_unknown",
    }
    if outcome not in choices:
        raise ActionLedgerError("reconciliation outcome must be completed, not-executed or unknown")
    context = load_action_ledger_context(store_dir, project_root)
    if os.geteuid() != context.operator_uid:
        raise ActionLedgerError("only the operator owner may reconcile an action")
    with _store_lock(context):
        state = _runtime_state_locked(context)
        pair = state.actions.get(action_id)
        if pair is None or pair["intent"] is None or pair["outcome"] is not None:
            raise ActionLedgerError("action does not have exactly one unresolved intent")
        intent = pair["intent"]
        body = {
            "phase": "outcome", "action_id": action_id,
            "principal": intent["principal"], "task_id": intent["task_id"], "session_id": intent["session_id"],
            "server_id": intent["server_id"], "transport": intent.get("transport", "mcp-stdio"),
            "credential_provider_id": intent.get("credential_provider_id"),
            "credential_audience": intent.get("credential_audience"),
            "caller_subject_hmac_sha256": intent.get("caller_subject_hmac_sha256"),
            "caller_client_id_hmac_sha256": intent.get("caller_client_id_hmac_sha256"),
            "method": intent["method"],
            "target_hmac_sha256": intent["target_hmac_sha256"], "policy_sha256": intent["policy_sha256"],
            "lease_id": intent["lease_id"], "lease_sha256": intent["lease_sha256"],
            "lease_expires_at": intent["lease_expires_at"],
            "delegation_parent_lease_ids": intent["delegation_parent_lease_ids"],
            "delegation_parent_lease_digests": intent["delegation_parent_lease_digests"],
            "approval_provider_id": intent["approval_provider_id"], "approval_id": intent["approval_id"],
            "approver_uid": intent["approver_uid"], "approved_at": intent["approved_at"],
            "descriptor_sha256": intent["descriptor_sha256"], "decision": intent["decision"],
            "reason": intent["reason"], "matched_rule_hmac_sha256": intent["matched_rule_hmac_sha256"],
            "request_hmac_sha256": intent["request_hmac_sha256"], "response_hmac_sha256": None,
            "outcome_class": choices[outcome], "latency_ms": None,
            "error_category": "operator_reconciliation", "intent_record_id": intent["record_id"],
        }
        receipt = _append_record(context, body)
    return {"valid": True, "action_id": action_id, "outcome_class": receipt["outcome_class"],
            "record_id": receipt["record_id"], "sequence": receipt["sequence"],
            "message": "Operator reconciliation receipt committed; this is an operator assertion, not proof of rollback."}
