"""Independent operator approval inbox for invocation-bound MCP capability requests.

The gateway may create immutable challenge records. Only the trusted policy
operator can create immutable decisions. Every decision is bound to the exact
request bytes, invocation digest and one-time nonce; this is a local POSIX
ownership/permission boundary, not a public-key signature system.
"""

from __future__ import annotations

try:
    import fcntl
except ImportError:  # pragma: no cover - strict approval mode fails closed on Windows.
    fcntl = None  # type: ignore[assignment]

try:
    import pwd
except ImportError:  # pragma: no cover - strict approval mode fails closed on Windows.
    pwd = None  # type: ignore[assignment]

import hashlib
import json
import math
import os
import re
import secrets
import stat
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

from fvk.policy_store import (
    PolicyStoreError,
    _absolute_path_without_symlinks,
    _assert_acl_free,
    _read_regular_file,
    verify_policy_store,
)

APPROVAL_STORE_SCHEMA = "fvk.approval-store.v1"
APPROVAL_REQUEST_SCHEMA = "fvk.approval-request.v1"
APPROVAL_DECISION_SCHEMA = "fvk.approval-decision.v1"
APPROVAL_PROVIDER_ID = "fvk.file-approval-store.v1"
APPROVAL_TRANSPORT = "mcp-stdio"
APPROVAL_TRANSPORTS = frozenset({"mcp-stdio", "mcp-streamable-http"})
APPROVAL_MANIFEST = "manifest.json"
APPROVAL_REQUESTS_DIR = "requests"
APPROVAL_DECISIONS_DIR = "decisions"
MAX_APPROVAL_TIMEOUT_SECONDS = 600
DEFAULT_APPROVAL_TIMEOUT_SECONDS = 120
MAX_APPROVAL_REQUEST_BYTES = 64_000
MAX_APPROVAL_REQUESTS = 4096
_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$")
_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_NONCE_RE = re.compile(r"^[0-9a-f]{64}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_MCP_KEY_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._:/@+-]{0,127}$")
_METHODS = frozenset({"tools/call", "resources/read", "prompts/get", "subscriptions/listen"})


class ApprovalError(ValueError):
    """Raised when an approval store, challenge or decision violates its contract."""


class ApprovalDenied(ApprovalError):
    """Raised when the operator denies, times out or cannot validate an approval."""


@dataclass(frozen=True)
class ApprovalStoreContext:
    store_dir: Path
    requests_dir: Path
    decisions_dir: Path
    capability_store: Path
    policy_sha256: str
    owner_uid: int
    owner_gid: int
    gateway_uid: int
    capability_manifest_sha256: str
    runtime_state_dir: Path
    project_root: Path


@dataclass(frozen=True)
class ApprovalGrant:
    request_id: str
    request_sha256: str
    invocation_sha256: str
    nonce: str
    approver_uid: int
    decided_at: int
    expires_at: int


def _require_posix() -> None:
    if os.name != "posix" or fcntl is None or not hasattr(os, "geteuid") or not (
        sys.platform.startswith("linux") or sys.platform == "darwin"
    ):
        raise ApprovalError("operator approval stores are supported only on Linux and macOS POSIX filesystems")


def _canonical_json(value: Mapping[str, Any]) -> bytes:
    try:
        text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ApprovalError("approval record is not finite canonical JSON") from exc
    return (text + "\n").encode("utf-8")


def _reject_duplicate_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ApprovalError("approval JSON contains a duplicate object key")
        result[key] = value
    return result


def _reject_nonfinite(value: str) -> None:
    raise ApprovalError("approval JSON contains a non-finite number")


def _read_json(path: Path, limit: int, label: str) -> Tuple[Dict[str, Any], bytes]:
    try:
        raw = _read_regular_file(path, limit)
    except PolicyStoreError as exc:
        raise ApprovalError("cannot safely read {0}: {1}".format(label, exc)) from exc
    try:
        value = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_nonfinite
        )
    except ApprovalError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ApprovalError("{0} is not valid UTF-8 JSON".format(label)) from exc
    if not isinstance(value, dict):
        raise ApprovalError("{0} must be a JSON object".format(label))
    return value, raw


def _safe_digest(value: Any, label: str) -> str:
    if not isinstance(value, str) or _SHA256_RE.fullmatch(value) is None:
        raise ApprovalError("{0} must be a lowercase SHA-256 digest".format(label))
    return value


def _safe_id(value: Any) -> str:
    if not isinstance(value, str) or _ID_RE.fullmatch(value) is None:
        raise ApprovalError("approval request ID must be 32 lowercase hexadecimal characters")
    return value


def _safe_label(value: Any, label: str) -> str:
    if not isinstance(value, str) or _LABEL_RE.fullmatch(value) is None:
        raise ApprovalError("{0} must be a bounded ASCII label".format(label))
    return value


def _safe_scalar(value: Any, label: str) -> Any:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str) and len(value) <= 1024:
        return value
    if isinstance(value, int) and not isinstance(value, bool) and -(2 ** 63) <= value <= 2 ** 63 - 1:
        return value
    if isinstance(value, float) and math.isfinite(value):
        return value
    raise ApprovalError("{0} must be a finite JSON scalar within FVK bounds".format(label))


def _validate_invocation(value: Any) -> Dict[str, Any]:
    required = {
        "lease_id", "lease_sha256", "policy_sha256", "principal", "operator_uid", "gateway_uid",
        "agent_uid", "server_uid", "task_id", "session_id", "server_id", "method", "target",
        "transport", "approval_provider_id", "arguments", "lease_expires_at",
        "mcp_context_sha256", "mcp_context_keys",
    }
    if not isinstance(value, dict) or set(value) != required:
        raise ApprovalError("approval invocation has an unsupported field set")
    lease_id = _safe_id(value["lease_id"])
    lease_sha256 = _safe_digest(value["lease_sha256"], "lease SHA-256")
    policy_sha256 = _safe_digest(value["policy_sha256"], "policy SHA-256")
    principal = _safe_label(value["principal"], "principal")
    task_id = _safe_label(value["task_id"], "task ID")
    session_id = _safe_label(value["session_id"], "session ID")
    server_id = _safe_label(value["server_id"], "server ID")
    for key in ("agent_uid", "server_uid"):
        if isinstance(value[key], bool) or not isinstance(value[key], int) or value[key] <= 0:
            raise ApprovalError("approval invocation {0} must be a positive OS UID".format(key))
    operator_uid = value["operator_uid"]
    gateway_uid = value["gateway_uid"]
    if isinstance(operator_uid, bool) or not isinstance(operator_uid, int) or operator_uid < 0:
        raise ApprovalError("approval invocation operator_uid must be a non-negative OS UID")
    if isinstance(gateway_uid, bool) or not isinstance(gateway_uid, int) or gateway_uid <= 0:
        raise ApprovalError("approval invocation gateway_uid must be a positive non-root OS UID")
    if len({operator_uid, gateway_uid, value["agent_uid"], value["server_uid"]}) != 4:
        raise ApprovalError("approval invocation must bind four distinct operator, gateway, agent and server UIDs")
    context_digest = _safe_digest(value["mcp_context_sha256"], "MCP request context SHA-256")
    context_keys = value["mcp_context_keys"]
    if (
        not isinstance(context_keys, list) or len(context_keys) > 64
        or not all(isinstance(item, str) and _MCP_KEY_RE.fullmatch(item) for item in context_keys)
        or context_keys != sorted(set(context_keys))
    ):
        raise ApprovalError("MCP request context keys must be a sorted unique list of bounded protocol field names")
    transport = value["transport"]
    if not isinstance(transport, str) or transport not in APPROVAL_TRANSPORTS:
        raise ApprovalError("approval invocation transport is not supported by this provider")
    _safe_label(value["approval_provider_id"], "approval provider identity")
    method = value["method"]
    if not isinstance(method, str) or method not in _METHODS:
        raise ApprovalError("approval invocation MCP method is unsupported")
    target = value["target"]
    maximum = 8192 if method == "resources/read" else 128
    if (
        not isinstance(target, str) or not target or len(target) > maximum
        or any(ord(char) < 32 or ord(char) == 127 for char in target)
    ):
        raise ApprovalError("approval invocation target is invalid")
    arguments = value["arguments"]
    if not isinstance(arguments, dict) or len(arguments) > 64:
        raise ApprovalError("approval invocation arguments must be a bounded scalar object")
    clean_arguments: Dict[str, Any] = {}
    for key, item in arguments.items():
        if not isinstance(key, str) or _LABEL_RE.fullmatch(key) is None:
            raise ApprovalError("approval invocation argument name is invalid")
        clean_arguments[key] = _safe_scalar(item, "argument " + key)
    expires = value["lease_expires_at"]
    if isinstance(expires, bool) or not isinstance(expires, int) or expires < 1:
        raise ApprovalError("approval invocation lease expiry is invalid")
    return {
        "lease_id": lease_id,
        "lease_sha256": lease_sha256,
        "policy_sha256": policy_sha256,
        "principal": principal,
        "operator_uid": operator_uid,
        "gateway_uid": gateway_uid,
        "agent_uid": value["agent_uid"],
        "server_uid": value["server_uid"],
        "task_id": task_id,
        "session_id": session_id,
        "server_id": server_id,
        "transport": transport,
        "approval_provider_id": _safe_label(value["approval_provider_id"], "approval provider identity"),
        "method": method,
        "target": target,
        "arguments": clean_arguments,
        "lease_expires_at": expires,
        "mcp_context_sha256": context_digest,
        "mcp_context_keys": list(context_keys),
    }


def _check_parent_chain(path: Path, owner_uid: int) -> None:
    current = path.parent
    while True:
        try:
            details = current.lstat()
        except OSError as exc:
            raise ApprovalError("cannot inspect approval store parent chain") from exc
        if stat.S_ISLNK(details.st_mode) or not stat.S_ISDIR(details.st_mode):
            raise ApprovalError("approval store parent chain must use real directories")
        if details.st_mode & 0o022:
            raise ApprovalError("approval store parent directories must not be group/world writable")
        if details.st_uid not in {0, owner_uid}:
            raise ApprovalError("approval store ancestors must be owned by root or the trusted operator")
        try:
            _assert_acl_free(current)
        except PolicyStoreError as exc:
            raise ApprovalError("approval store parent ACL check failed") from exc
        if current == current.parent:
            break
        current = current.parent


def _check_directory(path: Path, uid: int, gid: int, mode: int, label: str) -> None:
    safe = _absolute_path_without_symlinks(path)
    try:
        details = safe.lstat()
    except OSError as exc:
        raise ApprovalError("{0} directory is missing".format(label)) from exc
    if (
        not stat.S_ISDIR(details.st_mode) or details.st_uid != uid or details.st_gid != gid
        or stat.S_IMODE(details.st_mode) != mode
    ):
        raise ApprovalError("{0} directory must be operator-owned with group and mode {1:04o}".format(label, mode))
    try:
        _assert_acl_free(safe)
    except PolicyStoreError as exc:
        raise ApprovalError("{0} directory ACL check failed".format(label)) from exc


def _check_file(path: Path, uid: int, gid: int, mode: int, label: str) -> None:
    safe = _absolute_path_without_symlinks(path)
    try:
        details = safe.lstat()
    except OSError as exc:
        raise ApprovalError("{0} file is missing".format(label)) from exc
    if (
        not stat.S_ISREG(details.st_mode) or details.st_uid != uid or details.st_gid != gid
        or stat.S_IMODE(details.st_mode) != mode
    ):
        raise ApprovalError("{0} file has an invalid owner, group, type or mode".format(label))
    try:
        _assert_acl_free(safe)
    except PolicyStoreError as exc:
        raise ApprovalError("{0} file ACL check failed".format(label)) from exc


def _group_contains(gateway_uid: int, gid: int) -> bool:
    if pwd is None or not hasattr(os, "getgrouplist"):
        raise ApprovalError("cannot verify gateway supplementary groups on this platform")
    try:
        account = pwd.getpwuid(gateway_uid)
        return gid in set(os.getgrouplist(account.pw_name, account.pw_gid))
    except (KeyError, OSError) as exc:
        raise ApprovalError("gateway UID must resolve to a local OS account") from exc


def _read_capability_manifest(capability_store: Path, owner_uid: int, owner_gid: int) -> str:
    store = _absolute_path_without_symlinks(capability_store)
    _check_directory(store, owner_uid, owner_gid, 0o2750, "capability store")
    path = store / "manifest.json"
    _check_file(path, owner_uid, owner_gid, 0o440, "capability store manifest")
    try:
        _assert_acl_free(path)
        raw = _read_regular_file(path, 64_000)
    except PolicyStoreError as exc:
        raise ApprovalError("cannot safely inspect capability store manifest") from exc
    return hashlib.sha256(raw).hexdigest()


def _validate_runtime_state_directory(
    runtime_state_dir: Path,
    gateway_uid: int,
    operator_uid: int,
    project_root: Path,
    capability_store: Path,
    approval_store: Path,
    trusted_policy_store: Optional[Path] = None,
) -> Path:
    """Require one persistent, gateway-owned budget and approval-consumption directory."""
    try:
        path = _absolute_path_without_symlinks(Path(runtime_state_dir))
    except PolicyStoreError as exc:
        raise ApprovalError("bound gateway runtime-state path is missing or contains symbolic links") from exc
    try:
        details = path.lstat()
    except OSError as exc:
        raise ApprovalError("bound gateway runtime-state directory is unavailable") from exc
    if (
        not stat.S_ISDIR(details.st_mode)
        or details.st_uid != gateway_uid
        or stat.S_IMODE(details.st_mode) != 0o700
    ):
        raise ApprovalError("bound gateway runtime-state directory must be gateway-owned mode 0700")
    try:
        _assert_acl_free(path)
    except PolicyStoreError as exc:
        raise ApprovalError("bound gateway runtime-state ACL check failed") from exc
    root = Path(project_root).resolve(strict=True)
    excluded = [
        Path(capability_store).resolve(strict=True),
        Path(approval_store).resolve(strict=False),
    ]
    if trusted_policy_store is not None:
        excluded.append(Path(trusted_policy_store).resolve(strict=True))
    if (
        path == root or path in root.parents or root in path.parents
        or any(path == item or path in item.parents or item in path.parents for item in excluded)
    ):
        raise ApprovalError("gateway runtime-state directory must be separate from project and operator stores")
    current = path.parent
    while True:
        try:
            parent = current.lstat()
        except OSError as exc:
            raise ApprovalError("cannot inspect gateway runtime-state parent chain") from exc
        if stat.S_ISLNK(parent.st_mode) or not stat.S_ISDIR(parent.st_mode) or parent.st_mode & 0o022:
            raise ApprovalError("gateway runtime-state parents must be real and not group/world writable")
        if parent.st_uid not in {0, operator_uid, gateway_uid}:
            raise ApprovalError("gateway runtime-state parents must be owned by root, operator or gateway")
        try:
            _assert_acl_free(current)
        except PolicyStoreError as exc:
            raise ApprovalError("gateway runtime-state parent ACL check failed") from exc
        if current == current.parent:
            break
        current = current.parent
    return path


def _load_store(
    store_dir: Path,
    project_root: Path,
    *,
    require_operator: bool,
    require_gateway: bool,
) -> Tuple[Dict[str, Any], ApprovalStoreContext]:
    _require_posix()
    root = Path(project_root).resolve(strict=True)
    store = _absolute_path_without_symlinks(Path(store_dir))
    if not store.is_dir() or store == root or root in store.parents or store in root.parents:
        raise ApprovalError("approval store must be outside and separate from the project root")
    try:
        store_stat = store.lstat()
    except OSError as exc:
        raise ApprovalError("approval store is unavailable") from exc
    owner_uid = store_stat.st_uid
    owner_gid = store_stat.st_gid
    _check_parent_chain(store, owner_uid)
    _check_directory(store, owner_uid, owner_gid, 0o2710, "approval store")
    requests_dir = store / APPROVAL_REQUESTS_DIR
    decisions_dir = store / APPROVAL_DECISIONS_DIR
    _check_directory(requests_dir, owner_uid, owner_gid, 0o3730, "approval requests")
    _check_directory(decisions_dir, owner_uid, owner_gid, 0o2710, "approval decisions")
    manifest_path = store / APPROVAL_MANIFEST
    _check_file(manifest_path, owner_uid, owner_gid, 0o440, "approval store manifest")
    document, _ = _read_json(manifest_path, 64_000, "approval store manifest")
    expected_keys = {
        "schema", "schema_version", "owner_uid", "owner_gid", "gateway_uid", "policy_sha256",
        "capability_store", "capability_manifest_sha256", "runtime_state_dir",
        "runtime_state_dev", "runtime_state_ino", "created_at",
    }
    if set(document) != expected_keys or document.get("schema") != APPROVAL_STORE_SCHEMA:
        raise ApprovalError("approval store manifest schema or field set is invalid")
    if type(document.get("schema_version")) is not int or document["schema_version"] != 1:
        raise ApprovalError("unsupported approval store schema version")
    for key, actual in (("owner_uid", owner_uid), ("owner_gid", owner_gid)):
        recorded = document.get(key)
        if isinstance(recorded, bool) or not isinstance(recorded, int) or recorded != actual:
            raise ApprovalError("approval store owner metadata differs from filesystem ownership")
    gateway_uid = document.get("gateway_uid")
    if isinstance(gateway_uid, bool) or not isinstance(gateway_uid, int) or gateway_uid <= 0 or gateway_uid == owner_uid:
        raise ApprovalError("approval store gateway UID is invalid")
    policy_sha256 = _safe_digest(document.get("policy_sha256"), "policy SHA-256")
    capability_store_text = document.get("capability_store")
    if not isinstance(capability_store_text, str) or not Path(capability_store_text).is_absolute():
        raise ApprovalError("approval store capability binding must be an absolute path")
    capability_path = _absolute_path_without_symlinks(Path(capability_store_text))
    if capability_path == root or root in capability_path.parents or capability_path in root.parents:
        raise ApprovalError("bound capability store must be outside the project root")
    capability_digest = _safe_digest(document.get("capability_manifest_sha256"), "capability manifest SHA-256")
    actual_capability_digest = _read_capability_manifest(capability_path, owner_uid, owner_gid)
    if actual_capability_digest != capability_digest:
        raise ApprovalError("bound capability store manifest changed after approval store initialization")
    runtime_state_text = document.get("runtime_state_dir")
    if not isinstance(runtime_state_text, str) or not Path(runtime_state_text).is_absolute():
        raise ApprovalError("approval store runtime-state binding must be an absolute path")
    runtime_state_path = _validate_runtime_state_directory(
        Path(runtime_state_text), gateway_uid, owner_uid, root, capability_path, store
    )
    runtime_state_stat = runtime_state_path.lstat()
    for key, actual in (("runtime_state_dev", runtime_state_stat.st_dev), ("runtime_state_ino", runtime_state_stat.st_ino)):
        recorded = document.get(key)
        if isinstance(recorded, bool) or not isinstance(recorded, int) or recorded != actual:
            raise ApprovalError("bound gateway runtime-state directory identity changed; refusing a reset or replacement")
    created_at = document.get("created_at")
    if isinstance(created_at, bool) or not isinstance(created_at, int) or created_at < 0:
        raise ApprovalError("approval store creation timestamp is invalid")
    if require_operator and os.geteuid() != owner_uid:
        raise ApprovalError("only the operator approval store owner may list or decide requests")
    if require_gateway and os.geteuid() != gateway_uid:
        raise ApprovalError("approval store may only be used by its bound gateway runtime UID")
    if not _group_contains(gateway_uid, owner_gid):
        raise ApprovalError("gateway OS account is no longer a member of the approval operator group")
    context = ApprovalStoreContext(
        store_dir=store,
        requests_dir=requests_dir,
        decisions_dir=decisions_dir,
        capability_store=capability_path,
        policy_sha256=policy_sha256,
        owner_uid=owner_uid,
        owner_gid=owner_gid,
        gateway_uid=gateway_uid,
        capability_manifest_sha256=capability_digest,
        runtime_state_dir=runtime_state_path,
        project_root=root,
    )
    return document, context


def initialize_approval_store(
    store_dir: Path,
    project_root: Path,
    trusted_policy_store: Path,
    policy_sha256: str,
    capability_store: Path,
    gateway_uid: int,
    runtime_state_dir: Path,
) -> Dict[str, Any]:
    """Create a protected operator inbox bound to one policy, lease store, gateway and state path."""
    _require_posix()
    trusted = verify_policy_store(
        trusted_policy_store,
        expected_sha256=policy_sha256,
        project_root=project_root,
        require_owner_separation=False,
    )
    owner_uid = trusted["owner_uid"]
    owner_gid = trusted["owner_gid"]
    if os.geteuid() != owner_uid:
        raise ApprovalError("approval store must be initialized by the trusted policy operator")
    if isinstance(gateway_uid, bool) or not isinstance(gateway_uid, int) or gateway_uid <= 0 or gateway_uid == owner_uid:
        raise ApprovalError("gateway UID must be a positive non-operator OS UID")
    if not _group_contains(gateway_uid, owner_gid):
        raise ApprovalError("gateway account must be a member of the trusted policy operator group")
    root = Path(project_root).resolve(strict=True)
    policy_path = Path(trusted_policy_store).resolve(strict=True)
    capability_path = _absolute_path_without_symlinks(Path(capability_store))
    if (
        capability_path == root or root in capability_path.parents or capability_path in root.parents
        or capability_path == policy_path or capability_path in policy_path.parents or policy_path in capability_path.parents
    ):
        raise ApprovalError("approval store binding requires a separate capability store outside the project and policy store")
    capability_digest = _read_capability_manifest(capability_path, owner_uid, owner_gid)
    target = Path(os.path.abspath(os.fspath(Path(store_dir).expanduser())))
    runtime_state_path = _validate_runtime_state_directory(
        runtime_state_dir, gateway_uid, owner_uid, root, capability_path, target, policy_path
    )
    runtime_state_stat = runtime_state_path.lstat()
    if (
        target == root or root in target.parents or target in root.parents
        or target == policy_path or policy_path in target.parents or target in policy_path.parents
    ):
        raise ApprovalError("approval store must be outside and separate from the project root and trusted policy store")
    if target == capability_path or capability_path in target.parents or target in capability_path.parents:
        raise ApprovalError("approval store must be separate from the capability registry")
    if target.exists() or target.is_symlink():
        raise ApprovalError("refusing to overwrite an existing approval store")
    parent = _absolute_path_without_symlinks(target.parent)
    if not parent.is_dir():
        raise ApprovalError("approval store parent must already exist")
    parent_stat = parent.stat()
    if not parent_stat.st_mode & stat.S_ISGID or parent_stat.st_gid != owner_gid:
        raise ApprovalError("approval store parent must have setgid and the trusted operator group")
    _check_parent_chain(target, owner_uid)

    os.mkdir(str(target), 0o2700)
    root_fd = -1
    request_fd = -1
    decision_fd = -1
    try:
        root_fd = os.open(str(target), os.O_RDONLY)
        root_details = os.fstat(root_fd)
        if root_details.st_uid != owner_uid or root_details.st_gid != owner_gid:
            os.fchown(root_fd, owner_uid, owner_gid)
            root_details = os.fstat(root_fd)
        if root_details.st_uid != owner_uid or root_details.st_gid != owner_gid:
            raise ApprovalError("approval store directory did not inherit the trusted operator UID/GID")
        os.fchmod(root_fd, 0o2700)
        requests_path = target / APPROVAL_REQUESTS_DIR
        decisions_path = target / APPROVAL_DECISIONS_DIR
        os.mkdir(str(requests_path), 0o2700)
        os.mkdir(str(decisions_path), 0o2700)
        request_fd = os.open(str(requests_path), os.O_RDONLY)
        decision_fd = os.open(str(decisions_path), os.O_RDONLY)
        for descriptor, label in ((request_fd, "requests"), (decision_fd, "decisions")):
            directory_details = os.fstat(descriptor)
            if directory_details.st_uid != owner_uid or directory_details.st_gid != owner_gid:
                os.fchown(descriptor, owner_uid, owner_gid)
                directory_details = os.fstat(descriptor)
            if directory_details.st_uid != owner_uid or directory_details.st_gid != owner_gid:
                raise ApprovalError("approval {0} directory did not inherit the trusted operator UID/GID".format(label))
        # These exact POSIX directory modes are the approval boundary: the gateway
        # creates requests through a sticky inbox and only reads operator decisions.
        os.fchmod(request_fd, 0o3730)  # nosec B103
        os.fchmod(decision_fd, 0o2710)  # nosec B103
        os.fchmod(root_fd, 0o2710)  # nosec B103
        manifest = {
            "schema": APPROVAL_STORE_SCHEMA,
            "schema_version": 1,
            "owner_uid": owner_uid,
            "owner_gid": owner_gid,
            "gateway_uid": gateway_uid,
            "policy_sha256": trusted["policy_sha256"],
            "capability_store": str(capability_path),
            "capability_manifest_sha256": capability_digest,
            "runtime_state_dir": str(runtime_state_path),
            "runtime_state_dev": runtime_state_stat.st_dev,
            "runtime_state_ino": runtime_state_stat.st_ino,
            "created_at": int(time.time()),
        }
        _write_operator_file(target / APPROVAL_MANIFEST, _canonical_json(manifest), owner_uid, owner_gid)
        os.fsync(request_fd)
        os.fsync(decision_fd)
        os.fsync(root_fd)
        os.close(request_fd)
        request_fd = -1
        os.close(decision_fd)
        decision_fd = -1
        os.close(root_fd)
        root_fd = -1
        _fsync_directory(parent)
    except Exception:
        for descriptor in (request_fd, decision_fd, root_fd):
            if descriptor >= 0:
                os.close(descriptor)
        try:
            os.chmod(target, 0o700)
            for subdir in (target / APPROVAL_REQUESTS_DIR, target / APPROVAL_DECISIONS_DIR):
                if subdir.exists():
                    os.chmod(subdir, 0o700)
                    for item in subdir.iterdir():
                        item.chmod(0o600)
                        item.unlink()
                    subdir.rmdir()
            for item in target.iterdir():
                item.chmod(0o600)
                item.unlink()
            target.rmdir()
        except OSError:
            pass
        raise
    return {
        "schema": APPROVAL_STORE_SCHEMA,
        "created": True,
        "store": str(target),
        "gateway_uid": gateway_uid,
        "policy_sha256": trusted["policy_sha256"],
        "capability_manifest_sha256": capability_digest,
        "runtime_state_dir": str(runtime_state_path),
        "runtime_state_dev": runtime_state_stat.st_dev,
        "runtime_state_ino": runtime_state_stat.st_ino,
        "store_mode": "2710",
        "requests_mode": "3730",
        "decisions_mode": "2710",
        "decision_file_mode": "0440",
    }


def _write_operator_file(path: Path, content: bytes, owner_uid: int, owner_gid: int) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(str(path), flags, 0o440)
    try:
        details = os.fstat(descriptor)
        if not stat.S_ISREG(details.st_mode):
            raise ApprovalError("approval metadata must be written to a regular file")
        if details.st_uid != owner_uid or details.st_gid != owner_gid:
            os.fchown(descriptor, owner_uid, owner_gid)
            details = os.fstat(descriptor)
        if (not stat.S_ISREG(details.st_mode) or details.st_uid != owner_uid
                or details.st_gid != owner_gid):
            raise ApprovalError("approval metadata file did not acquire the exact operator UID/GID")
        view = memoryview(content)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise ApprovalError("could not write complete approval metadata")
            view = view[written:]
        os.fchmod(descriptor, 0o440)
        os.fsync(descriptor)
        details = os.fstat(descriptor)
        if (not stat.S_ISREG(details.st_mode) or details.st_uid != owner_uid
                or details.st_gid != owner_gid or stat.S_IMODE(details.st_mode) != 0o440):
            raise ApprovalError("approval metadata file failed its final ownership/mode verification")
    finally:
        os.close(descriptor)


def load_approval_store_context(
    store_dir: Path,
    project_root: Path,
    capability_store: Path,
    policy_sha256: str,
    owner_uid: int,
    owner_gid: int,
    gateway_uid: int,
    runtime_state_dir: Path,
) -> ApprovalStoreContext:
    """Load and validate the approval inbox and its single persistent runtime-state path."""
    _, context = _load_store(store_dir, project_root, require_operator=False, require_gateway=True)
    if (
        context.owner_uid != owner_uid or context.owner_gid != owner_gid
        or context.gateway_uid != gateway_uid or context.policy_sha256 != _safe_digest(policy_sha256, "policy SHA-256")
        or context.capability_store != _absolute_path_without_symlinks(Path(capability_store))
        or context.runtime_state_dir != _absolute_path_without_symlinks(Path(runtime_state_dir))
    ):
        raise ApprovalError("approval store operator, gateway, policy, capability or runtime-state bindings do not match startup")
    return context


def _validate_request(value: Any) -> Dict[str, Any]:
    required = {"schema", "schema_version", "request_id", "nonce", "created_at", "expires_at", "invocation_sha256", "invocation"}
    if not isinstance(value, dict) or set(value) != required or value.get("schema") != APPROVAL_REQUEST_SCHEMA:
        raise ApprovalError("approval request has an invalid schema or field set")
    if type(value.get("schema_version")) is not int or value["schema_version"] != 1:
        raise ApprovalError("unsupported approval request version")
    request_id = _safe_id(value["request_id"])
    nonce = value["nonce"]
    if not isinstance(nonce, str) or _NONCE_RE.fullmatch(nonce) is None:
        raise ApprovalError("approval challenge nonce is invalid")
    created_at = value["created_at"]
    expires_at = value["expires_at"]
    if (
        isinstance(created_at, bool) or not isinstance(created_at, int) or created_at < 0
        or isinstance(expires_at, bool) or not isinstance(expires_at, int)
        or not created_at < expires_at or expires_at - created_at > MAX_APPROVAL_TIMEOUT_SECONDS
    ):
        raise ApprovalError("approval request timestamps are inconsistent or exceed the timeout bound")
    invocation = _validate_invocation(value["invocation"])
    if expires_at > invocation["lease_expires_at"]:
        raise ApprovalError("approval request outlives the capability lease")
    invocation_sha256 = hashlib.sha256(_canonical_json(invocation)).hexdigest()
    if _safe_digest(value["invocation_sha256"], "invocation SHA-256") != invocation_sha256:
        raise ApprovalError("approval request invocation digest does not match its contents")
    return {
        "schema": APPROVAL_REQUEST_SCHEMA,
        "schema_version": 1,
        "request_id": request_id,
        "nonce": nonce,
        "created_at": created_at,
        "expires_at": expires_at,
        "invocation_sha256": invocation_sha256,
        "invocation": invocation,
    }


def _read_request(context: ApprovalStoreContext, request_id: str) -> Tuple[Dict[str, Any], bytes]:
    identifier = _safe_id(request_id)
    path = context.requests_dir / (identifier + ".json")
    _check_file(path, context.gateway_uid, context.owner_gid, 0o440, "gateway approval request")
    value, raw = _read_json(path, MAX_APPROVAL_REQUEST_BYTES, "approval request")
    request = _validate_request(value)
    if request["request_id"] != identifier:
        raise ApprovalError("approval request ID does not match its filename")
    return request, raw


def _decision_path(context: ApprovalStoreContext, request_id: str) -> Path:
    return context.decisions_dir / (_safe_id(request_id) + ".json")


def _read_decision(
    context: ApprovalStoreContext,
    request: Mapping[str, Any],
    request_raw: bytes,
    now: int,
) -> Optional[ApprovalGrant]:
    path = _decision_path(context, str(request["request_id"]))
    try:
        path.lstat()
    except FileNotFoundError:
        return None
    _check_file(path, context.owner_uid, context.owner_gid, 0o440, "operator approval decision")
    value, _ = _read_json(path, 16_000, "approval decision")
    required = {
        "schema", "schema_version", "request_id", "request_sha256", "invocation_sha256", "nonce",
        "decision", "approver_uid", "decided_at",
    }
    if (
        set(value) != required or value.get("schema") != APPROVAL_DECISION_SCHEMA
        or type(value.get("schema_version")) is not int or value.get("schema_version") != 1
    ):
        raise ApprovalDenied("operator approval decision has an invalid schema")
    request_sha256 = hashlib.sha256(request_raw).hexdigest()
    if (
        value.get("request_id") != request["request_id"]
        or value.get("request_sha256") != request_sha256
        or value.get("invocation_sha256") != request["invocation_sha256"]
        or value.get("nonce") != request["nonce"]
    ):
        raise ApprovalDenied("operator decision is stale, replayed or bound to a different invocation")
    decision = value.get("decision")
    if decision not in {"approve", "deny"}:
        raise ApprovalDenied("operator decision value is invalid")
    approver_uid = value.get("approver_uid")
    decided_at = value.get("decided_at")
    if (
        isinstance(approver_uid, bool) or not isinstance(approver_uid, int) or approver_uid != context.owner_uid
        or isinstance(decided_at, bool) or not isinstance(decided_at, int)
        or decided_at < request["created_at"] or decided_at >= request["expires_at"] or decided_at > now
    ):
        raise ApprovalDenied("operator decision identity or timestamp is invalid")
    if now >= request["expires_at"]:
        raise ApprovalDenied("operator approval arrived after the request expired")
    if decision == "deny":
        raise ApprovalDenied("operator denied this MCP capability invocation")
    return ApprovalGrant(
        request_id=str(request["request_id"]),
        request_sha256=request_sha256,
        invocation_sha256=str(request["invocation_sha256"]),
        nonce=str(request["nonce"]),
        approver_uid=int(approver_uid),
        decided_at=decided_at,
        expires_at=int(request["expires_at"]),
    )


def _write_request(context: ApprovalStoreContext, request: Mapping[str, Any]) -> bytes:
    identifier = _safe_id(request["request_id"])
    final_path = context.requests_dir / (identifier + ".json")
    temporary = context.requests_dir / (".pending-{0}.tmp".format(secrets.token_hex(12)))
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(str(temporary), flags, 0o600)
    try:
        details = os.fstat(descriptor)
        if details.st_uid != context.gateway_uid or details.st_gid != context.owner_gid:
            # In production the setgid requests directory supplies the operator
            # group automatically. fchown is only reachable by a privileged test
            # harness or a misconfigured launcher; it still fails closed unless
            # the resulting ownership is exactly the bound gateway/group pair.
            os.fchown(descriptor, context.gateway_uid, context.owner_gid)
            details = os.fstat(descriptor)
        if details.st_uid != context.gateway_uid or details.st_gid != context.owner_gid:
            raise ApprovalError("gateway approval request did not inherit the trusted operator group")
        encoded = _canonical_json(request)
        if len(encoded) > MAX_APPROVAL_REQUEST_BYTES:
            raise ApprovalError("approval request exceeds its size bound")
        view = memoryview(encoded)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise ApprovalError("could not write complete approval request")
            view = view[written:]
        os.fchmod(descriptor, 0o440)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    try:
        # link() is no-replace: a collision cannot overwrite an existing challenge.
        os.link(str(temporary), str(final_path), follow_symlinks=False)
        temporary.unlink()
        _fsync_directory(context.requests_dir)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
    return encoded


def _write_decision(context: ApprovalStoreContext, decision: Mapping[str, Any]) -> None:
    identifier = _safe_id(decision["request_id"])
    path = _decision_path(context, identifier)
    _write_operator_file(path, _canonical_json(decision), context.owner_uid, context.owner_gid)
    _fsync_directory(context.decisions_dir)


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(str(path), os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _operator_store_context(store_dir: Path, project_root: Path) -> ApprovalStoreContext:
    _, context = _load_store(store_dir, project_root, require_operator=True, require_gateway=False)
    return context


def list_approval_requests(store_dir: Path, project_root: Path, now: Optional[int] = None) -> List[Dict[str, Any]]:
    """List validated approval requests for the operator; raw argument data is operator-only."""
    context = _operator_store_context(store_dir, project_root)
    current = int(time.time()) if now is None else now
    paths = sorted(context.requests_dir.iterdir(), key=lambda item: item.name)
    request_paths = [path for path in paths if path.suffix == ".json" and _ID_RE.fullmatch(path.stem) is not None]
    if len(request_paths) > MAX_APPROVAL_REQUESTS:
        raise ApprovalError("approval inbox exceeds the 4096-request review bound; prune old requests")
    results: List[Dict[str, Any]] = []
    for path in request_paths:
        if path.suffix != ".json" or _ID_RE.fullmatch(path.stem) is None:
            continue
        request, raw = _read_request(context, path.stem)
        try:
            grant = _read_decision(context, request, raw, current)
            status = "approved" if grant is not None else ("expired" if current >= request["expires_at"] else "pending")
        except ApprovalDenied as exc:
            status = "denied" if "denied" in str(exc) else "invalid"
        results.append({**request, "status": status, "request_sha256": hashlib.sha256(raw).hexdigest()})
    return results


_SENSITIVE_ARGUMENT_NAME_PARTS = (
    "password", "passwd", "secret", "token", "credential", "authorization", "apikey",
    "accesskey", "privatekey", "clientsecret", "clientkey", "cookie", "bearer", "refresh",
    "signature", "signingkey",
)


def redact_approval_arguments(arguments: Mapping[str, Any]) -> Dict[str, Any]:
    """Redact common secret-bearing fields before showing an invocation to an operator.

    The canonical request and digest always retain the original value. This helper
    is display-only and errs on the side of hiding values whose names or inline URL
    credentials indicate secrets.
    """
    if not isinstance(arguments, Mapping):
        raise ApprovalError("approval display arguments must be an object")
    rendered: Dict[str, Any] = {}
    for key, value in arguments.items():
        normalised = re.sub(r"[^a-z0-9]", "", str(key).lower())
        if any(part in normalised for part in _SENSITIVE_ARGUMENT_NAME_PARTS):
            value_type = "string" if isinstance(value, str) else type(value).__name__
            suffix = " ({0} chars)".format(len(value)) if isinstance(value, str) else ""
            rendered[str(key)] = "<redacted {0}{1}>".format(value_type, suffix)
            continue
        if isinstance(value, str):
            safe = value
            safe = re.sub(
                r"(?i)(https?://)([^/@\s:]+)(?::([^/@\s]*))?@",
                r"\1<redacted>@",
                safe,
            )
            safe = re.sub(
                r"(?i)([?&](?:access[_-]?token|api[_-]?key|token|secret|password|signature)=)[^&\s#]*",
                r"\1<redacted>",
                safe,
            )
            safe = re.sub(r"(?i)(\bBearer\s+)[A-Za-z0-9._~+/-]+=*", r"\1<redacted>", safe)
            rendered[str(key)] = safe
        else:
            rendered[str(key)] = value
    return rendered


def decide_approval_request(
    store_dir: Path,
    project_root: Path,
    request_id: str,
    decision: str,
    confirmed_invocation_sha256: str,
    now: Optional[int] = None,
) -> Dict[str, Any]:
    """Record one operator decision after an exact out-of-band digest confirmation."""
    stdin_is_tty = getattr(sys.stdin, "isatty", None)
    stdout_is_tty = getattr(sys.stdout, "isatty", None)
    if not callable(stdin_is_tty) or not callable(stdout_is_tty) or not stdin_is_tty() or not stdout_is_tty():
        raise ApprovalError("approve/deny requires an interactive TTY; non-interactive approval is refused")
    context = _operator_store_context(store_dir, project_root)
    if not isinstance(decision, str) or decision not in {"approve", "deny"}:
        raise ApprovalError("operator decision must be approve or deny")
    current = int(time.time()) if now is None else now
    if isinstance(current, bool) or not isinstance(current, int) or current < 0:
        raise ApprovalError("operator decision time is invalid")
    request, raw = _read_request(context, request_id)
    if current < request["created_at"] or current >= request["expires_at"]:
        raise ApprovalError("approval request is not within its active decision window")
    expected = str(request["invocation_sha256"])
    if not secrets.compare_digest(_safe_digest(confirmed_invocation_sha256, "confirmation SHA-256"), expected):
        raise ApprovalError("typed confirmation does not match the exact invocation digest")
    decision_path = _decision_path(context, str(request["request_id"]))
    if decision_path.exists() or decision_path.is_symlink():
        raise ApprovalError("approval request already has an immutable decision")
    record = {
        "schema": APPROVAL_DECISION_SCHEMA,
        "schema_version": 1,
        "request_id": request["request_id"],
        "request_sha256": hashlib.sha256(raw).hexdigest(),
        "invocation_sha256": expected,
        "nonce": request["nonce"],
        "decision": decision,
        "approver_uid": context.owner_uid,
        "decided_at": current,
    }
    try:
        _write_decision(context, record)
    except FileExistsError as exc:
        raise ApprovalError("approval request already has an immutable decision") from exc
    return {
        "schema": APPROVAL_DECISION_SCHEMA,
        "request_id": request["request_id"],
        "decision": decision,
        "approver_uid": context.owner_uid,
        "decided_at": current,
        "request_sha256": record["request_sha256"],
        "invocation_sha256": expected,
    }


def prune_approval_requests(
    store_dir: Path,
    project_root: Path,
    older_than_seconds: int = 86_400,
    now: Optional[int] = None,
) -> Dict[str, int]:
    """Remove old requests and decision files; operator-only retention maintenance."""
    context = _operator_store_context(store_dir, project_root)
    if (
        isinstance(older_than_seconds, bool) or not isinstance(older_than_seconds, int)
        or not 60 <= older_than_seconds <= 31_536_000
    ):
        raise ApprovalError("approval retention must be between 60 and 31536000 seconds")
    current = int(time.time()) if now is None else now
    cutoff = current - older_than_seconds
    removed_requests = 0
    removed_decisions = 0
    for path in sorted(context.requests_dir.iterdir(), key=lambda item: item.name):
        if path.suffix != ".json" or _ID_RE.fullmatch(path.stem) is None:
            continue
        request, _ = _read_request(context, path.stem)
        # A caller may request a short retention window, but never let
        # maintenance remove a still-live challenge from an active wait.
        if request["created_at"] < cutoff and request["expires_at"] <= current:
            # The operator owns the sticky requests directory and may unlink
            # gateway-owned entries, but must not chmod files owned by gateway.
            path.unlink()
            removed_requests += 1
            decision_path = _decision_path(context, path.stem)
            if decision_path.exists() and not decision_path.is_symlink():
                _check_file(decision_path, context.owner_uid, context.owner_gid, 0o440, "operator approval decision")
                decision_path.chmod(0o600)
                decision_path.unlink()
                removed_decisions += 1
    _fsync_directory(context.requests_dir)
    _fsync_directory(context.decisions_dir)
    return {"requests_removed": removed_requests, "decisions_removed": removed_decisions}


def _validate_gateway_store_context(context: ApprovalStoreContext) -> None:
    """Re-check the approval store trust boundary during long human waits."""
    _, current = _load_store(
        context.store_dir,
        context.project_root,
        require_operator=False,
        require_gateway=True,
    )
    if current != context:
        raise ApprovalError("approval store binding changed while waiting for an operator decision")


class ApprovalProvider:
    """Interface for an independently trusted invocation approval provider.

    Each concrete provider must expose a stable, bounded ``provider_id``. The
    gateway places that exact identity in the immutable invocation digest before
    making the request, so provider substitution changes the approval challenge.
    """

    provider_id: str

    def request_approval(self, invocation: Mapping[str, Any]) -> ApprovalGrant:
        raise NotImplementedError


class FileApprovalProvider(ApprovalProvider):
    """Gateway-side wait loop for independent operator decisions."""

    provider_id = APPROVAL_PROVIDER_ID

    def __init__(self, context: ApprovalStoreContext, timeout_seconds: int = DEFAULT_APPROVAL_TIMEOUT_SECONDS):
        if (
            isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int)
            or not 1 <= timeout_seconds <= MAX_APPROVAL_TIMEOUT_SECONDS
        ):
            raise ApprovalError("approval timeout must be between 1 and 600 seconds")
        if os.geteuid() != context.gateway_uid:
            raise ApprovalError("approval provider must run as its bound gateway UID")
        self.context = context
        self.timeout_seconds = timeout_seconds

    def request_approval(self, invocation: Mapping[str, Any]) -> ApprovalGrant:
        _validate_gateway_store_context(self.context)
        clean_invocation = _validate_invocation(dict(invocation))
        if clean_invocation["approval_provider_id"] != self.provider_id:
            raise ApprovalError("invocation is bound to a different approval provider identity")
        current = int(time.time())
        if current >= clean_invocation["lease_expires_at"]:
            raise ApprovalDenied("capability lease expired before an approval request could be created")
        expires_at = min(current + self.timeout_seconds, clean_invocation["lease_expires_at"])
        request_id = secrets.token_hex(16)
        request = {
            "schema": APPROVAL_REQUEST_SCHEMA,
            "schema_version": 1,
            "request_id": request_id,
            "nonce": secrets.token_hex(32),
            "created_at": current,
            "expires_at": expires_at,
            "invocation_sha256": hashlib.sha256(_canonical_json(clean_invocation)).hexdigest(),
            "invocation": clean_invocation,
        }
        request = _validate_request(request)
        request_raw = _write_request(self.context, request)
        deadline = time.monotonic() + min(self.timeout_seconds, max(0, expires_at - current))
        next_store_validation = 0.0
        while True:
            current_monotonic = time.monotonic()
            if current_monotonic >= next_store_validation:
                _validate_gateway_store_context(self.context)
                next_store_validation = current_monotonic + 1.0
            current_wall = int(time.time())
            if current_wall < request["created_at"]:
                raise ApprovalDenied("gateway wall clock moved backwards during approval wait")
            if current_wall >= expires_at or current_monotonic >= deadline:
                raise ApprovalDenied("operator approval timed out; invocation was not forwarded")
            try:
                grant = _read_decision(self.context, request, request_raw, current_wall)
            except FileNotFoundError:
                grant = None
            if grant is not None:
                return grant
            time.sleep(min(0.1, max(0.0, deadline - current_monotonic)))
