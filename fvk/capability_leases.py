"""Operator-issued, task-scoped MCP capability leases with attenuation-only delegation.

Lease integrity is anchored in an operator-owned POSIX registry. The agent-facing
runtime receives read-only access and never receives a signing key. Mutable use
counters live in a separate runtime-owned directory inaccessible to the agent UID.
"""

from __future__ import annotations

try:
    import fcntl
except ImportError:  # Windows imports stay compatible; strict capability mode fails closed.
    fcntl = None  # type: ignore[assignment]

try:
    import pwd
except ImportError:  # Windows has no POSIX passwd database.
    pwd = None  # type: ignore[assignment]

import hashlib
import json
import math
import os
import posixpath
import re
import secrets
import stat
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from fvk.approval import (
    ApprovalError,
    ApprovalGrant,
    ApprovalStoreContext,
    FileApprovalProvider,
    load_approval_store_context,
)
from fvk.policy_store import (
    PolicyStoreError,
    _absolute_path_without_symlinks,
    _assert_acl_free,
    _read_regular_file,
    verify_policy_store,
)

CAPABILITY_STORE_SCHEMA = "fvk.capability-store.v1"
CAPABILITY_REGISTRY_SCHEMA = "fvk.capability-registry.v1"
CAPABILITY_LEASE_SCHEMA = "fvk.capability-lease.v1"
CAPABILITY_USAGE_SCHEMA = "fvk.capability-usage.v1"
CAPABILITY_CLOCK_SCHEMA = "fvk.capability-clock.v1"
CAPABILITY_STORE_MANIFEST = "manifest.json"
CAPABILITY_REGISTRY = "registry.json"
CAPABILITY_LEASE_DIR = "leases"
MAX_REGISTRY_BYTES = 1_000_000
MAX_LEASE_BYTES = 64_000
MAX_LEASES = 4096
MAX_ACTIONS = 64
MAX_CHAIN_DEPTH = 8
MAX_LEASE_TTL_SECONDS = 86_400
MAX_USE_BUDGET = 100_000
MAX_RATE_CALLS = 10_000
MAX_RATE_WINDOW_SECONDS = 86_400
MAX_ARGUMENT_KEYS = 64
MAX_PROPERTY_CONSTRAINTS = 32
MAX_APPROVAL_CONTEXT_BYTES = 1_048_576
MAX_APPROVAL_CHALLENGE_TTL_SECONDS = 600
_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$")
_LEASE_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_ALLOWED_METHODS = frozenset({"tools/call", "resources/read", "prompts/get", "subscriptions/listen"})


class CapabilityLeaseError(ValueError):
    """Raised when a capability registry or lease violates its security contract."""


class CapabilityLeaseDenied(CapabilityLeaseError):
    """Raised for an invocation which does not satisfy an active capability lease."""


@dataclass(frozen=True)
class CapabilityLeaseContext:
    """Trusted invocation context injected by an operator-controlled launcher."""

    store_dir: Path
    state_dir: Path
    project_root: Path
    trusted_policy_store: Path
    lease_id: str
    policy_sha256: str
    principal: str
    task_id: str
    session_id: str
    server_id: str
    agent_uid: int
    server_uid: int
    gateway_uid: int
    owner_uid: int
    owner_gid: int
    approval_store_context: Optional[ApprovalStoreContext] = None
    approval_timeout_seconds: int = 120


def _require_posix() -> None:
    if os.name != "posix" or fcntl is None or not hasattr(os, "geteuid") or not (
        sys.platform.startswith("linux") or sys.platform == "darwin"
    ):
        raise CapabilityLeaseError("capability leases are supported only on Linux and macOS POSIX filesystems")


def _assert_untrusted_uid_excluded_from_operator_groups(
    untrusted_uid: int,
    protected_gids: Sequence[int],
    label: str,
) -> None:
    """Require a resolvable local agent/server account outside operator store groups."""
    if pwd is None or not hasattr(os, "getgrouplist"):
        raise CapabilityLeaseError("cannot verify {0} supplementary OS groups on this platform".format(label))
    try:
        account = pwd.getpwuid(untrusted_uid)
        groups = set(os.getgrouplist(account.pw_name, account.pw_gid))
    except (KeyError, OSError) as exc:
        raise CapabilityLeaseError("--{0}-uid must resolve to a local OS account so operator-group separation can be verified".format(label)) from exc
    overlap = groups.intersection(set(protected_gids))
    if overlap:
        raise CapabilityLeaseError("untrusted agent/server OS account is a member of an operator policy/capability store group")


def _safe_label(value: Any, label: str) -> str:
    if not isinstance(value, str) or _LABEL_RE.fullmatch(value) is None:
        raise CapabilityLeaseError("{0} must be a non-empty bounded ASCII label".format(label))
    return value


def _safe_lease_id(value: Any) -> str:
    if not isinstance(value, str) or _LEASE_ID_RE.fullmatch(value) is None:
        raise CapabilityLeaseError("lease ID must be 32 lowercase hexadecimal characters")
    return value


def subscription_filter_digest(notification_filter: Mapping[str, Any]) -> str:
    """Return the canonical SHA-256 digest of one strict MCP subscription filter."""
    if not isinstance(notification_filter, Mapping):
        raise CapabilityLeaseError("subscription notification filter must be an object")
    allowed = {"toolsListChanged", "promptsListChanged", "resourcesListChanged", "resourceSubscriptions"}
    if set(notification_filter) - allowed:
        raise CapabilityLeaseError("subscription filter has unknown fields")
    clean: Dict[str, Any] = {}
    for key in ("toolsListChanged", "promptsListChanged", "resourcesListChanged"):
        if key in notification_filter:
            value = notification_filter[key]
            if not isinstance(value, bool):
                raise CapabilityLeaseError("subscription notification flags must be booleans")
            if value:
                clean[key] = True
    if "resourceSubscriptions" in notification_filter:
        values = notification_filter["resourceSubscriptions"]
        if not isinstance(values, list) or not 1 <= len(values) <= 64:
            raise CapabilityLeaseError("resourceSubscriptions must contain 1..64 exact resource URIs")
        if not all(
            isinstance(value, str) and 1 <= len(value) <= 8192
            and not any(ord(char) < 33 or ord(char) == 127 for char in value)
            for value in values
        ) or len(values) != len(set(values)):
            raise CapabilityLeaseError("resourceSubscriptions contains an invalid or duplicate URI")
        clean["resourceSubscriptions"] = sorted(values)
    encoded = _canonical_json(clean)
    return hashlib.sha256(b"fvk.mcp.subscription-filter.v1\0" + encoded).hexdigest()


def subscription_capability_target(notification_filter: Mapping[str, Any]) -> str:
    """Build the exact lease target for one canonical subscription filter."""
    return "subscriptions/listen:" + subscription_filter_digest(notification_filter)


def _safe_digest(value: Any, label: str = "policy SHA-256") -> str:
    if not isinstance(value, str) or _SHA256_RE.fullmatch(value) is None:
        raise CapabilityLeaseError("{0} must be a lowercase SHA-256 digest".format(label))
    return value


def _read_json(path: Path, limit: int, label: str) -> Tuple[Dict[str, Any], bytes]:
    try:
        raw = _read_regular_file(path, limit)
    except PolicyStoreError as exc:
        raise CapabilityLeaseError("cannot safely read {0}: {1}".format(label, exc)) from exc
    try:
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_nonfinite)
    except CapabilityLeaseError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CapabilityLeaseError("{0} is not valid UTF-8 JSON".format(label)) from exc
    if not isinstance(document, dict):
        raise CapabilityLeaseError("{0} must be a JSON object".format(label))
    return document, raw


def _reject_duplicate_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise CapabilityLeaseError("capability JSON contains a duplicate object key")
        result[key] = value
    return result


def _reject_nonfinite(value: str) -> None:
    raise CapabilityLeaseError("capability JSON contains a non-finite number")


def _canonical_json(value: Mapping[str, Any]) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(str(path), os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _write_new_readonly(path: Path, content: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(str(path), flags, 0o440)
    try:
        view = memoryview(content)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise CapabilityLeaseError("could not write complete capability file")
            view = view[written:]
        os.fchmod(descriptor, 0o440)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _atomic_replace_readonly(directory: Path, path: Path, content: bytes) -> None:
    temporary = directory / (".registry-{0}.tmp".format(secrets.token_hex(12)))
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(str(temporary), flags, 0o600)
    try:
        view = memoryview(content)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise CapabilityLeaseError("could not write complete capability registry")
            view = view[written:]
        os.fchmod(descriptor, 0o440)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    try:
        os.replace(str(temporary), str(path))
        _fsync_directory(directory)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _store_lock(store_dir: Path):
    """Take the exclusive operator lock for registry mutation."""
    lock_path = store_dir / ".registry.lock"
    flags = os.O_RDWR
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(str(lock_path), flags)
    store_stat = store_dir.stat()
    details = os.fstat(descriptor)
    if (
        not stat.S_ISREG(details.st_mode)
        or details.st_uid != store_stat.st_uid
        or details.st_gid != store_stat.st_gid
        or stat.S_IMODE(details.st_mode) != 0o640
    ):
        os.close(descriptor)
        raise CapabilityLeaseError("capability registry coordination lock must be operator-owned mode 0640")
    try:
        _assert_acl_free(lock_path)
    except PolicyStoreError as exc:
        os.close(descriptor)
        raise CapabilityLeaseError("capability registry lock ACL check failed") from exc
    fcntl.flock(descriptor, fcntl.LOCK_EX)
    return descriptor


def _shared_registry_lock(store_dir: Path) -> int:
    """Take the gateway's shared lock so operator revocation serializes with forwarding."""
    lock_path = store_dir / ".registry.lock"
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(str(lock_path), flags)
    store_stat = store_dir.stat()
    details = os.fstat(descriptor)
    if (
        not stat.S_ISREG(details.st_mode)
        or details.st_uid != store_stat.st_uid
        or details.st_gid != store_stat.st_gid
        or stat.S_IMODE(details.st_mode) != 0o640
    ):
        os.close(descriptor)
        raise CapabilityLeaseError("capability registry coordination lock has an invalid owner, group or mode")
    try:
        _assert_acl_free(lock_path)
    except PolicyStoreError as exc:
        os.close(descriptor)
        raise CapabilityLeaseError("capability registry lock ACL check failed") from exc
    fcntl.flock(descriptor, fcntl.LOCK_SH)
    return descriptor


def release_capability_registry_lock(descriptor: int) -> None:
    """Release a shared invocation lock after the request has crossed the upstream boundary."""
    try:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
    finally:
        os.close(descriptor)


def _check_protected_parent_chain(path: Path, trusted_owner_uid: int, untrusted_uid: int) -> None:
    """Only root or the trusted operator may own ancestors of protected stores."""
    current = Path(path).parent
    while True:
        try:
            details = current.lstat()
        except OSError as exc:
            raise CapabilityLeaseError("cannot inspect protected capability parent directory") from exc
        if stat.S_ISLNK(details.st_mode) or not stat.S_ISDIR(details.st_mode):
            raise CapabilityLeaseError("protected capability parent path must contain real directories")
        if details.st_mode & 0o022:
            raise CapabilityLeaseError("protected capability parent directories must not be group/world writable")
        try:
            _assert_acl_free(current)
        except PolicyStoreError as exc:
            raise CapabilityLeaseError("protected capability parent ACL check failed") from exc
        if details.st_uid == untrusted_uid or details.st_uid not in {0, trusted_owner_uid}:
            raise CapabilityLeaseError("protected store ancestors must be owned by root or the trusted operator, never an agent/server identity")
        if current == current.parent:
            break
        current = current.parent


def _check_parent_dirs(path: Path, runtime_uid: Optional[int]) -> None:
    current = path.parent
    while True:
        try:
            details = current.lstat()
        except OSError as exc:
            raise CapabilityLeaseError("cannot inspect capability directory parent") from exc
        if stat.S_ISLNK(details.st_mode) or not stat.S_ISDIR(details.st_mode):
            raise CapabilityLeaseError("capability parent path must contain real directories")
        if details.st_mode & 0o022:
            raise CapabilityLeaseError("capability parent directories must not be group/world writable")
        try:
            _assert_acl_free(current)
        except PolicyStoreError as exc:
            raise CapabilityLeaseError("capability parent ACL check failed") from exc
        if runtime_uid is not None and details.st_uid == runtime_uid:
            raise CapabilityLeaseError("capability parent is owned by the agent-facing runtime identity")
        if current == current.parent:
            break
        current = current.parent


def _check_store_layout(
    store_dir: Path,
    project_root: Path,
    runtime_uid: Optional[int] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any], Path]:
    _require_posix()
    root = Path(project_root).resolve(strict=True)
    store = _absolute_path_without_symlinks(Path(store_dir))
    if not store.is_dir():
        raise CapabilityLeaseError("capability store must be a real directory")
    if store == root or root in store.parents:
        raise CapabilityLeaseError("capability store must be outside the agent-writable project root")
    try:
        store_stat = store.lstat()
    except OSError as exc:
        raise CapabilityLeaseError("cannot inspect capability store") from exc
    if stat.S_IMODE(store_stat.st_mode) != 0o2750:
        raise CapabilityLeaseError("capability store directory must have mode 2750 (setgid, owner rwx, group rx)")
    try:
        _assert_acl_free(store)
    except PolicyStoreError as exc:
        raise CapabilityLeaseError("capability store ACL check failed") from exc
    _check_parent_dirs(store, runtime_uid)

    leases_dir = store / CAPABILITY_LEASE_DIR
    _absolute_path_without_symlinks(leases_dir)
    try:
        leases_stat = leases_dir.lstat()
    except OSError as exc:
        raise CapabilityLeaseError("capability leases directory is missing") from exc
    if not stat.S_ISDIR(leases_stat.st_mode) or stat.S_IMODE(leases_stat.st_mode) != 0o2750:
        raise CapabilityLeaseError("capability leases directory must have mode 2750")
    if leases_stat.st_uid != store_stat.st_uid or leases_stat.st_gid != store_stat.st_gid:
        raise CapabilityLeaseError("capability store and leases directory must share one operator owner and group")
    try:
        _assert_acl_free(leases_dir)
    except PolicyStoreError as exc:
        raise CapabilityLeaseError("capability leases ACL check failed") from exc

    manifest_path = store / CAPABILITY_STORE_MANIFEST
    registry_path = store / CAPABILITY_REGISTRY
    manifest, manifest_raw = _read_json(manifest_path, 64_000, "capability store manifest")
    registry, registry_raw = _read_json(registry_path, MAX_REGISTRY_BYTES, "capability registry")
    lock_path = store / ".registry.lock"
    try:
        _absolute_path_without_symlinks(lock_path)
    except PolicyStoreError as exc:
        raise CapabilityLeaseError("capability registry coordination lock is missing or unsafe") from exc
    lock_stat = lock_path.lstat()
    if (
        not stat.S_ISREG(lock_stat.st_mode)
        or stat.S_IMODE(lock_stat.st_mode) != 0o640
        or lock_stat.st_uid != store_stat.st_uid
        or lock_stat.st_gid != store_stat.st_gid
    ):
        raise CapabilityLeaseError("capability registry coordination lock must be operator-owned mode 0640")
    try:
        _assert_acl_free(lock_path)
    except PolicyStoreError as exc:
        raise CapabilityLeaseError("capability registry lock ACL check failed") from exc

    for item_path in (manifest_path, registry_path):
        _absolute_path_without_symlinks(item_path)
        details = item_path.lstat()
        if not stat.S_ISREG(details.st_mode) or stat.S_IMODE(details.st_mode) != 0o440:
            raise CapabilityLeaseError("capability manifest and registry files must be regular mode-0440 files")
        if details.st_uid != store_stat.st_uid or details.st_gid != store_stat.st_gid:
            raise CapabilityLeaseError("capability manifest and registry must share the operator store owner and group")
        try:
            _assert_acl_free(item_path)
        except PolicyStoreError as exc:
            raise CapabilityLeaseError("capability metadata ACL check failed") from exc

    manifest_keys = {"schema", "schema_version", "policy_sha256", "owner_uid", "owner_gid", "created_at"}
    if set(manifest) != manifest_keys or manifest.get("schema") != CAPABILITY_STORE_SCHEMA:
        raise CapabilityLeaseError("unsupported capability store manifest shape or schema")
    if type(manifest.get("schema_version")) is not int or manifest["schema_version"] != 1:
        raise CapabilityLeaseError("unsupported capability store manifest version")
    manifest_uid = manifest.get("owner_uid")
    manifest_gid = manifest.get("owner_gid")
    if (
        isinstance(manifest_uid, bool) or not isinstance(manifest_uid, int)
        or isinstance(manifest_gid, bool) or not isinstance(manifest_gid, int)
        or manifest_uid != store_stat.st_uid or manifest_gid != store_stat.st_gid
    ):
        raise CapabilityLeaseError("capability store owner metadata does not match filesystem ownership")
    _safe_digest(manifest.get("policy_sha256"))
    if isinstance(manifest.get("created_at"), bool) or not isinstance(manifest.get("created_at"), int) or manifest["created_at"] < 0:
        raise CapabilityLeaseError("capability store creation timestamp is invalid")

    registry_keys = {"schema", "schema_version", "policy_sha256", "lease_digests", "revoked"}
    if set(registry) != registry_keys or registry.get("schema") != CAPABILITY_REGISTRY_SCHEMA:
        raise CapabilityLeaseError("unsupported capability registry shape or schema")
    if type(registry.get("schema_version")) is not int or registry["schema_version"] != 1:
        raise CapabilityLeaseError("unsupported capability registry version")
    if registry.get("policy_sha256") != manifest["policy_sha256"]:
        raise CapabilityLeaseError("capability registry policy digest differs from its manifest")
    digests = registry.get("lease_digests")
    revoked = registry.get("revoked")
    if not isinstance(digests, dict) or len(digests) > MAX_LEASES:
        raise CapabilityLeaseError("capability registry lease index exceeds its bounds")
    for lease_id, digest in digests.items():
        _safe_lease_id(lease_id)
        _safe_digest(digest, "lease digest")
    if not isinstance(revoked, list) or len(revoked) > MAX_LEASES:
        raise CapabilityLeaseError("capability registry revocation list exceeds its bounds")
    for lease_id in revoked:
        _safe_lease_id(lease_id)
        if lease_id not in digests:
            raise CapabilityLeaseError("capability registry revokes an unknown lease")
    if len(revoked) != len(set(revoked)):
        raise CapabilityLeaseError("capability registry contains duplicate revocations")
    return manifest, registry, leases_dir


def _validate_scalar(value: Any, label: str) -> Any:
    if value is None or isinstance(value, (str, bool)):
        if isinstance(value, str) and len(value) > 1024:
            raise CapabilityLeaseError("{0} string value exceeds 1024 characters".format(label))
        return value
    if isinstance(value, int) and not isinstance(value, bool):
        if not -(2 ** 63) <= value <= 2 ** 63 - 1:
            raise CapabilityLeaseError("{0} integer is outside signed 64-bit bounds".format(label))
        return value
    if isinstance(value, float) and math.isfinite(value):
        return value
    raise CapabilityLeaseError("{0} must be a finite JSON scalar".format(label))


def _normalise_prefix(value: Any, path_prefix: bool) -> str:
    if not isinstance(value, str) or not value or len(value) > 512:
        raise CapabilityLeaseError("string prefix constraints require a non-empty value of at most 512 characters")
    if not path_prefix:
        return value
    if (
        not value.startswith("/")
        or "\\" in value
        or any(ord(char) < 32 or ord(char) == 127 for char in value)
        or any(part in {".", ".."} for part in value.split("/"))
    ):
        raise CapabilityLeaseError("path_prefix must be an absolute POSIX path without dot segments, backslashes or control characters")
    normalized = posixpath.normpath(value)
    if value != "/" and normalized != value.rstrip("/"):
        raise CapabilityLeaseError("path_prefix must already be normalized")
    return normalized


def _validate_property_constraint(raw: Any, key: str) -> Dict[str, Any]:
    if not isinstance(raw, dict) or not isinstance(raw.get("op"), str):
        raise CapabilityLeaseError("argument property constraint for {0} must contain an op".format(key))
    op = raw["op"]
    if op == "equals":
        if set(raw) != {"op", "value"}:
            raise CapabilityLeaseError("equals constraint must contain exactly op and value")
        return {"op": op, "value": _validate_scalar(raw["value"], key)}
    if op == "one_of":
        values = raw.get("values")
        if set(raw) != {"op", "values"} or not isinstance(values, list) or not 1 <= len(values) <= 32:
            raise CapabilityLeaseError("one_of constraint requires 1..32 scalar values")
        clean_values = [_validate_scalar(value, key) for value in values]
        if len(clean_values) != len(set((type(value).__name__, repr(value)) for value in clean_values)):
            raise CapabilityLeaseError("one_of constraint contains duplicate values")
        return {"op": op, "values": clean_values}
    if op in {"string_prefix", "path_prefix"}:
        if set(raw) != {"op", "value"}:
            raise CapabilityLeaseError("prefix constraint must contain exactly op and value")
        return {"op": op, "value": _normalise_prefix(raw["value"], op == "path_prefix")}
    if op in {"int_range", "number_range"}:
        if set(raw) - {"op", "min", "max"} or not ("min" in raw or "max" in raw):
            raise CapabilityLeaseError("range constraint requires at least one of min or max")
        clean_range: Dict[str, Any] = {"op": op}
        for bound in ("min", "max"):
            if bound not in raw:
                continue
            value = raw[bound]
            if op == "int_range":
                if isinstance(value, bool) or not isinstance(value, int) or not -(2 ** 63) <= value <= 2 ** 63 - 1:
                    raise CapabilityLeaseError("int_range bounds must be signed 64-bit integers")
            else:
                if isinstance(value, bool) or not isinstance(value, (int, float)):
                    raise CapabilityLeaseError("number_range bounds must be finite numbers")
                try:
                    finite_bound = math.isfinite(float(value))
                except (OverflowError, TypeError, ValueError):
                    finite_bound = False
                if not finite_bound:
                    raise CapabilityLeaseError("number_range bounds must be finite numbers")
            clean_range[bound] = value
        if "min" in clean_range and "max" in clean_range and clean_range["min"] > clean_range["max"]:
            raise CapabilityLeaseError("range minimum must not exceed its maximum")
        return clean_range
    if op == "max_length":
        maximum = raw.get("max")
        if set(raw) != {"op", "max"} or isinstance(maximum, bool) or not isinstance(maximum, int) or not 0 <= maximum <= 1024:
            raise CapabilityLeaseError("max_length requires an integer max between 0 and 1024")
        return {"op": op, "max": maximum}
    raise CapabilityLeaseError("unsupported argument constraint operation: {0}".format(op))


def _validate_constraints(raw: Any) -> Dict[str, Any]:
    required_keys = {"allowed_keys", "required_keys", "properties"}
    if not isinstance(raw, dict) or set(raw) != required_keys:
        raise CapabilityLeaseError("constraints must contain exactly allowed_keys, required_keys and properties")
    allowed = raw.get("allowed_keys")
    required = raw.get("required_keys")
    properties = raw.get("properties")
    if not isinstance(allowed, list) or len(allowed) > MAX_ARGUMENT_KEYS:
        raise CapabilityLeaseError("allowed_keys must be an array of at most 64 argument names")
    if not all(isinstance(item, str) and _LABEL_RE.fullmatch(item) for item in allowed) or len(allowed) != len(set(allowed)):
        raise CapabilityLeaseError("allowed_keys contains invalid or duplicate argument names")
    if not isinstance(required, list) or len(required) > MAX_ARGUMENT_KEYS:
        raise CapabilityLeaseError("required_keys must be an array of at most 64 argument names")
    if not all(isinstance(item, str) and _LABEL_RE.fullmatch(item) for item in required) or len(required) != len(set(required)):
        raise CapabilityLeaseError("required_keys contains invalid or duplicate argument names")
    if not set(required).issubset(set(allowed)):
        raise CapabilityLeaseError("required_keys must be a subset of allowed_keys")
    if not isinstance(properties, dict) or len(properties) > MAX_PROPERTY_CONSTRAINTS:
        raise CapabilityLeaseError("properties must be an object with at most 32 entries")
    if not set(properties).issubset(set(allowed)):
        raise CapabilityLeaseError("property constraints must refer only to allowed argument keys")
    clean_properties = {}
    for key, value in properties.items():
        if not isinstance(key, str) or _LABEL_RE.fullmatch(key) is None:
            raise CapabilityLeaseError("property constraint contains an invalid argument name")
        clean_properties[key] = _validate_property_constraint(value, key)
    return {
        "allowed_keys": sorted(allowed),
        "required_keys": sorted(required),
        "properties": {key: clean_properties[key] for key in sorted(clean_properties)},
    }


def _validate_action(raw: Any) -> Dict[str, Any]:
    if not isinstance(raw, dict) or set(raw) != {"method", "target", "constraints"}:
        raise CapabilityLeaseError("each action must contain exactly method, target and constraints")
    method = raw.get("method")
    if not isinstance(method, str) or method not in _ALLOWED_METHODS:
        raise CapabilityLeaseError("unsupported capability action method")
    target = raw.get("target")
    max_length = 8192 if method == "resources/read" else 128
    if not isinstance(target, str) or not target or len(target) > max_length or any(ord(char) < 32 or ord(char) == 127 for char in target):
        raise CapabilityLeaseError("capability action target is invalid")
    return {"method": method, "target": target, "constraints": _validate_constraints(raw.get("constraints"))}


def _validate_actions(raw: Any) -> List[Dict[str, Any]]:
    if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_ACTIONS:
        raise CapabilityLeaseError("actions must contain between 1 and 64 exact MCP action grants")
    actions = [_validate_action(item) for item in raw]
    keys = [(item["method"], item["target"]) for item in actions]
    if len(keys) != len(set(keys)):
        raise CapabilityLeaseError("actions contain duplicate method/target pairs")
    return sorted(actions, key=lambda item: (item["method"], item["target"]))


def _validate_rate_limit(raw: Any, max_uses: int) -> Optional[Dict[str, int]]:
    if raw is None:
        return None
    if not isinstance(raw, dict) or set(raw) != {"max_calls", "window_seconds"}:
        raise CapabilityLeaseError("rate_limit must contain exactly max_calls and window_seconds")
    calls = raw.get("max_calls")
    window = raw.get("window_seconds")
    if isinstance(calls, bool) or not isinstance(calls, int) or not 1 <= calls <= min(MAX_RATE_CALLS, max_uses):
        raise CapabilityLeaseError("rate_limit.max_calls must be between 1 and the lease max_uses")
    if isinstance(window, bool) or not isinstance(window, int) or not 1 <= window <= MAX_RATE_WINDOW_SECONDS:
        raise CapabilityLeaseError("rate_limit.window_seconds must be between 1 and 86400")
    return {"max_calls": calls, "window_seconds": window}


def load_capability_spec(path: Path) -> Dict[str, Any]:
    """Read a bounded JSON lease specification without accepting symlinked input files."""
    document, _ = _read_json(Path(path), 64_000, "capability lease specification")
    _validate_spec(document)
    return document


def _validate_spec(spec: Any) -> Dict[str, Any]:
    required = {"principal", "agent_uid", "server_uid", "task_id", "session_id", "server_id", "ttl_seconds", "max_uses", "actions"}
    optional = {"not_before_seconds", "rate_limit", "approval"}
    if not isinstance(spec, Mapping) or required - set(spec) or set(spec) - required - optional:
        raise CapabilityLeaseError("lease specification has missing or unknown top-level fields")
    principal = _safe_label(spec["principal"], "principal")
    agent_uid = spec["agent_uid"]
    server_uid = spec["server_uid"]
    if isinstance(agent_uid, bool) or not isinstance(agent_uid, int) or agent_uid <= 0:
        raise CapabilityLeaseError("agent_uid must be a positive non-root OS UID")
    if isinstance(server_uid, bool) or not isinstance(server_uid, int) or server_uid <= 0:
        raise CapabilityLeaseError("server_uid must be a positive non-root OS UID")
    if server_uid == agent_uid:
        raise CapabilityLeaseError("agent_uid and server_uid must identify separate OS accounts")
    task_id = _safe_label(spec["task_id"], "task_id")
    session_id = _safe_label(spec["session_id"], "session_id")
    server_id = _safe_label(spec["server_id"], "server_id")
    ttl = spec["ttl_seconds"]
    max_uses = spec["max_uses"]
    not_before = spec.get("not_before_seconds", 0)
    if isinstance(ttl, bool) or not isinstance(ttl, int) or not 1 <= ttl <= MAX_LEASE_TTL_SECONDS:
        raise CapabilityLeaseError("ttl_seconds must be between 1 and 86400")
    if isinstance(max_uses, bool) or not isinstance(max_uses, int) or not 1 <= max_uses <= MAX_USE_BUDGET:
        raise CapabilityLeaseError("max_uses must be between 1 and 100000")
    if isinstance(not_before, bool) or not isinstance(not_before, int) or not 0 <= not_before < ttl:
        raise CapabilityLeaseError("not_before_seconds must be between zero and ttl_seconds-1")
    approval = spec.get("approval", "never")
    if not isinstance(approval, str) or approval not in {"never", "required"}:
        raise CapabilityLeaseError("approval must be never or required")
    return {
        "principal": principal,
        "agent_uid": agent_uid,
        "server_uid": server_uid,
        "task_id": task_id,
        "session_id": session_id,
        "server_id": server_id,
        "ttl_seconds": ttl,
        "not_before_seconds": not_before,
        "max_uses": max_uses,
        "rate_limit": _validate_rate_limit(spec.get("rate_limit"), max_uses),
        "approval": approval,
        "actions": _validate_actions(spec["actions"]),
    }


def _scalar_matches(value: Any, constraint: Mapping[str, Any]) -> bool:
    op = constraint["op"]
    if op == "equals":
        return type(value) is type(constraint["value"]) and value == constraint["value"]
    if op == "one_of":
        return any(type(value) is type(candidate) and value == candidate for candidate in constraint["values"])
    if op == "string_prefix":
        return isinstance(value, str) and value.startswith(constraint["value"])
    if op == "path_prefix":
        if (
            not isinstance(value, str)
            or not value.startswith("/")
            or "\\" in value
            or any(ord(char) < 32 or ord(char) == 127 for char in value)
        ):
            return False
        parts = value.split("/")
        if any(part in {".", ".."} for part in parts):
            return False
        normalized = posixpath.normpath(value)
        prefix = constraint["value"]
        return normalized == prefix or prefix == "/" or normalized.startswith(prefix.rstrip("/") + "/")
    if op == "int_range":
        if isinstance(value, bool) or not isinstance(value, int):
            return False
        return ("min" not in constraint or value >= constraint["min"]) and ("max" not in constraint or value <= constraint["max"])
    if op == "number_range":
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return False
        try:
            if not math.isfinite(float(value)):
                return False
        except (OverflowError, TypeError, ValueError):
            return False
        return ("min" not in constraint or value >= constraint["min"]) and ("max" not in constraint or value <= constraint["max"])
    if op == "max_length":
        return isinstance(value, str) and len(value) <= constraint["max"]
    return False


def _arguments_match(arguments: Any, constraints: Mapping[str, Any]) -> bool:
    if not isinstance(arguments, Mapping) or any(not isinstance(key, str) for key in arguments):
        return False
    allowed = set(constraints["allowed_keys"])
    required = set(constraints["required_keys"])
    if not set(arguments).issubset(allowed) or not required.issubset(set(arguments)):
        return False
    # Every wire value must stay inside the deliberately scalar-only v1.13
    # grammar, even when the operator leaves a permitted key unconstrained.
    try:
        for key, value in arguments.items():
            _validate_scalar(value, "MCP argument {0}".format(key))
    except CapabilityLeaseError:
        return False
    return all(key not in arguments or _scalar_matches(arguments[key], rule) for key, rule in constraints["properties"].items())


def _constraint_is_subset(child: Mapping[str, Any], parent: Mapping[str, Any]) -> bool:
    child_op = child["op"]
    parent_op = parent["op"]
    if child_op == "equals":
        return _scalar_matches(child["value"], parent)
    if child_op == "one_of":
        return all(_scalar_matches(value, parent) for value in child["values"])
    if child_op == parent_op == "string_prefix":
        return child["value"].startswith(parent["value"])
    if child_op == parent_op == "path_prefix":
        child_path = child["value"]
        parent_path = parent["value"]
        return child_path == parent_path or parent_path == "/" or child_path.startswith(parent_path.rstrip("/") + "/")
    if child_op == parent_op == "int_range":
        lower_ok = "min" not in parent or ("min" in child and child["min"] >= parent["min"])
        upper_ok = "max" not in parent or ("max" in child and child["max"] <= parent["max"])
        return lower_ok and upper_ok
    if child_op == parent_op == "number_range":
        lower_ok = "min" not in parent or ("min" in child and child["min"] >= parent["min"])
        upper_ok = "max" not in parent or ("max" in child and child["max"] <= parent["max"])
        return lower_ok and upper_ok
    if child_op == parent_op == "max_length":
        return child["max"] <= parent["max"]
    return False


def _actions_are_subset(child_actions: Sequence[Mapping[str, Any]], parent_actions: Sequence[Mapping[str, Any]]) -> bool:
    parent_map = {(item["method"], item["target"]): item for item in parent_actions}
    for child in child_actions:
        parent = parent_map.get((child["method"], child["target"]))
        if parent is None:
            return False
        child_constraints = child["constraints"]
        parent_constraints = parent["constraints"]
        if not set(child_constraints["allowed_keys"]).issubset(set(parent_constraints["allowed_keys"])):
            return False
        if not set(parent_constraints["required_keys"]).issubset(set(child_constraints["required_keys"])):
            return False
        if not set(child_constraints["properties"]).issuperset(set(parent_constraints["properties"])):
            return False
        for key, parent_rule in parent_constraints["properties"].items():
            if not _constraint_is_subset(child_constraints["properties"][key], parent_rule):
                return False
    return True


def _rate_is_subset(child: Optional[Mapping[str, int]], parent: Optional[Mapping[str, int]]) -> bool:
    if parent is None:
        return True
    if child is None:
        return False
    return child["window_seconds"] == parent["window_seconds"] and child["max_calls"] <= parent["max_calls"]


def _lease_is_subset(child: Mapping[str, Any], parent: Mapping[str, Any]) -> bool:
    if any(child[key] != parent[key] for key in ("principal", "agent_uid", "server_uid", "task_id", "session_id", "server_id", "policy_sha256")):
        return False
    if child["issued_at"] < parent["issued_at"] or child["not_before"] < parent["not_before"]:
        return False
    if child["expires_at"] > parent["expires_at"] or child["max_uses"] > parent["max_uses"]:
        return False
    if parent["approval"] == "required" and child["approval"] != "required":
        return False
    return _rate_is_subset(child["rate_limit"], parent["rate_limit"]) and _actions_are_subset(child["actions"], parent["actions"])


def _validate_lease_record(record: Any, expected_id: str, owner_uid: int, policy_sha256: str) -> Dict[str, Any]:
    required = {
        "schema", "schema_version", "lease_id", "parent_lease_id", "root_lease_id", "principal",
        "agent_uid", "server_uid", "task_id", "session_id", "server_id", "policy_sha256", "issuer_uid", "issued_at",
        "not_before", "expires_at", "max_uses", "rate_limit", "approval", "actions",
    }
    if not isinstance(record, dict) or set(record) != required:
        raise CapabilityLeaseError("capability lease record has an unsupported shape")
    if record.get("schema") != CAPABILITY_LEASE_SCHEMA or type(record.get("schema_version")) is not int or record["schema_version"] != 1:
        raise CapabilityLeaseError("unsupported capability lease schema")
    lease_id = _safe_lease_id(record.get("lease_id"))
    if lease_id != expected_id:
        raise CapabilityLeaseError("capability lease ID does not match its registry filename")
    parent_id = record.get("parent_lease_id")
    if parent_id is not None:
        _safe_lease_id(parent_id)
    _safe_lease_id(record.get("root_lease_id"))
    _safe_label(record.get("principal"), "principal")
    if isinstance(record.get("agent_uid"), bool) or not isinstance(record.get("agent_uid"), int) or record["agent_uid"] <= 0:
        raise CapabilityLeaseError("capability lease agent_uid is invalid")
    if isinstance(record.get("server_uid"), bool) or not isinstance(record.get("server_uid"), int) or record["server_uid"] <= 0:
        raise CapabilityLeaseError("capability lease server_uid is invalid")
    if record["server_uid"] == record["agent_uid"]:
        raise CapabilityLeaseError("capability lease agent and server UIDs must be distinct")
    for field in ("task_id", "session_id", "server_id"):
        _safe_label(record.get(field), field)
    if record.get("policy_sha256") != policy_sha256:
        raise CapabilityLeaseError("capability lease is bound to a different trusted policy digest")
    if isinstance(record.get("issuer_uid"), bool) or record.get("issuer_uid") != owner_uid:
        raise CapabilityLeaseError("capability lease issuer UID differs from the operator store owner")
    for field in ("issued_at", "not_before", "expires_at", "max_uses"):
        value = record.get(field)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise CapabilityLeaseError("capability lease {0} is invalid".format(field))
    if not 1 <= record["max_uses"] <= MAX_USE_BUDGET:
        raise CapabilityLeaseError("capability lease max_uses exceeds its bounds")
    if not record["issued_at"] <= record["not_before"] < record["expires_at"]:
        raise CapabilityLeaseError("capability lease timestamps are inconsistent")
    if record["expires_at"] - record["issued_at"] > MAX_LEASE_TTL_SECONDS:
        raise CapabilityLeaseError("capability lease lifetime exceeds 24 hours")
    rate = _validate_rate_limit(record.get("rate_limit"), record["max_uses"])
    if rate != record["rate_limit"]:
        raise CapabilityLeaseError("capability lease rate_limit is not canonical")
    if not isinstance(record.get("approval"), str) or record.get("approval") not in {"never", "required"}:
        raise CapabilityLeaseError("capability lease approval value is invalid")
    actions = _validate_actions(record.get("actions"))
    if actions != record["actions"]:
        raise CapabilityLeaseError("capability lease actions are not canonically ordered")
    return record


def _read_lease(
    lease_id: str,
    leases_dir: Path,
    registry: Mapping[str, Any],
    owner_uid: int,
    owner_gid: int,
    policy_sha256: str,
) -> Dict[str, Any]:
    digest = registry["lease_digests"].get(lease_id)
    if digest is None:
        raise CapabilityLeaseError("capability lease is not present in the operator registry")
    path = leases_dir / (lease_id + ".json")
    record, raw = _read_json(path, MAX_LEASE_BYTES, "capability lease")
    details = path.lstat()
    if not stat.S_ISREG(details.st_mode) or stat.S_IMODE(details.st_mode) != 0o440:
        raise CapabilityLeaseError("capability lease files must be regular and read-only mode 0440")
    if details.st_uid != owner_uid or details.st_gid != owner_gid:
        raise CapabilityLeaseError("capability lease file does not share the operator store UID and GID")
    try:
        _assert_acl_free(path)
    except PolicyStoreError as exc:
        raise CapabilityLeaseError("capability lease ACL check failed") from exc
    if hashlib.sha256(raw).hexdigest() != digest:
        raise CapabilityLeaseError("capability lease content does not match the operator registry digest")
    return _validate_lease_record(record, lease_id, owner_uid, policy_sha256)


def _load_chain(
    lease_id: str,
    leases_dir: Path,
    registry: Mapping[str, Any],
    owner_uid: int,
    owner_gid: int,
    policy_sha256: str,
    now: int,
) -> List[Dict[str, Any]]:
    chain: List[Dict[str, Any]] = []
    seen = set()
    current_id: Optional[str] = lease_id
    while current_id is not None:
        if current_id in seen:
            raise CapabilityLeaseError("capability delegation chain contains a cycle")
        if len(chain) > MAX_CHAIN_DEPTH:
            raise CapabilityLeaseError("capability delegation chain exceeds eight attenuations")
        seen.add(current_id)
        if current_id in registry["revoked"]:
            raise CapabilityLeaseDenied("capability lease or an ancestor has been revoked")
        record = _read_lease(current_id, leases_dir, registry, owner_uid, owner_gid, policy_sha256)
        if now < record["not_before"]:
            raise CapabilityLeaseDenied("capability lease is not active yet")
        if now >= record["expires_at"]:
            raise CapabilityLeaseDenied("capability lease has expired")
        if chain:
            child = chain[-1]
            if child["parent_lease_id"] != current_id or not _lease_is_subset(child, record):
                raise CapabilityLeaseError("capability child lease is not a valid attenuation of its parent")
        chain.append(record)
        current_id = record["parent_lease_id"]
    chain.reverse()
    if not chain or chain[0]["parent_lease_id"] is not None or chain[0]["root_lease_id"] != chain[0]["lease_id"]:
        raise CapabilityLeaseError("capability delegation root is invalid")
    if any(record["root_lease_id"] != chain[0]["lease_id"] for record in chain):
        raise CapabilityLeaseError("capability delegation chain changes its root lease")
    return chain


def _load_operator_store(store_dir: Path, project_root: Path, policy_sha256: Optional[str] = None) -> Tuple[Dict[str, Any], Dict[str, Any], Path]:
    manifest, registry, leases_dir = _check_store_layout(store_dir, project_root)
    if os.geteuid() != manifest["owner_uid"]:
        raise CapabilityLeaseError("only the operator store owner may issue, attenuate or revoke capability leases")
    if policy_sha256 is not None and manifest["policy_sha256"] != _safe_digest(policy_sha256):
        raise CapabilityLeaseError("capability store is bound to a different trusted policy digest")
    if len(registry["lease_digests"]) != len(set(registry["lease_digests"])):
        raise CapabilityLeaseError("capability registry contains duplicate lease identifiers")
    return manifest, registry, leases_dir


def initialize_capability_store(
    store_dir: Path,
    trusted_policy_store: Path,
    trusted_policy_sha256: str,
    project_root: Path,
) -> Dict[str, Any]:
    """Create a new operator-owned capability registry bound to one trusted policy digest."""
    _require_posix()
    trusted = verify_policy_store(
        trusted_policy_store,
        expected_sha256=trusted_policy_sha256,
        project_root=project_root,
        require_owner_separation=False,
    )
    if os.geteuid() != trusted["owner_uid"]:
        raise CapabilityLeaseError("capability registry must be initialized by the trusted policy store owner")
    policy_path = Path(trusted_policy_store).resolve(strict=True)
    root = Path(project_root).resolve(strict=True)
    target = Path(os.path.abspath(os.fspath(Path(store_dir).expanduser())))
    if target == root or root in target.parents or target == policy_path or policy_path in target.parents or target in policy_path.parents:
        raise CapabilityLeaseError("capability store must be outside the project root and separate from the immutable policy store")
    if target.exists() or target.is_symlink():
        raise CapabilityLeaseError("refusing to overwrite an existing capability store")
    parent = _absolute_path_without_symlinks(target.parent)
    if not parent.is_dir():
        raise CapabilityLeaseError("capability store parent directory must already exist")
    parent_stat = parent.stat()
    if not parent_stat.st_mode & stat.S_ISGID or parent_stat.st_gid != trusted["owner_gid"]:
        raise CapabilityLeaseError("capability store parent must have setgid and the trusted operator group")
    _check_parent_dirs(target, None)
    _check_protected_parent_chain(target, trusted["owner_uid"], -1)

    owner_uid = os.geteuid()
    owner_gid = trusted["owner_gid"]
    try:
        os.mkdir(str(target), 0o2700)
    except FileExistsError as exc:
        raise CapabilityLeaseError("refusing to overwrite an existing capability store") from exc
    root_fd = -1
    leases_fd = -1
    try:
        root_fd = os.open(str(target), os.O_RDONLY)
        os.fchmod(root_fd, 0o2700)
        leases_path = target / CAPABILITY_LEASE_DIR
        os.mkdir(str(leases_path), 0o2700)
        leases_fd = os.open(str(leases_path), os.O_RDONLY)
        os.fchmod(leases_fd, 0o2700)
        now = int(time.time())
        manifest = {
            "schema": CAPABILITY_STORE_SCHEMA,
            "schema_version": 1,
            "policy_sha256": trusted["policy_sha256"],
            "owner_uid": owner_uid,
            "owner_gid": owner_gid,
            "created_at": now,
        }
        registry = {
            "schema": CAPABILITY_REGISTRY_SCHEMA,
            "schema_version": 1,
            "policy_sha256": trusted["policy_sha256"],
            "lease_digests": {},
            "revoked": [],
        }
        _write_new_readonly(target / CAPABILITY_STORE_MANIFEST, _canonical_json(manifest))
        _write_new_readonly(target / CAPABILITY_REGISTRY, _canonical_json(registry))
        lock_flags = os.O_RDWR | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            lock_flags |= os.O_NOFOLLOW
        lock_fd = os.open(str(target / ".registry.lock"), lock_flags, 0o640)
        try:
            lock_stat = os.fstat(lock_fd)
            if lock_stat.st_uid != owner_uid or lock_stat.st_gid != owner_gid:
                os.fchown(lock_fd, owner_uid, owner_gid)
            # The gateway needs only a shared read lock; only the operator owner
            # receives write access for exclusive registry mutations.
            os.fchmod(lock_fd, 0o640)
            os.fsync(lock_fd)
        finally:
            os.close(lock_fd)
        # 02750 preserves setgid; the operator group receives read/traverse, never write.
        os.fchmod(leases_fd, 0o2750)  # nosec B103
        os.fsync(leases_fd)
        os.close(leases_fd)
        leases_fd = -1
        # 02750 preserves setgid; the operator group receives read/traverse, never write.
        os.fchmod(root_fd, 0o2750)  # nosec B103
        os.fsync(root_fd)
        os.close(root_fd)
        root_fd = -1
        _fsync_directory(parent)
    except Exception:
        if leases_fd >= 0:
            os.close(leases_fd)
        if root_fd >= 0:
            os.close(root_fd)
        try:
            os.chmod(target, 0o700)
            leases_path = target / CAPABILITY_LEASE_DIR
            if leases_path.exists():
                os.chmod(leases_path, 0o700)
                for item in leases_path.iterdir():
                    item.chmod(0o600)
                    item.unlink()
                leases_path.rmdir()
            for item in target.iterdir():
                item.chmod(0o600)
                item.unlink()
            target.rmdir()
        except OSError:
            pass
        raise
    return {
        "schema": CAPABILITY_STORE_SCHEMA,
        "created": True,
        "store": str(target),
        "policy_sha256": trusted["policy_sha256"],
        "owner_uid": owner_uid,
        "owner_gid": owner_gid,
        "directory_mode": "2750",
        "file_mode": "0440",
    }


def _create_lease_file(
    store_dir: Path,
    registry: Dict[str, Any],
    leases_dir: Path,
    manifest: Mapping[str, Any],
    record: Dict[str, Any],
) -> Dict[str, Any]:
    lease_id = record["lease_id"]
    encoded = _canonical_json(record)
    if len(encoded) > MAX_LEASE_BYTES:
        raise CapabilityLeaseError("capability lease record exceeds 64 KiB")
    digest = hashlib.sha256(encoded).hexdigest()
    path = leases_dir / (lease_id + ".json")
    _write_new_readonly(path, encoded)
    registry["lease_digests"][lease_id] = digest
    try:
        _atomic_replace_readonly(store_dir, store_dir / CAPABILITY_REGISTRY, _canonical_json(registry))
    except Exception:
        # An unindexed lease is inert; remove it rather than leave misleading operator output.
        try:
            path.chmod(0o600)
            path.unlink()
        except OSError:
            pass
        raise
    return {
        "schema": CAPABILITY_LEASE_SCHEMA,
        "lease_id": lease_id,
        "lease_sha256": digest,
        "parent_lease_id": record["parent_lease_id"],
        "principal": record["principal"],
        "agent_uid": record["agent_uid"],
        "server_uid": record["server_uid"],
        "task_id": record["task_id"],
        "session_id": record["session_id"],
        "server_id": record["server_id"],
        "issued_at": record["issued_at"],
        "not_before": record["not_before"],
        "expires_at": record["expires_at"],
        "max_uses": record["max_uses"],
        "rate_limit": record["rate_limit"],
        "action_count": len(record["actions"]),
        "approval": record["approval"],
        "next_step": "Keep the lease ID in the protected launcher; do not disclose the capability handle to the agent.",
    }


def issue_capability_lease(store_dir: Path, project_root: Path, spec: Mapping[str, Any]) -> Dict[str, Any]:
    """Issue a new root lease. Only the operator-owned registry identity can issue."""
    manifest, registry, leases_dir = _load_operator_store(store_dir, project_root)
    clean = _validate_spec(spec)
    if manifest["owner_uid"] in {clean["agent_uid"], clean["server_uid"]}:
        raise CapabilityLeaseError("agent and upstream server UIDs must differ from the operator store owner")
    lock_fd = _store_lock(Path(store_dir))
    try:
        manifest, registry, leases_dir = _load_operator_store(store_dir, project_root)
        if len(registry["lease_digests"]) >= MAX_LEASES:
            raise CapabilityLeaseError("capability registry reached its 4096-lease bound")
        now = int(time.time())
        if clean["not_before_seconds"] and clean["not_before_seconds"] >= clean["ttl_seconds"]:
            raise CapabilityLeaseError("not-before time must occur before lease expiry")
        lease_id = secrets.token_hex(16)
        record = {
            "schema": CAPABILITY_LEASE_SCHEMA,
            "schema_version": 1,
            "lease_id": lease_id,
            "parent_lease_id": None,
            "root_lease_id": lease_id,
            "principal": clean["principal"],
            "agent_uid": clean["agent_uid"],
            "server_uid": clean["server_uid"],
            "task_id": clean["task_id"],
            "session_id": clean["session_id"],
            "server_id": clean["server_id"],
            "policy_sha256": manifest["policy_sha256"],
            "issuer_uid": manifest["owner_uid"],
            "issued_at": now,
            "not_before": now + clean["not_before_seconds"],
            "expires_at": now + clean["ttl_seconds"],
            "max_uses": clean["max_uses"],
            "rate_limit": clean["rate_limit"],
            "approval": clean["approval"],
            "actions": clean["actions"],
        }
        _validate_lease_record(record, lease_id, manifest["owner_uid"], manifest["policy_sha256"])
        return _create_lease_file(Path(store_dir), registry, leases_dir, manifest, record)
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)


def attenuate_capability_lease(
    store_dir: Path,
    project_root: Path,
    parent_lease_id: str,
    child_spec: Mapping[str, Any],
) -> Dict[str, Any]:
    """Issue a child lease only when every dimension is provably no broader than its parent."""
    parent_id = _safe_lease_id(parent_lease_id)
    manifest, registry, leases_dir = _load_operator_store(store_dir, project_root)
    clean = _validate_spec(child_spec)
    if manifest["owner_uid"] in {clean["agent_uid"], clean["server_uid"]}:
        raise CapabilityLeaseError("agent and upstream server UIDs must differ from the operator store owner")
    lock_fd = _store_lock(Path(store_dir))
    try:
        manifest, registry, leases_dir = _load_operator_store(store_dir, project_root)
        now = int(time.time())
        chain = _load_chain(parent_id, leases_dir, registry, manifest["owner_uid"], manifest["owner_gid"], manifest["policy_sha256"], now)
        parent = chain[-1]
        lease_id = secrets.token_hex(16)
        record = {
            "schema": CAPABILITY_LEASE_SCHEMA,
            "schema_version": 1,
            "lease_id": lease_id,
            "parent_lease_id": parent_id,
            "root_lease_id": parent["root_lease_id"],
            "principal": clean["principal"],
            "agent_uid": clean["agent_uid"],
            "server_uid": clean["server_uid"],
            "task_id": clean["task_id"],
            "session_id": clean["session_id"],
            "server_id": clean["server_id"],
            "policy_sha256": manifest["policy_sha256"],
            "issuer_uid": manifest["owner_uid"],
            "issued_at": now,
            "not_before": max(now, parent["not_before"]) + clean["not_before_seconds"],
            "expires_at": now + clean["ttl_seconds"],
            "max_uses": clean["max_uses"],
            "rate_limit": clean["rate_limit"],
            "approval": clean["approval"],
            "actions": clean["actions"],
        }
        _validate_lease_record(record, lease_id, manifest["owner_uid"], manifest["policy_sha256"])
        if not _lease_is_subset(record, parent):
            raise CapabilityLeaseError("child lease would broaden or change its parent authority")
        if len(registry["lease_digests"]) >= MAX_LEASES:
            raise CapabilityLeaseError("capability registry reached its 4096-lease bound")
        return _create_lease_file(Path(store_dir), registry, leases_dir, manifest, record)
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)


def revoke_capability_lease(store_dir: Path, project_root: Path, lease_id: str) -> Dict[str, Any]:
    """Revoke one lease; descendants fail because their full parent chain is checked."""
    target_id = _safe_lease_id(lease_id)
    manifest, _, _ = _load_operator_store(store_dir, project_root)
    lock_fd = _store_lock(Path(store_dir))
    try:
        manifest, registry, leases_dir = _load_operator_store(store_dir, project_root)
        if target_id not in registry["lease_digests"]:
            raise CapabilityLeaseError("cannot revoke an unknown capability lease")
        _read_lease(
            target_id,
            leases_dir,
            registry,
            manifest["owner_uid"],
            manifest["owner_gid"],
            manifest["policy_sha256"],
        )
        if target_id not in registry["revoked"]:
            registry["revoked"].append(target_id)
            registry["revoked"].sort()
            _atomic_replace_readonly(Path(store_dir), Path(store_dir) / CAPABILITY_REGISTRY, _canonical_json(registry))
        return {"schema": CAPABILITY_REGISTRY_SCHEMA, "revoked": True, "lease_id": target_id, "descendants_also_invalid": True}
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)


def _load_chain_by_id(
    store_dir: Path,
    project_root: Path,
    lease_id: str,
    now: int,
    expected_policy_sha256: Optional[str] = None,
    runtime_uid: Optional[int] = None,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]], Dict[str, Any], Path]:
    manifest, registry, leases_dir = _check_store_layout(Path(store_dir), Path(project_root), runtime_uid)
    if expected_policy_sha256 is not None and manifest["policy_sha256"] != _safe_digest(expected_policy_sha256):
        raise CapabilityLeaseError("capability store policy digest does not match the active trusted policy")
    if len(registry["lease_digests"]) > MAX_LEASES:
        raise CapabilityLeaseError("capability registry exceeded its size bound")
    chain = _load_chain(lease_id, leases_dir, registry, manifest["owner_uid"], manifest["owner_gid"], manifest["policy_sha256"], now)
    return manifest, chain, registry, leases_dir


def verify_capability_lease(
    store_dir: Path,
    project_root: Path,
    lease_id: str,
    policy_sha256: str,
    principal: Optional[str] = None,
    task_id: Optional[str] = None,
    session_id: Optional[str] = None,
    server_id: Optional[str] = None,
    agent_uid: Optional[int] = None,
    server_uid: Optional[int] = None,
    now: Optional[int] = None,
) -> Dict[str, Any]:
    """Verify the complete parent chain and optional invocation bindings."""
    current = int(time.time()) if now is None else now
    if isinstance(current, bool) or not isinstance(current, int) or current < 0:
        raise CapabilityLeaseError("capability verification time must be a non-negative integer epoch timestamp")
    manifest, chain, registry, _ = _load_chain_by_id(
        store_dir, project_root, _safe_lease_id(lease_id), current, expected_policy_sha256=policy_sha256
    )
    leaf = chain[-1]
    for field, expected in (("principal", principal), ("task_id", task_id), ("session_id", session_id), ("server_id", server_id), ("agent_uid", agent_uid), ("server_uid", server_uid)):
        if expected is not None and leaf[field] != expected:
            raise CapabilityLeaseDenied("capability lease {0} binding does not match the trusted launcher".format(field))
    return {
        "schema": CAPABILITY_LEASE_SCHEMA,
        "valid": True,
        "lease_id": leaf["lease_id"],
        "parent_chain": [item["lease_id"] for item in chain],
        "principal": leaf["principal"],
        "agent_uid": leaf["agent_uid"],
        "server_uid": leaf["server_uid"],
        "task_id": leaf["task_id"],
        "session_id": leaf["session_id"],
        "server_id": leaf["server_id"],
        "policy_sha256": leaf["policy_sha256"],
        "issued_at": leaf["issued_at"],
        "not_before": leaf["not_before"],
        "expires_at": leaf["expires_at"],
        "max_uses": leaf["max_uses"],
        "rate_limit": leaf["rate_limit"],
        "action_count": len(leaf["actions"]),
        "approval": leaf["approval"],
        "owner_uid": manifest["owner_uid"],
        "owner_gid": manifest["owner_gid"],
    }


def _validate_runtime_state_dir(
    state_dir: Path,
    project_root: Path,
    capability_store: Path,
    trusted_policy_store: Path,
    agent_uid: int,
    server_uid: int,
    operator_uid: int,
) -> Path:
    _require_posix()
    state_path = _absolute_path_without_symlinks(Path(state_dir))
    try:
        details = state_path.lstat()
    except OSError as exc:
        raise CapabilityLeaseError("capability runtime state directory must already exist") from exc
    if not stat.S_ISDIR(details.st_mode) or stat.S_IMODE(details.st_mode) != 0o700:
        raise CapabilityLeaseError("capability runtime state directory must be a real mode-0700 directory")
    if details.st_uid != os.geteuid():
        raise CapabilityLeaseError("capability runtime state directory must be owned by the gateway runtime UID")
    try:
        _assert_acl_free(state_path)
    except PolicyStoreError as exc:
        raise CapabilityLeaseError("capability runtime state ACL check failed") from exc
    root = Path(project_root).resolve(strict=True)
    excluded = [Path(capability_store).resolve(strict=True), Path(trusted_policy_store).resolve(strict=True)]
    if state_path == root or root in state_path.parents or state_path in root.parents or any(
        state_path == item or item in state_path.parents or state_path in item.parents for item in excluded
    ):
        raise CapabilityLeaseError("capability runtime state must be separate from the project and operator stores")
    _check_parent_dirs(state_path, agent_uid)
    current = state_path.parent
    while True:
        details = current.lstat()
        if details.st_uid not in {0, os.geteuid(), operator_uid}:
            raise CapabilityLeaseError("runtime state ancestors must be owned by root, gateway runtime or policy operator")
        if current == current.parent:
            break
        current = current.parent
    return state_path


def load_capability_lease_context(
    store_dir: Path,
    lease_id: str,
    project_root: Path,
    state_dir: Path,
    trusted_policy_store: Path,
    policy_sha256: str,
    principal: str,
    task_id: str,
    session_id: str,
    server_id: str,
    agent_uid: int,
    server_uid: int,
    approval_store: Optional[Path] = None,
    approval_timeout_seconds: int = 120,
) -> CapabilityLeaseContext:
    """Validate operator lease and launcher bindings before an upstream process is started."""
    _require_posix()
    runtime_uid = os.geteuid()
    if runtime_uid == 0:
        raise CapabilityLeaseError("strict capability mode refuses a root gateway runtime")
    if isinstance(agent_uid, bool) or not isinstance(agent_uid, int) or agent_uid <= 0 or agent_uid == runtime_uid:
        raise CapabilityLeaseError("--agent-uid must identify a non-root identity different from the gateway runtime")
    if isinstance(server_uid, bool) or not isinstance(server_uid, int) or server_uid <= 0 or server_uid == runtime_uid:
        raise CapabilityLeaseError("--server-uid must identify a non-root identity different from the gateway runtime")
    if len({runtime_uid, agent_uid, server_uid}) != 3:
        raise CapabilityLeaseError("gateway, agent and upstream server must use three distinct OS identities")
    _safe_label(principal, "principal")
    _safe_label(task_id, "task_id")
    _safe_label(session_id, "session_id")
    _safe_label(server_id, "server_id")
    if (
        isinstance(approval_timeout_seconds, bool) or not isinstance(approval_timeout_seconds, int)
        or not 1 <= approval_timeout_seconds <= 600
    ):
        raise CapabilityLeaseError("approval timeout must be between 1 and 600 seconds")
    digest = _safe_digest(policy_sha256)
    trusted = verify_policy_store(
        trusted_policy_store,
        expected_sha256=digest,
        project_root=project_root,
        require_owner_separation=True,
    )
    manifest, _, _, _ = _load_chain_by_id(
        store_dir, project_root, _safe_lease_id(lease_id), int(time.time()),
        expected_policy_sha256=digest, runtime_uid=runtime_uid,
    )
    if manifest["owner_uid"] != trusted["owner_uid"] or manifest["owner_gid"] != trusted["owner_gid"]:
        raise CapabilityLeaseError("capability store must share the trusted policy operator UID and GID")
    if agent_uid == manifest["owner_uid"] or server_uid == manifest["owner_uid"]:
        raise CapabilityLeaseError("agent and upstream server UIDs must differ from the operator store owner")
    for label, untrusted_uid in (("agent", agent_uid), ("server", server_uid)):
        _check_protected_parent_chain(Path(store_dir), manifest["owner_uid"], untrusted_uid)
        _check_protected_parent_chain(Path(trusted_policy_store), trusted["owner_uid"], untrusted_uid)
        _assert_untrusted_uid_excluded_from_operator_groups(
            untrusted_uid, (trusted["owner_gid"], manifest["owner_gid"]), label
        )
    verified = verify_capability_lease(
        store_dir, project_root, lease_id, digest,
        principal=principal, task_id=task_id, session_id=session_id, server_id=server_id,
        agent_uid=agent_uid,
        server_uid=server_uid,
    )
    if not verified["valid"]:
        raise CapabilityLeaseError("capability lease verification failed")
    state_path = _validate_runtime_state_dir(
        state_dir, project_root, store_dir, trusted_policy_store,
        agent_uid, server_uid, trusted["owner_uid"],
    )
    approval_context: Optional[ApprovalStoreContext] = None
    if approval_store is not None:
        try:
            approval_context = load_approval_store_context(
                approval_store, project_root, store_dir, digest,
                trusted["owner_uid"], trusted["owner_gid"], runtime_uid, state_path,
            )
        except ApprovalError as exc:
            raise CapabilityLeaseError("strict approval store validation failed: {0}".format(exc)) from exc
    if verified.get("approval") == "required" and approval_context is None:
        raise CapabilityLeaseError("capability lease requires --approval-store; refusing startup without an independent operator approval provider")
    # Prove the gateway can acquire the shared side of the operator revocation lock
    # before the MCP upstream process is spawned.
    startup_lock = _shared_registry_lock(Path(store_dir))
    release_capability_registry_lock(startup_lock)
    return CapabilityLeaseContext(
        store_dir=Path(store_dir).resolve(strict=True),
        state_dir=state_path,
        project_root=Path(project_root).resolve(strict=True),
        trusted_policy_store=Path(trusted_policy_store).resolve(strict=True),
        lease_id=_safe_lease_id(lease_id),
        policy_sha256=digest,
        principal=principal,
        task_id=task_id,
        session_id=session_id,
        server_id=server_id,
        agent_uid=agent_uid,
        server_uid=server_uid,
        gateway_uid=runtime_uid,
        owner_uid=manifest["owner_uid"],
        owner_gid=manifest["owner_gid"],
        approval_store_context=approval_context,
        approval_timeout_seconds=approval_timeout_seconds,
    )


def _open_private_lock(state_dir: Path, name: str) -> int:
    path = state_dir / name
    flags = os.O_RDWR | os.O_CREAT
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(str(path), flags, 0o600)
    details = os.fstat(descriptor)
    if details.st_uid != os.geteuid() or details.st_gid != os.getegid():
        os.fchown(descriptor, os.geteuid(), os.getegid())
        details = os.fstat(descriptor)
    if not stat.S_ISREG(details.st_mode) or details.st_uid != os.geteuid() or stat.S_IMODE(details.st_mode) != 0o600:
        os.close(descriptor)
        raise CapabilityLeaseError("runtime capability lock file is not private and runtime-owned")
    fcntl.flock(descriptor, fcntl.LOCK_EX)
    return descriptor


def _load_state_file(path: Path, lease_id: str) -> Dict[str, Any]:
    try:
        details = path.lstat()
    except FileNotFoundError:
        return {"schema": CAPABILITY_USAGE_SCHEMA, "lease_id": lease_id, "uses": 0, "timestamps": []}
    if not stat.S_ISREG(details.st_mode) or details.st_uid != os.geteuid() or stat.S_IMODE(details.st_mode) != 0o600:
        raise CapabilityLeaseError("capability usage state is not a private runtime-owned regular file")
    document, _ = _read_json(path, 256_000, "capability usage state")
    if set(document) != {"schema", "lease_id", "uses", "timestamps"} or document.get("schema") != CAPABILITY_USAGE_SCHEMA or document.get("lease_id") != lease_id:
        raise CapabilityLeaseError("capability usage state schema or lease binding is invalid")
    uses = document.get("uses")
    timestamps = document.get("timestamps")
    if isinstance(uses, bool) or not isinstance(uses, int) or not 0 <= uses <= MAX_USE_BUDGET:
        raise CapabilityLeaseError("capability use counter is invalid")
    if not isinstance(timestamps, list) or len(timestamps) > MAX_USE_BUDGET or any(
        isinstance(item, bool) or not isinstance(item, int) or item < 0 for item in timestamps
    ):
        raise CapabilityLeaseError("capability rate history is invalid")
    return document


def _atomic_write_state(state_dir: Path, lease_id: str, state: Mapping[str, Any]) -> None:
    path = state_dir / (lease_id + ".json")
    temporary = state_dir / (".usage-{0}.tmp".format(secrets.token_hex(12)))
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(str(temporary), flags, 0o600)
    try:
        encoded = _canonical_json(state)
        view = memoryview(encoded)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise CapabilityLeaseError("could not persist capability use budget")
            view = view[written:]
        if os.fstat(descriptor).st_uid != os.geteuid() or os.fstat(descriptor).st_gid != os.getegid():
            os.fchown(descriptor, os.geteuid(), os.getegid())
        os.fchmod(descriptor, 0o600)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    try:
        os.replace(str(temporary), str(path))
        _fsync_directory(state_dir)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _reserve_uses(context: CapabilityLeaseContext, chain: Sequence[Mapping[str, Any]], now: int) -> None:
    clock_lock = _open_private_lock(context.state_dir, ".clock.lock")
    lease_locks: List[int] = []
    try:
        for lease_id in sorted(item["lease_id"] for item in chain):
            lease_locks.append(_open_private_lock(context.state_dir, ".{0}.lock".format(lease_id)))
        clock_path = context.state_dir / "clock.json"
        if clock_path.exists() or clock_path.is_symlink():
            clock, _ = _read_json(clock_path, 4096, "capability runtime clock")
            details = clock_path.lstat()
            if not stat.S_ISREG(details.st_mode) or details.st_uid != os.geteuid() or stat.S_IMODE(details.st_mode) != 0o600:
                raise CapabilityLeaseError("capability runtime clock is not private and runtime-owned")
            if set(clock) != {"schema", "last_seen"} or clock.get("schema") != CAPABILITY_CLOCK_SCHEMA:
                raise CapabilityLeaseError("capability runtime clock state is invalid")
            last_seen = clock.get("last_seen")
            if isinstance(last_seen, bool) or not isinstance(last_seen, int) or last_seen < 0:
                raise CapabilityLeaseError("capability runtime clock timestamp is invalid")
        else:
            last_seen = None
        if last_seen is not None and now < last_seen:
            raise CapabilityLeaseDenied("gateway wall clock moved backwards; capability use is denied")

        states: Dict[str, Dict[str, Any]] = {}
        for lease in chain:
            lease_id = lease["lease_id"]
            state = _load_state_file(context.state_dir / (lease_id + ".json"), lease_id)
            rate = lease["rate_limit"]
            timestamps = state["timestamps"]
            if rate is not None:
                timestamps = [item for item in timestamps if item > now - rate["window_seconds"]]
                if len(timestamps) >= rate["max_calls"]:
                    raise CapabilityLeaseDenied("capability sliding-window rate limit is exhausted")
            if state["uses"] >= lease["max_uses"]:
                raise CapabilityLeaseDenied("capability maximum-use budget is exhausted")
            states[lease_id] = {
                "schema": CAPABILITY_USAGE_SCHEMA,
                "lease_id": lease_id,
                "uses": state["uses"] + 1,
                "timestamps": timestamps + ([now] if rate is not None else []),
            }
        # A crash during these per-file atomic replacements can only over-consume
        # a parent/child budget; it cannot grant an extra invocation.
        for lease_id in sorted(states):
            _atomic_write_state(context.state_dir, lease_id, states[lease_id])
        clock_temp = context.state_dir / ".clock-state-{0}.tmp".format(secrets.token_hex(8))
        _write_state_clock(context.state_dir, clock_temp, now)
    finally:
        for descriptor in reversed(lease_locks):
            fcntl.flock(descriptor, fcntl.LOCK_UN)
            os.close(descriptor)
        fcntl.flock(clock_lock, fcntl.LOCK_UN)
        os.close(clock_lock)


def _write_state_clock(state_dir: Path, temporary: Path, now: int) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(str(temporary), flags, 0o600)
    try:
        encoded = _canonical_json({"schema": CAPABILITY_CLOCK_SCHEMA, "last_seen": now})
        view = memoryview(encoded)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise CapabilityLeaseError("could not persist capability runtime clock")
            view = view[written:]
        if os.fstat(descriptor).st_uid != os.geteuid() or os.fstat(descriptor).st_gid != os.getegid():
            os.fchown(descriptor, os.geteuid(), os.getegid())
        os.fchmod(descriptor, 0o600)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    target = state_dir / "clock.json"
    try:
        os.replace(str(temporary), str(target))
        _fsync_directory(state_dir)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _approval_invocation_record(
    context: CapabilityLeaseContext,
    leaf: Mapping[str, Any],
    registry: Mapping[str, Any],
    method: str,
    target: str,
    arguments: Mapping[str, Any],
    request_context: Optional[Mapping[str, Any]] = None,
    approval_provider_id: Optional[str] = None,
    transport: str = "mcp-stdio",
) -> Dict[str, Any]:
    """Build an exact invocation envelope, including transport and all semantic MCP params."""
    mcp_context = {} if request_context is None else dict(request_context)
    try:
        context_bytes = _canonical_json(mcp_context)
    except (TypeError, ValueError, OverflowError) as exc:
        raise CapabilityLeaseDenied("MCP request context cannot be safely bound to approval") from exc
    if len(context_bytes) > MAX_APPROVAL_CONTEXT_BYTES:
        raise CapabilityLeaseDenied("MCP request context exceeds the 1 MiB approval binding bound")
    if not isinstance(transport, str) or transport not in {"mcp-stdio", "mcp-streamable-http"}:
        raise CapabilityLeaseDenied("capability invocation transport is unsupported")
    if not isinstance(approval_provider_id, str) or _LABEL_RE.fullmatch(approval_provider_id) is None:
        raise CapabilityLeaseDenied(
            "capability invocation requires an operator approval store or an independent provider with a stable provider_id"
        )
    context_keys = sorted(mcp_context)
    if not all(isinstance(key, str) and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._:/@+-]{0,127}", key) for key in context_keys):
        raise CapabilityLeaseDenied("MCP request context contains an invalid parameter key")
    return {
        "lease_id": leaf["lease_id"],
        "lease_sha256": registry["lease_digests"][leaf["lease_id"]],
        "policy_sha256": context.policy_sha256,
        "principal": context.principal,
        "operator_uid": context.owner_uid,
        "gateway_uid": context.gateway_uid,
        "agent_uid": context.agent_uid,
        "server_uid": context.server_uid,
        "task_id": context.task_id,
        "session_id": context.session_id,
        "server_id": context.server_id,
        "transport": transport,
        "approval_provider_id": approval_provider_id,
        "method": method,
        "target": target,
        "arguments": dict(arguments),
        "lease_expires_at": leaf["expires_at"],
        "mcp_context_sha256": hashlib.sha256(context_bytes).hexdigest(),
        "mcp_context_keys": context_keys,
    }


def _invocation_digest(invocation: Mapping[str, Any]) -> str:
    encoded = (
        json.dumps(invocation, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False) + "\n"
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _consume_approval_grant(
    context: CapabilityLeaseContext,
    grant: ApprovalGrant,
    now: int,
) -> None:
    """Atomically consume one approval challenge in gateway-owned runtime state."""
    request_id = grant.request_id
    if re.fullmatch(r"[0-9a-f]{32}", request_id) is None:
        raise CapabilityLeaseDenied("operator approval request ID is invalid")
    if now >= grant.expires_at:
        raise CapabilityLeaseDenied("operator approval challenge expired before forwarding")
    path = context.state_dir / (".approval-{0}.json".format(request_id))
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    record = {
        "schema": "fvk.approval-consumption.v1",
        "request_id": request_id,
        "request_sha256": grant.request_sha256,
        "invocation_sha256": grant.invocation_sha256,
        "nonce": grant.nonce,
        "approver_uid": grant.approver_uid,
        "decided_at": grant.decided_at,
        "expires_at": grant.expires_at,
        "consumed_at": now,
    }
    encoded = _canonical_json(record)
    descriptor = -1
    try:
        descriptor = os.open(str(path), flags, 0o600)
        details = os.fstat(descriptor)
        if not stat.S_ISREG(details.st_mode):
            raise CapabilityLeaseDenied("approval consumption marker has an invalid file type")
        if details.st_uid != os.geteuid() or details.st_gid != os.getegid():
            os.fchown(descriptor, os.geteuid(), os.getegid())
            details = os.fstat(descriptor)
        if details.st_uid != os.geteuid() or details.st_gid != os.getegid():
            raise CapabilityLeaseDenied("approval consumption marker has an invalid runtime owner/group")
        os.fchmod(descriptor, 0o600)
        view = memoryview(encoded)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise CapabilityLeaseDenied("could not persist approval consumption marker")
            view = view[written:]
        os.fsync(descriptor)
    except FileExistsError as exc:
        raise CapabilityLeaseDenied("operator approval challenge has already been consumed") from exc
    except OSError as exc:
        raise CapabilityLeaseDenied("could not safely consume operator approval challenge") from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    try:
        _fsync_directory(context.state_dir)
    except OSError as exc:
        raise CapabilityLeaseDenied("could not durably persist approval consumption") from exc


def _authorize_capability_invocation_locked(
    context: CapabilityLeaseContext,
    method: str,
    target: str,
    arguments: Mapping[str, Any],
    now: Optional[int] = None,
    approval_grant: Optional[ApprovalGrant] = None,
    request_context: Optional[Mapping[str, Any]] = None,
    approval_provider_id: Optional[str] = None,
    transport: str = "mcp-stdio",
    pre_reservation_check: Optional[Callable[[], None]] = None,
) -> Dict[str, Any]:
    """Re-check the lease and run transport guards before consuming capability budget."""
    current = int(time.time()) if now is None else now
    if isinstance(current, bool) or not isinstance(current, int) or current < 0:
        raise CapabilityLeaseError("capability authorization time must be a non-negative integer epoch timestamp")
    manifest, chain, registry, leases_dir = _load_chain_by_id(
        context.store_dir,
        context.project_root,
        context.lease_id,
        current,
        expected_policy_sha256=context.policy_sha256,
        runtime_uid=os.geteuid(),
    )
    if os.geteuid() != context.gateway_uid or len({context.gateway_uid, context.owner_uid, context.agent_uid, context.server_uid}) != 4:
        raise CapabilityLeaseDenied("operator, gateway, agent and server must remain four separate OS identities")
    if manifest["owner_uid"] != context.owner_uid or manifest["owner_gid"] != context.owner_gid:
        raise CapabilityLeaseDenied("capability store owner changed after startup")
    try:
        trusted = verify_policy_store(
            context.trusted_policy_store,
            expected_sha256=context.policy_sha256,
            project_root=context.project_root,
            require_owner_separation=True,
        )
        for label, untrusted_uid in (("agent", context.agent_uid), ("server", context.server_uid)):
            _assert_untrusted_uid_excluded_from_operator_groups(
                untrusted_uid, (trusted["owner_gid"], manifest["owner_gid"]), label
            )
            _check_protected_parent_chain(context.store_dir, manifest["owner_uid"], untrusted_uid)
            _check_protected_parent_chain(context.trusted_policy_store, trusted["owner_uid"], untrusted_uid)
    except (CapabilityLeaseError, PolicyStoreError, OSError) as exc:
        raise CapabilityLeaseDenied("trusted policy or agent OS-group boundary changed after startup") from exc
    if trusted["owner_uid"] != context.owner_uid or trusted["owner_gid"] != context.owner_gid:
        raise CapabilityLeaseDenied("trusted policy owner changed after capability startup")
    leaf = chain[-1]
    bindings = {
        "principal": context.principal,
        "agent_uid": context.agent_uid,
        "server_uid": context.server_uid,
        "task_id": context.task_id,
        "session_id": context.session_id,
        "server_id": context.server_id,
    }
    if any(leaf[key] != value for key, value in bindings.items()):
        raise CapabilityLeaseDenied("capability lease launcher binding changed")
    action = next((item for item in leaf["actions"] if item["method"] == method and item["target"] == target), None)
    if action is None:
        raise CapabilityLeaseDenied("capability lease does not grant this exact MCP action")
    if not _arguments_match(arguments, action["constraints"]):
        raise CapabilityLeaseDenied("MCP arguments do not satisfy the capability lease constraints")

    approval_required = leaf["approval"] == "required"
    invocation: Optional[Dict[str, Any]] = None
    if approval_required:
        invocation = _approval_invocation_record(
            context, leaf, registry, method, target, arguments,
            request_context=request_context, approval_provider_id=approval_provider_id,
            transport=transport,
        )
        expected_digest = _invocation_digest(invocation)
        if approval_grant is None:
            return {
                "allowed": False,
                "approval_required": True,
                "approval_invocation": invocation,
                "approval_invocation_sha256": expected_digest,
                "lease_id": leaf["lease_id"],
                "parent_chain": [item["lease_id"] for item in chain],
            }
        if (
            not isinstance(approval_grant, ApprovalGrant)
            or not isinstance(approval_grant.request_id, str)
            or re.fullmatch(r"[0-9a-f]{32}", approval_grant.request_id) is None
            or not isinstance(approval_grant.request_sha256, str)
            or re.fullmatch(r"[0-9a-f]{64}", approval_grant.request_sha256) is None
            or not isinstance(approval_grant.nonce, str)
            or re.fullmatch(r"[0-9a-f]{64}", approval_grant.nonce) is None
            or approval_grant.invocation_sha256 != expected_digest
            or isinstance(approval_grant.approver_uid, bool)
            or not isinstance(approval_grant.approver_uid, int)
            or approval_grant.approver_uid != context.owner_uid
            or isinstance(approval_grant.decided_at, bool)
            or not isinstance(approval_grant.decided_at, int)
            or approval_grant.decided_at < 0
            or approval_grant.decided_at > current
            or isinstance(approval_grant.expires_at, bool)
            or not isinstance(approval_grant.expires_at, int)
            or approval_grant.expires_at <= max(current, int(time.time()))
            or approval_grant.decided_at >= approval_grant.expires_at
            or approval_grant.expires_at - approval_grant.decided_at > MAX_APPROVAL_CHALLENGE_TTL_SECONDS
            or approval_grant.expires_at > leaf["expires_at"]
            or approval_grant.decided_at >= leaf["expires_at"]
        ):
            raise CapabilityLeaseDenied("operator approval grant does not match this live invocation")
    elif approval_grant is not None:
        raise CapabilityLeaseDenied("unexpected approval grant supplied for an invocation that does not require approval")

    # The request ID is a one-time challenge. Consume it atomically in gateway
    # state before transport guards and budget reservation; a provider cannot
    # replay an already accepted operator decision after a later guard failure.
    if approval_required and approval_grant is not None:
        _consume_approval_grant(context, approval_grant, current)
    if pre_reservation_check is not None:
        pre_reservation_check()
    # The use budget is reserved only after all policy/lease checks and, where
    # required, after the independent operator approval has been verified.
    _reserve_uses(context, chain, current)
    return {
        "allowed": True,
        "approval_required": approval_required,
        "lease_id": leaf["lease_id"],
        "lease_sha256": registry["lease_digests"][leaf["lease_id"]],
        "lease_expires_at": leaf["expires_at"],
        "parent_chain": [item["lease_id"] for item in chain],
        "parent_chain_digests": [registry["lease_digests"][item["lease_id"]] for item in chain[:-1]],
        "approval": leaf["approval"],
        "approval_provider_id": approval_provider_id if approval_required else None,
        "approval_id": approval_grant.request_id if approval_required and approval_grant is not None else None,
        "approver_uid": approval_grant.approver_uid if approval_required and approval_grant is not None else None,
        "approved_at": approval_grant.decided_at if approval_required and approval_grant is not None else None,
    }


def authorize_capability_invocation(
    context: CapabilityLeaseContext,
    method: str,
    target: str,
    arguments: Mapping[str, Any],
    now: Optional[int] = None,
    hold_registry_lock: bool = False,
    approval_provider: Optional[Any] = None,
    request_context: Optional[Mapping[str, Any]] = None,
    transport: str = "mcp-stdio",
    pre_reservation_check: Optional[Callable[[], None]] = None,
) -> Dict[str, Any]:
    """Authorize/reserve use; hold the registry lock only after any human wait.

    For `approval=required`, the first shared-lock phase validates the invocation
    but does not reserve budgets. The lock is released while the operator acts.
    After an approved, invocation-bound grant arrives, the gateway reacquires the
    lock and revalidates the entire lease chain before reserving budgets. Thus a
    revoke during the human wait takes effect and no denied/expired request burns
    a use. A successful descriptor may be held until the upstream pipe write.
    """
    if not isinstance(hold_registry_lock, bool):
        raise CapabilityLeaseError("hold_registry_lock must be a boolean")
    if not isinstance(transport, str) or transport not in {"mcp-stdio", "mcp-streamable-http"}:
        raise CapabilityLeaseError("capability invocation transport is unsupported")
    if pre_reservation_check is not None and not callable(pre_reservation_check):
        raise CapabilityLeaseError("pre_reservation_check must be callable")
    provider = approval_provider
    if provider is None and context.approval_store_context is not None:
        provider = FileApprovalProvider(
            context.approval_store_context, context.approval_timeout_seconds
        )
    provider_id = getattr(provider, "provider_id", None) if provider is not None else None
    if provider_id is not None and (
        not isinstance(provider_id, str) or _LABEL_RE.fullmatch(provider_id) is None
    ):
        raise CapabilityLeaseDenied("configured approval provider has an invalid stable provider_id")
    descriptor: Optional[int] = _shared_registry_lock(context.store_dir)
    try:
        report = _authorize_capability_invocation_locked(
            context, method, target, arguments, now,
            request_context=request_context, approval_provider_id=provider_id,
            transport=transport, pre_reservation_check=pre_reservation_check,
        )
        if report.get("approval_required"):
            if descriptor is None:
                raise CapabilityLeaseDenied("capability registry lock was not acquired")
            release_capability_registry_lock(descriptor)
            descriptor = None
            if provider is None:
                raise CapabilityLeaseDenied("capability invocation requires an independent approval provider; request denied")
            try:
                grant = provider.request_approval(report["approval_invocation"])
                if getattr(provider, "provider_id", None) != provider_id:
                    raise CapabilityLeaseDenied("approval provider identity changed while the request was pending")
            except ApprovalError as exc:
                raise CapabilityLeaseDenied(str(exc)) from exc
            except (OSError, ValueError, TypeError) as exc:
                raise CapabilityLeaseDenied("operator approval provider failed closed") from exc
            descriptor = _shared_registry_lock(context.store_dir)
            report = _authorize_capability_invocation_locked(
                context, method, target, arguments, now,
                approval_grant=grant, request_context=request_context,
                approval_provider_id=provider_id,
                transport=transport, pre_reservation_check=pre_reservation_check,
            )
            if not report.get("allowed"):
                raise CapabilityLeaseDenied("operator approval did not authorize this capability invocation")
        if descriptor is None:
            raise CapabilityLeaseDenied("capability registry lock was not acquired")
        if hold_registry_lock:
            report["_registry_lock_fd"] = descriptor
            return report
        release_capability_registry_lock(descriptor)
        descriptor = None
        return report
    except Exception:
        if descriptor is not None:
            release_capability_registry_lock(descriptor)
        raise
