"""Operator-controlled, immutable policy bundles for strict agent deployments.

The manifest is an integrity index, not an independent signing authority. Production
startup must receive the policy SHA-256 through a separately controlled launcher.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat

# Invoked only with a fixed platform binary and argv; no shell or user command is executed.
import subprocess  # nosec B404
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from fvk.config import FVKConfigError, load_config_text

POLICY_STORE_SCHEMA = "fvk.policy-trust-manifest.v1"
POLICY_STORE_FILENAME = ".fvk.toml"
POLICY_STORE_MANIFEST = "manifest.json"
MAX_TRUSTED_POLICY_BYTES = 1_000_000


class PolicyStoreError(ValueError):
    """Raised when a trusted policy bundle is malformed or its trust boundary fails."""


def _assert_acl_free(path: Path) -> None:
    """Reject extended ACLs until they can be independently evaluated on the host OS."""
    if sys.platform.startswith("linux"):
        getxattr = getattr(os, "getxattr", None)
        if getxattr is None:
            raise PolicyStoreError("cannot verify POSIX ACLs on this Linux runtime")
        names = ["system.posix_acl_access"]
        if path.is_dir():
            names.append("system.posix_acl_default")
        for name in names:
            try:
                value = getxattr(str(path), name, follow_symlinks=False)
            except OSError as exc:
                # ENODATA/ENOATTR means no ACL exists; inability to inspect is not evidence of safety.
                if exc.errno in {getattr(os, "ENODATA", 61), getattr(os, "ENOATTR", 93)}:
                    continue
                if exc.errno in {61, 93}:
                    continue
                raise PolicyStoreError("could not verify policy store ACL metadata") from exc
            if value:
                raise PolicyStoreError("trusted policy paths with extended POSIX ACLs are not supported")
        return
    if sys.platform == "darwin":
        if "\n" in str(path) or "\r" in str(path):
            raise PolicyStoreError("policy store paths must not contain line breaks")
        try:
            result = subprocess.run(
                ["/bin/ls", "-lde", str(path)],
                check=True,
                capture_output=True,
                text=True,
                shell=False,  # nosec B603
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise PolicyStoreError("could not verify macOS policy store ACL metadata") from exc
        lines = result.stdout.splitlines()
        mode_field = lines[0].split(maxsplit=1)[0] if lines else ""
        if mode_field.endswith("+") or any(re.match(r"^\s+[0-9]+:", line) for line in lines[1:]):
            raise PolicyStoreError("trusted policy paths with extended macOS ACLs are not supported")
        return
    raise PolicyStoreError("strict trusted policy verification is supported only on Linux and macOS POSIX filesystems")


def _absolute_path_without_symlinks(path: Path, require_exists: bool = True) -> Path:
    candidate = Path(os.path.abspath(os.fspath(path.expanduser())))
    current = Path(candidate.anchor)
    for component in candidate.parts[1:]:
        current = current / component
        try:
            details = current.lstat()
        except FileNotFoundError:
            if require_exists:
                raise PolicyStoreError("policy store path contains a missing component") from None
            continue
        except OSError as exc:
            raise PolicyStoreError("cannot inspect policy store path ({0})".format(type(exc).__name__)) from exc
        if stat.S_ISLNK(details.st_mode):
            raise PolicyStoreError("policy store path must not contain symbolic links")
    return candidate


def _read_regular_file(path: Path, limit: int) -> bytes:
    safe_path = _absolute_path_without_symlinks(path)
    try:
        before = safe_path.lstat()
    except OSError as exc:
        raise PolicyStoreError("cannot inspect policy file ({0})".format(type(exc).__name__)) from exc
    if not stat.S_ISREG(before.st_mode):
        raise PolicyStoreError("policy bundle entries must be regular files")
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(str(safe_path), flags)
        try:
            opened = os.fstat(descriptor)
            if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
                raise PolicyStoreError("policy file changed during safe open")
            chunks: List[bytes] = []
            remaining = limit + 1
            while remaining:
                chunk = os.read(descriptor, min(65536, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            content = b"".join(chunks)
        finally:
            os.close(descriptor)
    except PolicyStoreError:
        raise
    except OSError as exc:
        raise PolicyStoreError("cannot safely read policy file ({0})".format(type(exc).__name__)) from exc
    if len(content) > limit:
        raise PolicyStoreError("trusted policy file exceeds the 1 MiB size limit")
    return content


def _reject_duplicate_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise PolicyStoreError("trusted policy manifest contains a duplicate JSON key")
        result[key] = value
    return result


def _reject_nonfinite(value: str) -> None:
    raise PolicyStoreError("trusted policy manifest contains a non-finite JSON number")


def _load_manifest(raw: bytes) -> Dict[str, Any]:
    try:
        document = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_nonfinite,
        )
    except PolicyStoreError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PolicyStoreError("trusted policy manifest is not valid UTF-8 JSON") from exc
    required = {"schema", "schema_version", "policy_file", "policy_sha256", "policy_size_bytes"}
    if not isinstance(document, dict) or set(document) != required:
        raise PolicyStoreError("trusted policy manifest has an unsupported shape")
    if document.get("schema") != POLICY_STORE_SCHEMA or type(document.get("schema_version")) is not int or document["schema_version"] != 1:
        raise PolicyStoreError("unsupported trusted policy manifest schema")
    if document.get("policy_file") != POLICY_STORE_FILENAME:
        raise PolicyStoreError("trusted policy manifest references an unexpected file")
    digest = document.get("policy_sha256")
    if not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
        raise PolicyStoreError("trusted policy manifest SHA-256 is invalid")
    size = document.get("policy_size_bytes")
    if isinstance(size, bool) or not isinstance(size, int) or not 1 <= size <= MAX_TRUSTED_POLICY_BYTES:
        raise PolicyStoreError("trusted policy manifest size is invalid")
    return document


def _check_parent_chain(store_path: Path, runtime_uid: Optional[int]) -> None:
    """Reject replaceable ancestors; store owner must be outside the runtime identity."""
    parent = store_path.parent
    while True:
        try:
            details = parent.lstat()
        except OSError as exc:
            raise PolicyStoreError("cannot inspect trusted policy parent directory") from exc
        if stat.S_ISLNK(details.st_mode) or not stat.S_ISDIR(details.st_mode):
            raise PolicyStoreError("trusted policy parent path must contain only real directories")
        if details.st_mode & 0o022:
            raise PolicyStoreError("trusted policy parent directories must not be group/world writable")
        _assert_acl_free(parent)
        if runtime_uid is not None and details.st_uid == runtime_uid:
            raise PolicyStoreError("trusted policy parent is owned by the agent runtime identity")
        if parent == parent.parent:
            break
        parent = parent.parent


def _read_store(
    store_dir: Path,
    expected_sha256: Optional[str],
    project_root: Optional[Path],
    require_owner_separation: bool,
) -> Tuple[str, Dict[str, Any]]:
    if os.name != "posix" or not hasattr(os, "geteuid") or not (
        sys.platform.startswith("linux") or sys.platform == "darwin"
    ):
        raise PolicyStoreError("strict trusted policy verification is not supported on this platform")
    if require_owner_separation and project_root is None:
        raise PolicyStoreError("strict trusted policy verification requires the project root")
    runtime_uid = os.geteuid()
    if require_owner_separation and runtime_uid == 0:
        raise PolicyStoreError("strict trusted policy mode refuses a root runtime identity")

    store_path = _absolute_path_without_symlinks(store_dir)
    try:
        store_stat = store_path.lstat()
    except OSError as exc:
        raise PolicyStoreError("trusted policy store does not exist") from exc
    if not stat.S_ISDIR(store_stat.st_mode):
        raise PolicyStoreError("trusted policy store must be a real directory")
    if not store_stat.st_mode & stat.S_ISGID:
        raise PolicyStoreError("trusted policy store directory must retain its setgid operator-group inheritance bit")
    _assert_acl_free(store_path)
    if project_root is not None:
        root = Path(project_root).resolve()
        resolved_store = store_path.resolve(strict=True)
        if resolved_store == root or root in resolved_store.parents:
            raise PolicyStoreError("trusted policy store must be outside the agent-writable project root")

    _check_parent_chain(store_path, runtime_uid if require_owner_separation else None)
    manifest_path = store_path / POLICY_STORE_MANIFEST
    policy_path = store_path / POLICY_STORE_FILENAME
    manifest_bytes = _read_regular_file(manifest_path, 64_000)
    policy_bytes = _read_regular_file(policy_path, MAX_TRUSTED_POLICY_BYTES)
    try:
        manifest_stat = manifest_path.lstat()
        policy_stat = policy_path.lstat()
    except OSError as exc:
        raise PolicyStoreError("trusted policy bundle changed during verification") from exc

    _assert_acl_free(manifest_path)
    _assert_acl_free(policy_path)
    owner_uids = {store_stat.st_uid, manifest_stat.st_uid, policy_stat.st_uid}
    if len(owner_uids) != 1:
        raise PolicyStoreError("trusted policy store, manifest and policy must have one OS owner")
    owner_uid = next(iter(owner_uids))
    group_gids = {store_stat.st_gid, manifest_stat.st_gid, policy_stat.st_gid}
    if len(group_gids) != 1:
        raise PolicyStoreError("trusted policy store, manifest and policy must share one operator OS group")
    owner_gid = next(iter(group_gids))
    read_only_modes = (store_stat.st_mode, manifest_stat.st_mode, policy_stat.st_mode)
    if any(mode & 0o222 for mode in read_only_modes):
        raise PolicyStoreError("trusted policy store, manifest and policy must be read-only")
    if any(mode & 0o022 for mode in (store_stat.st_mode, manifest_stat.st_mode, policy_stat.st_mode)):
        raise PolicyStoreError("trusted policy bundle must not be group/world writable")
    owner_separated = owner_uid != runtime_uid
    if require_owner_separation and not owner_separated:
        raise PolicyStoreError("trusted policy store owner must differ from the agent runtime identity")
    manifest = _load_manifest(manifest_bytes)
    actual_digest = hashlib.sha256(policy_bytes).hexdigest()
    if len(policy_bytes) != manifest["policy_size_bytes"] or actual_digest != manifest["policy_sha256"]:
        raise PolicyStoreError("trusted policy content does not match its manifest")
    if expected_sha256 is not None:
        if (
            not isinstance(expected_sha256, str)
            or len(expected_sha256) != 64
            or re.fullmatch(r"[0-9a-f]{64}", expected_sha256) is None
        ):
            raise PolicyStoreError("operator policy SHA-256 pin must be 64 lowercase hexadecimal characters")
        if actual_digest != expected_sha256:
            raise PolicyStoreError("trusted policy SHA-256 does not match the operator pin")
    try:
        policy_text = policy_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PolicyStoreError("trusted policy must be valid UTF-8 TOML") from exc
    try:
        load_config_text(
            policy_text,
            Path(project_root) if project_root is not None else store_path.parent,
            require_explicit_agent_policy=True,
        )
    except FVKConfigError as exc:
        raise PolicyStoreError("trusted policy configuration is invalid: {0}".format(exc)) from exc

    report = {
        "schema": POLICY_STORE_SCHEMA,
        "valid": True,
        "policy_sha256": actual_digest,
        "policy_size_bytes": len(policy_bytes),
        "owner_uid": owner_uid,
        "owner_gid": owner_gid,
        "owner_separated": owner_separated,
        "strict_owner_separation": require_owner_separation,
        "platform": sys.platform,
        "acl_check": "no-extended-acl-detected",
    }
    return policy_text, report


def verify_policy_store(
    store_dir: Path,
    expected_sha256: Optional[str] = None,
    project_root: Optional[Path] = None,
    require_owner_separation: bool = False,
) -> Dict[str, Any]:
    """Verify bundle integrity and read-only permissions, optionally requiring identity separation."""
    _, report = _read_store(store_dir, expected_sha256, project_root, require_owner_separation)
    return report


def load_policy_store(
    store_dir: Path,
    expected_sha256: str,
    project_root: Path,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Load a strictly trusted policy for the MCP gateway; fail closed on every trust error."""
    policy_text, report = _read_store(store_dir, expected_sha256, project_root, require_owner_separation=True)
    try:
        config = load_config_text(policy_text, Path(project_root), require_explicit_agent_policy=True)
    except FVKConfigError as exc:
        raise PolicyStoreError("trusted policy configuration is invalid") from exc
    return config, report


def install_policy_store(
    source_file: Path,
    store_dir: Path,
    project_root: Path,
) -> Dict[str, Any]:
    """Create a new immutable policy bundle; updates use a new store path and new external pin."""
    if os.name != "posix" or not (
        sys.platform.startswith("linux") or sys.platform == "darwin"
    ):
        raise PolicyStoreError("policy store installation is currently supported only on Linux and macOS")
    source_path = _absolute_path_without_symlinks(Path(source_file))
    source_root = Path(project_root).resolve(strict=True)
    if source_root not in source_path.parents:
        raise PolicyStoreError("source policy must be inside the declared project root")
    source_bytes = _read_regular_file(source_path, MAX_TRUSTED_POLICY_BYTES)
    try:
        policy_text = source_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PolicyStoreError("source policy must be valid UTF-8 TOML") from exc
    try:
        load_config_text(policy_text, source_path.parent, require_explicit_agent_policy=True)
    except FVKConfigError as exc:
        raise PolicyStoreError("source policy is invalid: {0}".format(exc)) from exc

    target = Path(os.path.abspath(os.fspath(Path(store_dir).expanduser())))
    if target == source_root or source_root in target.parents:
        raise PolicyStoreError("trusted policy store must be outside the declared project root")
    if target.exists() or target.is_symlink():
        raise PolicyStoreError("refusing to overwrite an existing trusted policy store")
    parent = _absolute_path_without_symlinks(target.parent)
    if not parent.is_dir():
        raise PolicyStoreError("trusted policy store parent directory must already exist")
    # The installer may own the parent; it must still be protected from group/other replacement.
    current = parent
    while True:
        details = current.lstat()
        if stat.S_ISLNK(details.st_mode) or not stat.S_ISDIR(details.st_mode) or details.st_mode & 0o022:
            raise PolicyStoreError("trusted policy parent chain must be real and not group/world writable")
        _assert_acl_free(current)
        if current == current.parent:
            break
        current = current.parent

    digest = hashlib.sha256(source_bytes).hexdigest()
    manifest = {
        "schema": POLICY_STORE_SCHEMA,
        "schema_version": 1,
        "policy_file": POLICY_STORE_FILENAME,
        "policy_sha256": digest,
        "policy_size_bytes": len(source_bytes),
    }
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    # Exclusive mkdir prevents a concurrent installer from replacing an existing
    # empty destination directory. The private 02700 setgid directory remains
    # owner-only while populated and is made visible to its operator group only
    # after both files are complete and fsynced.
    try:
        os.mkdir(str(target), 0o2700)
    except FileExistsError as exc:
        raise PolicyStoreError("refusing to overwrite an existing trusted policy store") from exc
    try:
        # Set the directory's inherited operator group before creating the files.
        # This ensures the service group, not the installer's primary group, owns
        # the files even when the installer is root.
        store_fd = os.open(str(target), os.O_RDONLY)
        os.fchmod(store_fd, 0o2700)
        policy_path = target / POLICY_STORE_FILENAME
        manifest_path = target / POLICY_STORE_MANIFEST
        for path, content in ((policy_path, source_bytes), (manifest_path, manifest_bytes)):
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            descriptor = os.open(str(path), flags, 0o440)
            try:
                view = memoryview(content)
                while view:
                    written = os.write(descriptor, view)
                    if written <= 0:
                        raise PolicyStoreError("could not write complete trusted policy bundle")
                    view = view[written:]
                os.fchmod(descriptor, 0o440)
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        # The operator group needs read/traverse access; no identity gets write access.
        # Keep setgid so children retain this directory's operator group.
        os.fchmod(store_fd, 0o2550)  # nosec B103
        os.fsync(store_fd)
        os.close(store_fd)
        store_fd = -1
        parent_fd = os.open(str(parent), os.O_RDONLY)
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
    except Exception:
        if "store_fd" in locals() and store_fd >= 0:
            os.close(store_fd)
        try:
            os.chmod(target, 0o700)
            for entry in target.iterdir():
                entry.chmod(0o600)
                entry.unlink()
            target.rmdir()
        except OSError:
            pass
        raise

    return {
        "schema": POLICY_STORE_SCHEMA,
        "created": True,
        "store": str(target),
        "policy_sha256": digest,
        "policy_size_bytes": len(source_bytes),
        "owner_uid": os.geteuid(),
        "directory_mode": "2550",
        "file_mode": "0440",
        "owner_gid": os.stat(str(target)).st_gid,
        "next_step": "Configure the independent launcher to pin this SHA-256 and run FVK as a different non-root OS identity.",
    }
