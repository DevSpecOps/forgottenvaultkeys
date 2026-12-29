"""Linux strict-mode operator-owned trust roots for compiled policy-v2 artifacts.

The manifest is an integrity index, not a signing authority. Strict loading requires
both an independently provisioned semantic policy digest and an independently
provisioned exact manifest/store digest. The existing v1 TOML store is untouched.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from fvk.policy_v2 import (
    COMPILED_POLICY_SCHEMA,
    MAX_POLICY_BYTES,
    PolicyV2Error,
    jcs_dumps,
    parse_json_bytes,
    require_v2_runtime,
    verify_compiled_document,
)

POLICY_TRUST_V2_SCHEMA = "fvk.policy-trust-manifest.v2"
POLICY_TRUST_V2_MANIFEST = "manifest.json"
POLICY_TRUST_V2_COMPILED = "compiled-policy.json"
MAX_COMPILED_BYTES = MAX_POLICY_BYTES + 65536
MAX_MANIFEST_BYTES = 65536
_DIRECTORY_MODE = 0o2550
_PRIVATE_DIRECTORY_MODE = 0o2700
_FILE_MODE = 0o440
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_MANIFEST_KEYS = frozenset(
    {
        "schema",
        "schema_version",
        "compiled_file",
        "compiled_sha256",
        "compiled_size_bytes",
        "policy_sha256",
        "policy_id",
        "revision",
        "owner_uid",
        "operator_gid",
        "agent_uid",
        "canonicalization",
        "compiler_version",
    }
)


class PolicyTrustV2Error(ValueError):
    """Raised when a v2 policy trust root is malformed or its OS boundary fails."""


def _require_linux() -> None:
    require_v2_runtime()
    if not sys.platform.startswith("linux") or os.name != "posix":
        raise PolicyTrustV2Error("strict v2 policy trust stores are supported only on Linux")


def _validate_local_operator_accounts(owner_uid: int, operator_gid: int, agent_uid: int) -> None:
    """Resolve operator/agent accounts and prove the agent is outside the operator group."""
    try:
        import grp
        import pwd
    except ImportError as exc:
        raise PolicyTrustV2Error("local Linux operator account/group lookup is unavailable") from exc
    try:
        pwd.getpwuid(owner_uid)
        operator_group = grp.getgrgid(operator_gid)
        agent_account = pwd.getpwuid(agent_uid)
    except (KeyError, OSError, OverflowError) as exc:
        raise PolicyTrustV2Error("trust-store owner/group/agent UID must identify existing local accounts") from exc
    if agent_uid <= 0 or agent_uid == owner_uid:
        raise PolicyTrustV2Error("agent UID must be a dedicated non-root identity distinct from the operator")
    try:
        agent_groups = os.getgrouplist(agent_account.pw_name, agent_account.pw_gid)
    except (OSError, AttributeError) as exc:
        raise PolicyTrustV2Error("cannot verify the agent's operator-group membership") from exc
    if operator_group.gr_gid in agent_groups:
        raise PolicyTrustV2Error("agent identity must not belong to the operator trust-store group")


def _digest(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
        raise PolicyTrustV2Error("{0} must be 64 lowercase hexadecimal characters".format(label))
    return value


def _absolute(path: Path, label: str) -> Path:
    try:
        value = Path(os.path.abspath(os.fspath(Path(path).expanduser())))
    except (OSError, TypeError, ValueError) as exc:
        raise PolicyTrustV2Error("{0} is not a valid filesystem path".format(label)) from exc
    if not value.is_absolute() or value == Path("/"):
        raise PolicyTrustV2Error("{0} must identify a non-root absolute path".format(label))
    return value


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _assert_acl_free(descriptor: int, *, directory: bool, label: str) -> None:
    names = ["system.posix_acl_access"]
    if directory:
        names.append("system.posix_acl_default")
    for name in names:
        try:
            value = os.getxattr(descriptor, name)
        except OSError as exc:
            # ENODATA / ENOATTR proves there is no extended ACL on this inode.
            if exc.errno in {getattr(os, "ENODATA", 61), getattr(os, "ENOATTR", 93), 61, 93}:
                continue
            raise PolicyTrustV2Error(
                "cannot verify ACL metadata for {0}".format(label)
            ) from exc
        if value:
            raise PolicyTrustV2Error("extended POSIX ACLs are not supported on {0}".format(label))


def _open_directory_chain(
    path: Path,
    *,
    runtime_uid: Optional[int],
    protect_ancestors: bool,
    forbidden_owner_uids: Optional[set[int]] = None,
    allowed_owner_uids: Optional[set[int]] = None,
) -> int:
    """Open every component from / with O_NOFOLLOW and verify inode identity."""
    _require_linux()
    try:
        candidate = Path(os.path.abspath(os.fspath(Path(path).expanduser())))
    except (OSError, TypeError, ValueError) as exc:
        raise PolicyTrustV2Error("directory path is invalid") from exc
    if not candidate.is_absolute():
        raise PolicyTrustV2Error("directory path must be absolute")
    directory_flag = getattr(os, "O_DIRECTORY", 0)
    nofollow_flag = getattr(os, "O_NOFOLLOW", 0)
    if not directory_flag or not nofollow_flag or os.open not in getattr(os, "supports" + "_dir_fd", set()):
        raise PolicyTrustV2Error("safe directory-relative no-follow opens are unavailable")

    try:
        current_fd = os.open("/", os.O_RDONLY | directory_flag | getattr(os, "O_CLOEXEC", 0))
    except OSError as exc:
        raise PolicyTrustV2Error("cannot safely open filesystem root") from exc

    try:
        root_metadata = os.fstat(current_fd)
        if not stat.S_ISDIR(root_metadata.st_mode) or root_metadata.st_uid != 0:
            raise PolicyTrustV2Error("filesystem root must be a real root-owned directory")
        if root_metadata.st_mode & 0o022:
            raise PolicyTrustV2Error("filesystem root must not be group/world writable")
        _assert_acl_free(current_fd, directory=True, label="/")
        for component in candidate.parts[1:]:
            try:
                before = os.stat(component, dir_fd=current_fd, follow_symlinks=False)
                if not stat.S_ISDIR(before.st_mode):
                    raise PolicyTrustV2Error("directory path contains a non-directory or symbolic link")
                next_fd = os.open(
                    component,
                    os.O_RDONLY | directory_flag | nofollow_flag | getattr(os, "O_CLOEXEC", 0),
                    dir_fd=current_fd,
                )
            except PolicyTrustV2Error:
                raise
            except OSError as exc:
                raise PolicyTrustV2Error("cannot safely open a directory path component") from exc

            try:
                after = os.fstat(next_fd)
                if (
                    not stat.S_ISDIR(after.st_mode)
                    or (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino)
                ):
                    raise PolicyTrustV2Error("directory path changed during safe open")
                _assert_acl_free(next_fd, directory=True, label="directory path component")
                if protect_ancestors:
                    if after.st_mode & 0o022:
                        raise PolicyTrustV2Error("trust-store parent directories must not be group/world writable")
                    if runtime_uid is not None and after.st_uid == runtime_uid:
                        raise PolicyTrustV2Error("trust-store path component is owned by the runtime identity")
                    if forbidden_owner_uids and after.st_uid in forbidden_owner_uids:
                        raise PolicyTrustV2Error("trust-store path component is owned by the agent identity")
                    if allowed_owner_uids is not None and after.st_uid not in allowed_owner_uids:
                        raise PolicyTrustV2Error("trust-store path component is not owned by root or the operator")
            except Exception:
                os.close(next_fd)
                raise
            os.close(current_fd)
            current_fd = next_fd
        return current_fd
    except Exception:
        os.close(current_fd)
        raise


def _read_member(
    directory_fd: int,
    name: str,
    *,
    maximum_bytes: int,
    expected_owner: Optional[int] = None,
    expected_group: Optional[int] = None,
    exact_mode: Optional[int] = None,
) -> Tuple[bytes, os.stat_result]:
    """Read one regular file relative to an already trusted directory descriptor."""
    if not name or name in {".", ".."} or Path(name).name != name or "\x00" in name:
        raise PolicyTrustV2Error("unsafe trust-store member name")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    if not getattr(os, "O_NOFOLLOW", 0):
        raise PolicyTrustV2Error("safe no-follow file opens are unavailable")
    try:
        before = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        if not stat.S_ISREG(before.st_mode):
            raise PolicyTrustV2Error("trust-store files must be regular files, not links")
        descriptor = os.open(name, flags, dir_fd=directory_fd)
    except PolicyTrustV2Error:
        raise
    except OSError as exc:
        raise PolicyTrustV2Error("cannot safely open trust-store file") from exc

    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino)
            or opened.st_nlink != 1
        ):
            raise PolicyTrustV2Error("trust-store file identity or link count is unsafe")
        if expected_owner is not None and opened.st_uid != expected_owner:
            raise PolicyTrustV2Error("trust-store files must share the directory owner")
        if expected_group is not None and opened.st_gid != expected_group:
            raise PolicyTrustV2Error("trust-store files must share the directory operator group")
        if exact_mode is not None and stat.S_IMODE(opened.st_mode) != exact_mode:
            raise PolicyTrustV2Error("trust-store file permissions do not match the immutable mode")
        if exact_mode is not None and opened.st_mode & 0o222:
            raise PolicyTrustV2Error("trust-store files must be read-only")
        if opened.st_size < 1 or opened.st_size > maximum_bytes:
            raise PolicyTrustV2Error("trust-store file size is outside the permitted limit")
        _assert_acl_free(descriptor, directory=False, label="trust-store file")

        blocks = []
        total = 0
        while True:
            block = os.read(descriptor, min(65536, maximum_bytes + 1 - total))
            if not block:
                break
            blocks.append(block)
            total += len(block)
            if total > maximum_bytes:
                raise PolicyTrustV2Error("trust-store file exceeds its size limit")
        after = os.fstat(descriptor)
        stable_before = (
            opened.st_dev, opened.st_ino, opened.st_size, opened.st_mode, opened.st_uid,
            opened.st_gid, opened.st_nlink, opened.st_mtime_ns, opened.st_ctime_ns
        )
        stable_after = (
            after.st_dev, after.st_ino, after.st_size, after.st_mode, after.st_uid,
            after.st_gid, after.st_nlink, after.st_mtime_ns, after.st_ctime_ns
        )
        if stable_before != stable_after or total != after.st_size or after.st_nlink != 1:
            raise PolicyTrustV2Error("trust-store file changed while it was being read")
        return b"".join(blocks), after
    finally:
        os.close(descriptor)


def _load_manifest(raw: bytes) -> Dict[str, Any]:
    try:
        document = parse_json_bytes(raw, maximum_bytes=MAX_MANIFEST_BYTES)
    except PolicyV2Error as exc:
        raise PolicyTrustV2Error("trust-store manifest is not strict UTF-8 JSON") from exc
    if not isinstance(document, dict) or set(document) != _MANIFEST_KEYS:
        raise PolicyTrustV2Error("trust-store manifest has missing or unknown members")
    if document.get("schema") != POLICY_TRUST_V2_SCHEMA:
        raise PolicyTrustV2Error("unsupported v2 trust-store manifest schema")
    if type(document.get("schema_version")) is not int or document["schema_version"] != 2:
        raise PolicyTrustV2Error("unsupported v2 trust-store manifest version")
    if document.get("compiled_file") != POLICY_TRUST_V2_COMPILED:
        raise PolicyTrustV2Error("trust-store manifest references an unexpected compiled file")
    _digest(document.get("compiled_sha256"), "manifest compiled_sha256")
    _digest(document.get("policy_sha256"), "manifest policy_sha256")
    if type(document.get("compiled_size_bytes")) is not int or not (
        1 <= document["compiled_size_bytes"] <= MAX_COMPILED_BYTES
    ):
        raise PolicyTrustV2Error("trust-store manifest compiled size is invalid")
    policy_id = document.get("policy_id")
    if not isinstance(policy_id, str) or not 1 <= len(policy_id) <= 128:
        raise PolicyTrustV2Error("trust-store manifest policy_id is invalid")
    if type(document.get("revision")) is not int or not 1 <= document["revision"] <= 9007199254740991:
        raise PolicyTrustV2Error("trust-store manifest revision is invalid")
    for member in ("owner_uid", "operator_gid", "agent_uid"):
        if type(document.get(member)) is not int or not 1 <= document[member] <= 9007199254740991:
            raise PolicyTrustV2Error("trust-store manifest {0} is invalid".format(member))
    if document.get("canonicalization") != "RFC8785-JCS":
        raise PolicyTrustV2Error("trust-store manifest canonicalization is unsupported")
    compiler_version = document.get("compiler_version")
    if not isinstance(compiler_version, str) or not 1 <= len(compiler_version) <= 64:
        raise PolicyTrustV2Error("trust-store manifest compiler_version is invalid")
    canonical = (jcs_dumps(document) + "\n").encode("utf-8")
    if raw != canonical:
        raise PolicyTrustV2Error("trust-store manifest is not in canonical JCS form")
    return document


def _read_compiled_source(path: Path) -> bytes:
    candidate = _absolute(path, "compiled policy path")
    parent_fd = _open_directory_chain(
        candidate.parent, runtime_uid=None, protect_ancestors=False
    )
    try:
        raw, _metadata = _read_member(
            parent_fd,
            candidate.name,
            maximum_bytes=MAX_COMPILED_BYTES,
        )
        return raw
    finally:
        os.close(parent_fd)


def _verify_store_location(store_path: Path, project_root: Path) -> Tuple[Path, Path]:
    store = _absolute(store_path, "trust-store path")
    root = _absolute(project_root, "project root")
    if _is_within(store, root):
        raise PolicyTrustV2Error("v2 trust store must be outside the agent-writable project root")
    return store, root


def install_policy_trust_store_v2(
    compiled_policy: Path,
    store_dir: Path,
    project_root: Path,
    expected_policy_sha256: str,
    *,
    agent_uid: int,
    owner_uid: Optional[int] = None,
    operator_gid: Optional[int] = None,
) -> Dict[str, Any]:
    """Install a new immutable compiled-policy bundle; never updates an existing path.

    A root bootstrap may assign the store to an explicit non-root operator UID.
    A non-root installer can only create a store it owns and for a group it belongs to.
    """
    _require_linux()
    expected_policy = _digest(expected_policy_sha256, "expected policy digest")
    compiled_raw = _read_compiled_source(Path(compiled_policy))
    try:
        compiled_document = parse_json_bytes(compiled_raw)
        verified = verify_compiled_document(compiled_document, expected_policy)
    except PolicyV2Error as exc:
        raise PolicyTrustV2Error("compiled policy failed independent semantic verification") from exc
    if compiled_raw != (jcs_dumps(compiled_document) + "\n").encode("utf-8"):
        raise PolicyTrustV2Error("compiled policy envelope is not in canonical JCS form")

    normalized = compiled_document["policy"]
    compiled_sha256 = hashlib.sha256(compiled_raw).hexdigest()
    store, root = _verify_store_location(Path(store_dir), Path(project_root))
    # Reject symlinked project-root components too; the project root is a boundary,
    # even though its permissions are not treated as part of the trust root.
    project_fd = _open_directory_chain(root, runtime_uid=None, protect_ancestors=False)
    os.close(project_fd)

    installer_uid = os.geteuid()
    if owner_uid is None:
        if installer_uid == 0:
            raise PolicyTrustV2Error("root bootstrap must specify a non-root --owner-uid")
        owner_uid = installer_uid
    if type(owner_uid) is not int or owner_uid <= 0:
        raise PolicyTrustV2Error("trust-store owner UID must be an explicit non-root integer")
    if type(agent_uid) is not int or agent_uid <= 0:
        raise PolicyTrustV2Error("agent UID must be an explicit non-root integer")
    if owner_uid == agent_uid:
        raise PolicyTrustV2Error("agent UID must differ from the operator owner UID")
    # The group is selected below from either an explicit operator GID or the
    # protected parent directory's setgid group.
    if installer_uid != 0 and owner_uid != installer_uid:
        raise PolicyTrustV2Error("a non-root installer may only create a store it owns")

    target_name = store.name
    if not target_name or target_name in {".", ".."} or "/" in target_name:
        raise PolicyTrustV2Error("trust-store destination name is invalid")
    parent_fd = _open_directory_chain(
        store.parent, runtime_uid=None, protect_ancestors=True,
        forbidden_owner_uids={agent_uid}, allowed_owner_uids={0, owner_uid},
    )
    parent_metadata = os.fstat(parent_fd)
    selected_gid = parent_metadata.st_gid if operator_gid is None else operator_gid
    if type(selected_gid) is not int or selected_gid <= 0:
        os.close(parent_fd)
        raise PolicyTrustV2Error("operator group GID must be a non-root integer")
    try:
        _validate_local_operator_accounts(owner_uid, selected_gid, agent_uid)
    except PolicyTrustV2Error:
        os.close(parent_fd)
        raise
    if installer_uid != 0 and selected_gid not in set(os.getgroups()) | {os.getegid()}:
        os.close(parent_fd)
        raise PolicyTrustV2Error("non-root installer must belong to the selected operator group")

    manifest = {
        "schema": POLICY_TRUST_V2_SCHEMA,
        "schema_version": 2,
        "compiled_file": POLICY_TRUST_V2_COMPILED,
        "compiled_sha256": compiled_sha256,
        "compiled_size_bytes": len(compiled_raw),
        "policy_sha256": verified["policy_sha256"],
        "policy_id": normalized["policy_id"],
        "revision": normalized["revision"],
        "owner_uid": owner_uid,
        "operator_gid": selected_gid,
        "agent_uid": agent_uid,
        "canonicalization": compiled_document["canonicalization"],
        "compiler_version": compiled_document["compiler_version"],
    }
    manifest_raw = (jcs_dumps(manifest) + "\n").encode("utf-8")
    store_sha256 = hashlib.sha256(manifest_raw).hexdigest()

    store_fd: Optional[int] = None
    created_identity: Optional[Tuple[int, int]] = None
    try:
        try:
            os.mkdir(target_name, _PRIVATE_DIRECTORY_MODE, dir_fd=parent_fd)
        except FileExistsError as exc:
            raise PolicyTrustV2Error("trust-store destination already exists; refusing to overwrite") from exc
        created = os.stat(target_name, dir_fd=parent_fd, follow_symlinks=False)
        if not stat.S_ISDIR(created.st_mode):
            raise PolicyTrustV2Error("new trust-store destination is not a real directory")
        created_identity = (created.st_dev, created.st_ino)
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        store_fd = os.open(target_name, flags, dir_fd=parent_fd)
        initial = os.fstat(store_fd)
        if (
            not stat.S_ISDIR(initial.st_mode)
            or (initial.st_dev, initial.st_ino) != created_identity
        ):
            raise PolicyTrustV2Error("trust-store directory identity changed during safe open")
        if installer_uid == 0:
            os.fchown(store_fd, owner_uid, selected_gid)
        elif initial.st_gid != selected_gid:
            os.fchown(store_fd, owner_uid, selected_gid)
        os.fchmod(store_fd, _PRIVATE_DIRECTORY_MODE)
        owner_metadata = os.fstat(store_fd)
        if owner_metadata.st_uid != owner_uid or owner_metadata.st_gid != selected_gid:
            raise PolicyTrustV2Error("trust-store owner/group could not be established")
        _assert_acl_free(store_fd, directory=True, label="new trust-store directory")

        for filename, payload in (
            (POLICY_TRUST_V2_COMPILED, compiled_raw),
            (POLICY_TRUST_V2_MANIFEST, manifest_raw),
        ):
            file_flags = (
                os.O_WRONLY | os.O_CREAT | os.O_EXCL
                | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
            )
            if not getattr(os, "O_NOFOLLOW", 0):
                raise PolicyTrustV2Error("safe no-follow file creation is unavailable")
            descriptor = os.open(filename, file_flags, 0o600, dir_fd=store_fd)
            try:
                current = memoryview(payload)
                while current:
                    written = os.write(descriptor, current)
                    if written <= 0:
                        raise PolicyTrustV2Error("could not write complete trust-store file")
                    current = current[written:]
                os.fchown(descriptor, owner_uid, selected_gid)
                os.fchmod(descriptor, _FILE_MODE)
                file_metadata = os.fstat(descriptor)
                if (
                    file_metadata.st_uid != owner_uid
                    or file_metadata.st_gid != selected_gid
                    or stat.S_IMODE(file_metadata.st_mode) != _FILE_MODE
                    or file_metadata.st_nlink != 1
                ):
                    raise PolicyTrustV2Error("trust-store file ownership or permissions are unsafe")
                _assert_acl_free(descriptor, directory=False, label="new trust-store file")
                os.fsync(descriptor)
            finally:
                os.close(descriptor)

        for filename, expected_payload in (
            (POLICY_TRUST_V2_COMPILED, compiled_raw),
            (POLICY_TRUST_V2_MANIFEST, manifest_raw),
        ):
            actual_payload, _stored_metadata = _read_member(
                store_fd,
                filename,
                maximum_bytes=MAX_COMPILED_BYTES if filename == POLICY_TRUST_V2_COMPILED else MAX_MANIFEST_BYTES,
                expected_owner=owner_uid,
                expected_group=selected_gid,
                exact_mode=_FILE_MODE,
            )
            if actual_payload != expected_payload:
                raise PolicyTrustV2Error("trust-store file did not verify after durable installation")
        if set(os.listdir(store_fd)) != {POLICY_TRUST_V2_COMPILED, POLICY_TRUST_V2_MANIFEST}:
            raise PolicyTrustV2Error("new trust store contains unexpected entries")

        os.fchmod(store_fd, _DIRECTORY_MODE)
        final_directory = os.fstat(store_fd)
        if (
            final_directory.st_uid != owner_uid
            or final_directory.st_gid != selected_gid
            or stat.S_IMODE(final_directory.st_mode) != _DIRECTORY_MODE
        ):
            raise PolicyTrustV2Error("immutable trust-store directory permissions could not be established")
        os.fsync(store_fd)
        current_entry = os.stat(target_name, dir_fd=parent_fd, follow_symlinks=False)
        if (current_entry.st_dev, current_entry.st_ino) != created_identity:
            raise PolicyTrustV2Error("trust-store destination changed before installation completed")
        final_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        final_fd = os.open(target_name, final_flags, dir_fd=parent_fd)
        try:
            final_entry = os.fstat(final_fd)
            if (final_entry.st_dev, final_entry.st_ino) != created_identity:
                raise PolicyTrustV2Error("trust-store destination changed during final verification")
        finally:
            os.close(final_fd)
        os.fsync(parent_fd)
    except Exception:
        if created_identity is not None:
            cleanup_fd = store_fd
            opened_for_cleanup = False
            try:
                if cleanup_fd is None:
                    cleanup_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
                    cleanup_fd = os.open(target_name, cleanup_flags, dir_fd=parent_fd)
                    opened_for_cleanup = True
                cleanup_metadata = os.fstat(cleanup_fd)
                if (cleanup_metadata.st_dev, cleanup_metadata.st_ino) == created_identity:
                    os.fchmod(cleanup_fd, 0o700)
                    for filename in (POLICY_TRUST_V2_MANIFEST, POLICY_TRUST_V2_COMPILED):
                        try:
                            os.unlink(filename, dir_fd=cleanup_fd)
                        except FileNotFoundError:
                            pass
                    current_stat = os.stat(target_name, dir_fd=parent_fd, follow_symlinks=False)
                    if (current_stat.st_dev, current_stat.st_ino) == created_identity:
                        os.rmdir(target_name, dir_fd=parent_fd)
                        try:
                            os.fsync(parent_fd)
                        except OSError:
                            pass
            except OSError:
                pass
            finally:
                if opened_for_cleanup and cleanup_fd is not None:
                    os.close(cleanup_fd)
        raise
    finally:
        if store_fd is not None:
            os.close(store_fd)
        os.close(parent_fd)

    return {
        "schema": POLICY_TRUST_V2_SCHEMA,
        "created": True,
        "store": str(store),
        "policy_id": normalized["policy_id"],
        "revision": normalized["revision"],
        "policy_sha256": verified["policy_sha256"],
        "compiled_sha256": compiled_sha256,
        "compiled_size_bytes": len(compiled_raw),
        "store_sha256": store_sha256,
        "owner_uid": owner_uid,
        "owner_gid": selected_gid,
        "agent_uid": agent_uid,
        "directory_mode": format(_DIRECTORY_MODE, "04o"),
        "file_mode": format(_FILE_MODE, "04o"),
        "next_step": (
            "Provision both policy_sha256 and store_sha256 through the independent trusted launcher; "
            "install updates at a new path and deliberately replace both pins."
        ),
    }


def _reopen_store_from_trusted_parent(
    store: Path,
    initial_store_fd: int,
    *,
    runtime_uid: int,
    agent_uid: int,
) -> int:
    """Prove parent ownership and reopen the same store inode relative to it."""
    initial = os.fstat(initial_store_fd)
    parent_fd = _open_directory_chain(
        store.parent,
        runtime_uid=runtime_uid,
        protect_ancestors=True,
        forbidden_owner_uids={agent_uid},
        allowed_owner_uids={0, initial.st_uid},
    )
    try:
        try:
            entry = os.stat(store.name, dir_fd=parent_fd, follow_symlinks=False)
            if not stat.S_ISDIR(entry.st_mode) or (entry.st_dev, entry.st_ino) != (initial.st_dev, initial.st_ino):
                raise PolicyTrustV2Error("trust-store path changed while verifying its parent chain")
            flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
            reopened_fd = os.open(store.name, flags, dir_fd=parent_fd)
        except PolicyTrustV2Error:
            raise
        except OSError as exc:
            raise PolicyTrustV2Error("cannot safely reopen trust store from its protected parent") from exc
        reopened = os.fstat(reopened_fd)
        if (reopened.st_dev, reopened.st_ino) != (initial.st_dev, initial.st_ino):
            os.close(reopened_fd)
            raise PolicyTrustV2Error("trust-store path changed during safe reopen")
        return reopened_fd
    finally:
        os.close(parent_fd)


def _verify_store(
    store_dir: Path,
    project_root: Path,
    expected_policy_sha256: str,
    expected_store_sha256: str,
    agent_uid: int,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    _require_linux()
    expected_policy = _digest(expected_policy_sha256, "expected policy digest")
    expected_store = _digest(expected_store_sha256, "expected store digest")
    runtime_uid = os.geteuid()
    if type(agent_uid) is not int or agent_uid <= 0:
        raise PolicyTrustV2Error("agent UID must be an explicit non-root integer")
    if agent_uid == runtime_uid:
        raise PolicyTrustV2Error("agent UID must differ from the gateway runtime identity")
    if runtime_uid == 0:
        raise PolicyTrustV2Error("strict v2 trust-store runtime refuses the root identity")

    store, root = _verify_store_location(Path(store_dir), Path(project_root))
    project_fd = _open_directory_chain(root, runtime_uid=None, protect_ancestors=False)
    os.close(project_fd)
    initial_directory_fd = _open_directory_chain(
        store, runtime_uid=runtime_uid, protect_ancestors=True,
        forbidden_owner_uids={agent_uid},
    )
    try:
        directory_fd = _reopen_store_from_trusted_parent(
            store, initial_directory_fd, runtime_uid=runtime_uid, agent_uid=agent_uid
        )
    finally:
        os.close(initial_directory_fd)
    try:
        directory_metadata = os.fstat(directory_fd)
        if not stat.S_ISDIR(directory_metadata.st_mode):
            raise PolicyTrustV2Error("v2 trust store must be a real directory")
        if stat.S_IMODE(directory_metadata.st_mode) != _DIRECTORY_MODE:
            raise PolicyTrustV2Error("v2 trust-store directory must have immutable mode 2550")
        if directory_metadata.st_uid == 0:
            raise PolicyTrustV2Error("v2 trust-store owner must be a dedicated non-root operator UID")
        if directory_metadata.st_uid == runtime_uid:
            raise PolicyTrustV2Error("v2 trust-store owner must differ from the runtime identity")
        _validate_local_operator_accounts(directory_metadata.st_uid, directory_metadata.st_gid, agent_uid)
        if directory_metadata.st_gid == 0:
            raise PolicyTrustV2Error("v2 trust-store operator group must be non-root")
        if directory_metadata.st_mode & 0o222:
            raise PolicyTrustV2Error("v2 trust-store directory must be read-only")
        _assert_acl_free(directory_fd, directory=True, label="v2 trust-store directory")

        members = set(os.listdir(directory_fd))
        expected_members = {POLICY_TRUST_V2_MANIFEST, POLICY_TRUST_V2_COMPILED}
        if members != expected_members:
            raise PolicyTrustV2Error("v2 trust store contains missing or unexpected entries")

        manifest_raw, _manifest_stat = _read_member(
            directory_fd,
            POLICY_TRUST_V2_MANIFEST,
            maximum_bytes=MAX_MANIFEST_BYTES,
            expected_owner=directory_metadata.st_uid,
            expected_group=directory_metadata.st_gid,
            exact_mode=_FILE_MODE,
        )
        manifest_digest = hashlib.sha256(manifest_raw).hexdigest()
        if not hmac.compare_digest(manifest_digest, expected_store):
            raise PolicyTrustV2Error("v2 trust-store manifest does not match the independent store pin")
        manifest = _load_manifest(manifest_raw)
        if (
            manifest["owner_uid"] != directory_metadata.st_uid
            or manifest["operator_gid"] != directory_metadata.st_gid
            or manifest["agent_uid"] != agent_uid
        ):
            raise PolicyTrustV2Error("trust-store filesystem identity tuple does not match the pinned manifest")

        compiled_raw, compiled_stat = _read_member(
            directory_fd,
            POLICY_TRUST_V2_COMPILED,
            maximum_bytes=MAX_COMPILED_BYTES,
            expected_owner=directory_metadata.st_uid,
            expected_group=directory_metadata.st_gid,
            exact_mode=_FILE_MODE,
        )
        if (
            len(compiled_raw) != manifest["compiled_size_bytes"]
            or not hmac.compare_digest(hashlib.sha256(compiled_raw).hexdigest(), manifest["compiled_sha256"])
        ):
            raise PolicyTrustV2Error("compiled policy bytes do not match the pinned trust-store manifest")
        try:
            compiled_document = parse_json_bytes(compiled_raw)
            verified = verify_compiled_document(compiled_document, expected_policy)
        except PolicyV2Error as exc:
            raise PolicyTrustV2Error("compiled policy failed independent semantic verification") from exc
        if compiled_raw != (jcs_dumps(compiled_document) + "\n").encode("utf-8"):
            raise PolicyTrustV2Error("compiled policy envelope is not in canonical JCS form")

        policy = compiled_document["policy"]
        if (
            policy["policy_id"] != manifest["policy_id"]
            or policy["revision"] != manifest["revision"]
            or verified["policy_sha256"] != manifest["policy_sha256"]
            or verified["policy_sha256"] != expected_policy
            or compiled_document["schema"] != COMPILED_POLICY_SCHEMA
            or manifest["canonicalization"] != compiled_document["canonicalization"]
            or manifest["compiler_version"] != compiled_document["compiler_version"]
        ):
            raise PolicyTrustV2Error("compiled policy metadata does not match the trust-store manifest")

        final_directory_metadata = os.fstat(directory_fd)
        directory_before = (
            directory_metadata.st_dev, directory_metadata.st_ino, directory_metadata.st_mode,
            directory_metadata.st_uid, directory_metadata.st_gid,
            directory_metadata.st_mtime_ns, directory_metadata.st_ctime_ns,
        )
        directory_after = (
            final_directory_metadata.st_dev, final_directory_metadata.st_ino,
            final_directory_metadata.st_mode, final_directory_metadata.st_uid,
            final_directory_metadata.st_gid, final_directory_metadata.st_mtime_ns,
            final_directory_metadata.st_ctime_ns,
        )
        if directory_before != directory_after or set(os.listdir(directory_fd)) != expected_members:
            raise PolicyTrustV2Error("trust-store directory changed during verification")

        report = {
            "schema": POLICY_TRUST_V2_SCHEMA,
            "valid": True,
            "policy_id": policy["policy_id"],
            "revision": policy["revision"],
            "policy_sha256": verified["policy_sha256"],
            "compiled_sha256": manifest["compiled_sha256"],
            "store_sha256": manifest_digest,
            "compiled_size_bytes": len(compiled_raw),
            "owner_uid": directory_metadata.st_uid,
            "owner_gid": directory_metadata.st_gid,
            "runtime_uid": runtime_uid,
            "agent_uid": agent_uid,
            "owner_separated": True,
            "strict": True,
            "platform": sys.platform,
            "directory_mode": format(stat.S_IMODE(directory_metadata.st_mode), "04o"),
            "file_mode": format(stat.S_IMODE(compiled_stat.st_mode), "04o"),
            "acl_check": "no-extended-posix-acl-detected",
            "source_bytes_verified": False,
        }
        return policy, report
    finally:
        os.close(directory_fd)


def verify_policy_trust_store_v2(
    store_dir: Path,
    project_root: Path,
    expected_policy_sha256: str,
    expected_store_sha256: str,
    agent_uid: int,
) -> Dict[str, Any]:
    """Verify the immutable trust root under the current non-root Linux runtime identity."""
    _policy, report = _verify_store(
        store_dir, project_root, expected_policy_sha256, expected_store_sha256, agent_uid
    )
    return report


def load_policy_trust_store_v2(
    store_dir: Path,
    project_root: Path,
    expected_policy_sha256: str,
    expected_store_sha256: str,
    agent_uid: int,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Load a verified normalized v2 policy; no fallback or hot reload is attempted."""
    return _verify_store(
        store_dir, project_root, expected_policy_sha256, expected_store_sha256, agent_uid
    )
