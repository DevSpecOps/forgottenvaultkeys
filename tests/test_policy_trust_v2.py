"""Adversarial tests for the v2 compiled-policy operator trust root."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, Optional
from unittest import mock

from fvk.policy_trust_v2 import (
    POLICY_TRUST_V2_COMPILED,
    POLICY_TRUST_V2_MANIFEST,
    POLICY_TRUST_V2_SCHEMA,
    PolicyTrustV2Error,
    install_policy_trust_store_v2,
    load_policy_trust_store_v2,
    verify_policy_trust_store_v2,
)
from fvk.policy_v2 import compile_policy_document, jcs_dumps, policy_digest

ROOT = Path(__file__).resolve().parents[1]
DOC_SCHEMA_ROOT = ROOT / "docs" / "schemas"
PKG_SCHEMA_ROOT = ROOT / "fvk" / "schemas"
POLICY_EXAMPLE_PATH = ROOT / "docs" / "policy-v2-contract.md"


def policy_example() -> Dict[str, Any]:
    marker = chr(96) * 3
    match = re.search(
        re.escape(marker) + r"json\s*(\{.*?\})\s*" + re.escape(marker),
        POLICY_EXAMPLE_PATH.read_text(encoding="utf-8"),
        flags=re.DOTALL,
    )
    if match is None:
        raise AssertionError("policy-v2 contract has no normative JSON example")
    return json.loads(match.group(1))


@unittest.skipUnless(sys.platform.startswith("linux") and sys.version_info >= (3, 11), "v2 strict policy trust roots require Linux and Python 3.11+")
class PolicyTrustV2Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(dir=str(Path.home()))
        self.base = Path(self.temporary.name)
        os.chmod(self.base, 0o700)
        self.project = self.base / "agent-project"
        self.project.mkdir(mode=0o700)
        self.parent = self.base / "operator-policy"
        self.parent.mkdir(mode=0o750)
        self.compiled = self.project / "compiled-policy.json"
        policy = policy_example()
        source_bytes = json.dumps(policy, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        envelope = compile_policy_document(policy, source_bytes)
        self.compiled.write_text(jcs_dumps(envelope) + "\n", encoding="utf-8")
        self.policy_sha256 = envelope["policy_sha256"]
        self.store = self.parent / "revision-1"
        if os.geteuid() == 0:
            self.owner_uid = 65534
            self.operator_gid = 65534
            self.runtime_uid = 65533
        else:
            self.owner_uid = os.geteuid()
            self.operator_gid = os.stat(self.parent).st_gid
            self.runtime_uid = os.geteuid() + 10000
            if self.runtime_uid in {self.owner_uid, os.stat(self.parent).st_uid}:
                self.runtime_uid += 10000
        import pwd
        self.agent_uid = next(
            account.pw_uid
            for account in pwd.getpwall()
            if account.pw_uid > 0
            and account.pw_uid not in {self.owner_uid, self.runtime_uid}
            and self.operator_gid not in os.getgrouplist(account.pw_name, account.pw_gid)
        )
        self.install_report = self._install(
            self.compiled,
            self.store,
            self.project,
            self.policy_sha256,
            owner_uid=self.owner_uid,
            operator_gid=self.operator_gid,
        )
        self.store_sha256 = self.install_report["store_sha256"]

    def _install(self, compiled_policy, store_dir, project_root, expected_policy_sha256, **kwargs):
        return install_policy_trust_store_v2(
            compiled_policy, store_dir, project_root, expected_policy_sha256,
            agent_uid=self.agent_uid, **kwargs,
        )

    def _verify(self, store_dir, project_root, expected_policy_sha256, expected_store_sha256):
        return verify_policy_trust_store_v2(
            store_dir, project_root, expected_policy_sha256, expected_store_sha256, self.agent_uid
        )

    def _load(self, store_dir, project_root, expected_policy_sha256, expected_store_sha256):
        return load_policy_trust_store_v2(
            store_dir, project_root, expected_policy_sha256, expected_store_sha256, self.agent_uid
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _runtime(self, uid: Optional[int] = None):
        return mock.patch(
            "fvk.policy_trust_v2.os.geteuid",
            return_value=self.runtime_uid if uid is None else uid,
        )

    def _writable_store(self) -> None:
        self.store.chmod(0o2750)

    def _restore_store(self) -> None:
        self.store.chmod(0o2550)

    def test_install_creates_immutable_store_with_two_independent_pins(self) -> None:
        self.assertTrue(self.install_report["created"])
        self.assertEqual(self.install_report["schema"], POLICY_TRUST_V2_SCHEMA)
        self.assertEqual(self.install_report["owner_uid"], self.owner_uid)
        self.assertEqual(self.install_report["owner_gid"], self.operator_gid)
        self.assertEqual(self.install_report["agent_uid"], self.agent_uid)
        self.assertEqual(self.install_report["directory_mode"], "2550")
        self.assertEqual(self.install_report["file_mode"], "0440")
        directory = self.store.stat()
        compiled = (self.store / POLICY_TRUST_V2_COMPILED).stat()
        manifest = (self.store / POLICY_TRUST_V2_MANIFEST).stat()
        self.assertEqual(directory.st_uid, self.owner_uid)
        self.assertEqual(directory.st_gid, self.operator_gid)
        self.assertTrue(directory.st_mode & stat.S_ISGID)
        self.assertEqual(stat.S_IMODE(compiled.st_mode), 0o440)
        self.assertEqual(stat.S_IMODE(manifest.st_mode), 0o440)
        self.assertEqual(compiled.st_uid, directory.st_uid)
        self.assertEqual(manifest.st_gid, directory.st_gid)
        manifest_document = json.loads((self.store / POLICY_TRUST_V2_MANIFEST).read_text(encoding="utf-8"))
        self.assertEqual(manifest_document["owner_uid"], self.owner_uid)
        self.assertEqual(manifest_document["operator_gid"], self.operator_gid)
        self.assertEqual(manifest_document["agent_uid"], self.agent_uid)
        self.assertEqual(
            self.store_sha256,
            hashlib.sha256((self.store / POLICY_TRUST_V2_MANIFEST).read_bytes()).hexdigest(),
        )
        with self._runtime():
            report = self._verify(
                self.store, self.project, self.policy_sha256, self.store_sha256
            )
            policy, loaded = self._load(
                self.store, self.project, self.policy_sha256, self.store_sha256
            )
        self.assertTrue(report["valid"])
        self.assertTrue(report["strict"])
        self.assertTrue(report["owner_separated"])
        self.assertEqual(report["store_sha256"], self.store_sha256)
        self.assertEqual(policy["policy_id"], "workspace-review")
        self.assertEqual(policy_digest(policy), self.policy_sha256)
        self.assertEqual(loaded, report)
        self.assertFalse(report["source_bytes_verified"])

    def test_wrong_semantic_policy_pin_is_rejected(self) -> None:
        wrong = "0" * 64 if self.policy_sha256 != "0" * 64 else "1" * 64
        with self._runtime():
            with self.assertRaisesRegex(PolicyTrustV2Error, "semantic verification"):
                self._verify(self.store, self.project, wrong, self.store_sha256)

    def test_wrong_store_manifest_pin_is_rejected(self) -> None:
        wrong = "0" * 64 if self.store_sha256 != "0" * 64 else "1" * 64
        with self._runtime():
            with self.assertRaisesRegex(PolicyTrustV2Error, "independent store pin"):
                self._verify(self.store, self.project, self.policy_sha256, wrong)

    def test_malformed_pins_are_rejected(self) -> None:
        with self._runtime():
            for policy_pin, store_pin in (("G" * 64, self.store_sha256), (self.policy_sha256, "a" * 63)):
                with self.subTest(policy_pin=policy_pin, store_pin=store_pin):
                    with self.assertRaises(PolicyTrustV2Error):
                        self._verify(self.store, self.project, policy_pin, store_pin)

    def test_compiled_policy_tampering_is_detected_even_when_manifest_pin_is_valid(self) -> None:
        self._writable_store()
        target = self.store / POLICY_TRUST_V2_COMPILED
        target.chmod(0o640)
        target.write_bytes(target.read_bytes() + b" ")
        target.chmod(0o440)
        self._restore_store()
        with self._runtime():
            with self.assertRaisesRegex(PolicyTrustV2Error, "compiled policy bytes"):
                self._verify(self.store, self.project, self.policy_sha256, self.store_sha256)

    def test_manifest_tampering_is_detected_by_independent_store_pin(self) -> None:
        self._writable_store()
        target = self.store / POLICY_TRUST_V2_MANIFEST
        target.chmod(0o640)
        document = json.loads(target.read_text(encoding="utf-8"))
        document["revision"] = 2
        target.write_text(jcs_dumps(document) + "\n", encoding="utf-8")
        target.chmod(0o440)
        self._restore_store()
        with self._runtime():
            with self.assertRaisesRegex(PolicyTrustV2Error, "independent store pin"):
                self._verify(self.store, self.project, self.policy_sha256, self.store_sha256)

    def test_noncanonical_manifest_is_rejected(self) -> None:
        self._writable_store()
        target = self.store / POLICY_TRUST_V2_MANIFEST
        target.chmod(0o640)
        target.write_bytes(target.read_bytes().replace(b"{", b"{ ", 1))
        target.chmod(0o440)
        self._restore_store()
        new_store_pin = hashlib.sha256(target.read_bytes()).hexdigest()
        with self._runtime():
            with self.assertRaisesRegex(PolicyTrustV2Error, "canonical JCS"):
                self._verify(self.store, self.project, self.policy_sha256, new_store_pin)

    def test_unknown_manifest_member_is_rejected(self) -> None:
        self._writable_store()
        target = self.store / POLICY_TRUST_V2_MANIFEST
        target.chmod(0o640)
        document = json.loads(target.read_text(encoding="utf-8"))
        document["future_member"] = "must reject"
        raw = (jcs_dumps(document) + "\n").encode()
        target.write_bytes(raw)
        target.chmod(0o440)
        self._restore_store()
        store_pin = hashlib.sha256(raw).hexdigest()
        with self._runtime():
            with self.assertRaisesRegex(PolicyTrustV2Error, "missing or unknown"):
                self._verify(self.store, self.project, self.policy_sha256, store_pin)

    def test_unexpected_store_entry_is_rejected(self) -> None:
        self._writable_store()
        (self.store / "unexpected.json").write_text("{}", encoding="utf-8")
        self._restore_store()
        with self._runtime():
            with self.assertRaisesRegex(PolicyTrustV2Error, "unexpected entries"):
                self._verify(self.store, self.project, self.policy_sha256, self.store_sha256)

    def test_symlinked_compiled_policy_is_rejected(self) -> None:
        self._writable_store()
        target = self.store / POLICY_TRUST_V2_COMPILED
        sidecar = self.parent / "compiled-copy.json"
        target.rename(sidecar)
        target.symlink_to(sidecar)
        self._restore_store()
        with self._runtime():
            with self.assertRaisesRegex(PolicyTrustV2Error, "regular files"):
                self._verify(self.store, self.project, self.policy_sha256, self.store_sha256)

    def test_hard_linked_compiled_policy_is_rejected(self) -> None:
        sidecar = self.parent / "compiled-hardlink.json"
        os.link(self.store / POLICY_TRUST_V2_COMPILED, sidecar)
        with self._runtime():
            with self.assertRaisesRegex(PolicyTrustV2Error, "link count"):
                self._verify(self.store, self.project, self.policy_sha256, self.store_sha256)

    def test_trust_store_directory_symlink_is_rejected(self) -> None:
        symlink = self.parent / "store-link"
        symlink.symlink_to(self.store, target_is_directory=True)
        with self._runtime():
            with self.assertRaisesRegex(PolicyTrustV2Error, "non-directory or symbolic link"):
                self._verify(symlink, self.project, self.policy_sha256, self.store_sha256)

    def test_symlink_in_store_parent_chain_is_rejected(self) -> None:
        link = self.base / "parent-link"
        link.symlink_to(self.parent, target_is_directory=True)
        with self._runtime():
            with self.assertRaisesRegex(PolicyTrustV2Error, "non-directory or symbolic link"):
                self._verify(
                    link / self.store.name, self.project, self.policy_sha256, self.store_sha256
                )

    def test_trust_store_inside_project_is_rejected(self) -> None:
        destination = self.project / "trusted-store"
        with self.assertRaisesRegex(PolicyTrustV2Error, "outside the agent-writable"):
            self._install(
                self.compiled, destination, self.project, self.policy_sha256,
                owner_uid=self.owner_uid, operator_gid=self.operator_gid,
            )
        self.assertFalse(destination.exists())

    def test_existing_destination_is_never_overwritten(self) -> None:
        with self.assertRaisesRegex(PolicyTrustV2Error, "already exists"):
            self._install(
                self.compiled, self.store, self.project, self.policy_sha256,
                owner_uid=self.owner_uid, operator_gid=self.operator_gid,
            )

    def test_group_world_writable_parent_is_rejected(self) -> None:
        self.parent.chmod(0o770)
        try:
            with self._runtime():
                with self.assertRaisesRegex(PolicyTrustV2Error, "group/world writable"):
                    self._verify(
                        self.store, self.project, self.policy_sha256, self.store_sha256
                    )
        finally:
            self.parent.chmod(0o750)

    def test_store_directory_must_have_exact_immutable_mode(self) -> None:
        self.store.chmod(0o2750)
        try:
            with self._runtime():
                with self.assertRaisesRegex(PolicyTrustV2Error, "immutable mode 2550"):
                    self._verify(
                        self.store, self.project, self.policy_sha256, self.store_sha256
                    )
        finally:
            self._restore_store()

    def test_store_owner_must_be_nonroot_and_distinct_from_runtime(self) -> None:
        if os.geteuid() == 0:
            os.chown(self.store, 0, self.operator_gid)
            try:
                with self._runtime():
                    with self.assertRaisesRegex(PolicyTrustV2Error, "dedicated non-root"):
                        self._verify(
                            self.store, self.project, self.policy_sha256, self.store_sha256
                        )
            finally:
                os.chown(self.store, self.owner_uid, self.operator_gid)
        with self._runtime(uid=self.owner_uid):
            with self.assertRaisesRegex(PolicyTrustV2Error, "runtime identity"):
                self._verify(
                    self.store, self.project, self.policy_sha256, self.store_sha256
                )

    def test_root_runtime_is_refused(self) -> None:
        with self._runtime(uid=0):
            with self.assertRaisesRegex(PolicyTrustV2Error, "refuses the root identity"):
                self._verify(
                    self.store, self.project, self.policy_sha256, self.store_sha256
                )

    def test_parent_owned_by_runtime_identity_is_rejected(self) -> None:
        parent_uid = os.stat(self.parent).st_uid
        if parent_uid == 0:
            if os.geteuid() != 0:
                self.skipTest("cannot change test parent owner to a non-root identity")
            os.chown(self.parent, self.runtime_uid, self.operator_gid)
        try:
            with self._runtime(uid=self.runtime_uid if parent_uid == 0 else parent_uid):
                with self.assertRaisesRegex(PolicyTrustV2Error, "path component is owned"):
                    self._verify(
                        self.store, self.project, self.policy_sha256, self.store_sha256
                    )
        finally:
            if parent_uid == 0:
                os.chown(self.parent, 0, self.operator_gid)

    def test_acl_uncertainty_fails_closed(self) -> None:
        with mock.patch("fvk.policy_trust_v2.os.getxattr", return_value=b"acl-entry"):
            with self._runtime():
                with self.assertRaisesRegex(PolicyTrustV2Error, "extended POSIX ACLs"):
                    self._verify(
                        self.store, self.project, self.policy_sha256, self.store_sha256
                    )

    def test_store_directory_owner_group_must_match_manifest_pin(self) -> None:
        if os.geteuid() != 0:
            self.skipTest("ownership mutation requires root")
        import grp
        import pwd
        agent = pwd.getpwuid(self.agent_uid)
        agent_groups = set(os.getgrouplist(agent.pw_name, agent.pw_gid))
        changed_group = next(
            group.gr_gid for group in grp.getgrall()
            if group.gr_gid > 0 and group.gr_gid != self.operator_gid and group.gr_gid not in agent_groups
        )
        self._writable_store()
        for entry in (self.store, self.store / POLICY_TRUST_V2_MANIFEST, self.store / POLICY_TRUST_V2_COMPILED):
            os.chown(entry, self.owner_uid, changed_group)
        self._restore_store()
        try:
            with self._runtime():
                with self.assertRaisesRegex(PolicyTrustV2Error, "filesystem identity tuple"):
                    self._verify(self.store, self.project, self.policy_sha256, self.store_sha256)
        finally:
            os.chown(self.store, self.owner_uid, self.operator_gid)
            for entry in (self.store / POLICY_TRUST_V2_MANIFEST, self.store / POLICY_TRUST_V2_COMPILED):
                os.chown(entry, self.owner_uid, self.operator_gid)

    def test_agent_owned_parent_directory_is_rejected(self) -> None:
        if os.geteuid() != 0:
            self.skipTest("directory ownership mutation requires root")
        os.chown(self.parent, self.agent_uid, self.operator_gid)
        try:
            with self._runtime():
                with self.assertRaisesRegex(PolicyTrustV2Error, "agent identity"):
                    self._verify(self.store, self.project, self.policy_sha256, self.store_sha256)
        finally:
            os.chown(self.parent, 0, self.operator_gid)

    def test_agent_cannot_belong_to_operator_store_group(self) -> None:
        with mock.patch(
            "fvk.policy_trust_v2.os.getgrouplist",
            return_value=[self.operator_gid],
        ):
            with self.assertRaisesRegex(PolicyTrustV2Error, "must not belong to the operator"):
                self._install(
                    self.compiled,
                    self.parent / "agent-shared-group",
                    self.project,
                    self.policy_sha256,
                    owner_uid=self.owner_uid,
                    operator_gid=self.operator_gid,
                )

    def test_agent_uid_must_be_distinct_from_gateway_runtime(self) -> None:
        with self._runtime():
            with self.assertRaisesRegex(PolicyTrustV2Error, "differ from the gateway"):
                verify_policy_trust_store_v2(
                    self.store, self.project, self.policy_sha256, self.store_sha256, self.runtime_uid
                )

    def test_agent_uid_must_be_distinct_from_operator_owner(self) -> None:
        with self.assertRaisesRegex(PolicyTrustV2Error, "differ from the operator"):
            install_policy_trust_store_v2(
                self.compiled,
                self.parent / "agent-is-operator",
                self.project,
                self.policy_sha256,
                agent_uid=self.owner_uid,
                owner_uid=self.owner_uid,
                operator_gid=self.operator_gid,
            )

    def test_installer_refuses_root_as_store_owner(self) -> None:
        if os.geteuid() != 0:
            self.skipTest("root provisioning path is not available")
        with self.assertRaisesRegex(PolicyTrustV2Error, "non-root integer"):
            self._install(
                self.compiled,
                self.parent / "root-owned-store",
                self.project,
                self.policy_sha256,
                owner_uid=0,
                operator_gid=self.operator_gid,
            )

    def test_unsupported_platform_fails_closed(self) -> None:
        with mock.patch("fvk.policy_trust_v2.sys.platform", "darwin"):
            with self.assertRaisesRegex(PolicyTrustV2Error, "only on Linux"):
                self._verify(
                    self.store, self.project, self.policy_sha256, self.store_sha256
                )

    def test_manifest_schema_is_closed_and_copies_match(self) -> None:
        from jsonschema import Draft202012Validator

        package = PKG_SCHEMA_ROOT / "fvk.policy-trust-manifest.v2.schema.json"
        docs = DOC_SCHEMA_ROOT / "fvk.policy-trust-manifest.v2.schema.json"
        self.assertEqual(package.read_bytes(), docs.read_bytes())
        schema = json.loads(package.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
        manifest = json.loads((self.store / POLICY_TRUST_V2_MANIFEST).read_text(encoding="utf-8"))
        Draft202012Validator(schema).validate(manifest)
        bad = copy.deepcopy(manifest)
        bad["new_field"] = True
        self.assertTrue(list(Draft202012Validator(schema).iter_errors(bad)))

    def test_installed_policy_is_normalized_and_revalidated(self) -> None:
        with self._runtime():
            loaded, report = self._load(
                self.store, self.project, self.policy_sha256, self.store_sha256
            )
        self.assertEqual(policy_digest(loaded), self.policy_sha256)
        self.assertTrue(report["valid"])

    def test_compiled_envelope_must_use_canonical_jcs_bytes(self) -> None:
        noncanonical = self.project / "noncanonical-compiled.json"
        noncanonical.write_text(self.compiled.read_text(encoding="utf-8").replace("{", "{ ", 1), encoding="utf-8")
        destination = self.parent / "noncanonical-store"
        with self.assertRaisesRegex(PolicyTrustV2Error, "canonical JCS"):
            self._install(
                noncanonical, destination, self.project, self.policy_sha256,
                owner_uid=self.owner_uid, operator_gid=self.operator_gid,
            )
        self.assertFalse(destination.exists())

    def test_failed_install_removes_only_its_incomplete_directory(self) -> None:
        destination = self.parent / "interrupted-install"
        with mock.patch("fvk.policy_trust_v2.os.fsync", side_effect=OSError("injected fsync failure")):
            with self.assertRaises(OSError):
                self._install(
                    self.compiled, destination, self.project, self.policy_sha256,
                    owner_uid=self.owner_uid, operator_gid=self.operator_gid,
                )
        self.assertFalse(destination.exists())

    def test_root_cannot_bootstrap_an_unknown_operator_uid_or_group(self) -> None:
        if os.geteuid() != 0:
            self.skipTest("root provisioning path is not available")
        with self.assertRaisesRegex(PolicyTrustV2Error, "existing local accounts"):
            self._install(
                self.compiled, self.parent / "unknown-uid", self.project, self.policy_sha256,
                owner_uid=2147483000, operator_gid=self.operator_gid,
            )
        with self.assertRaisesRegex(PolicyTrustV2Error, "existing local accounts"):
            self._install(
                self.compiled, self.parent / "unknown-gid", self.project, self.policy_sha256,
                owner_uid=self.owner_uid, operator_gid=2147483000,
            )

    def test_manifest_and_compiled_owner_group_mismatch_is_rejected(self) -> None:
        if os.geteuid() != 0:
            self.skipTest("ownership mutation requires root")
        compiled = self.store / POLICY_TRUST_V2_COMPILED
        self._writable_store()
        os.chown(compiled, self.owner_uid + 1, self.operator_gid)
        self._restore_store()
        try:
            with self._runtime():
                with self.assertRaisesRegex(PolicyTrustV2Error, "directory owner"):
                    self._verify(
                        self.store, self.project, self.policy_sha256, self.store_sha256
                    )
        finally:
            os.chown(compiled, self.owner_uid, self.operator_gid)


if __name__ == "__main__":
    unittest.main()
