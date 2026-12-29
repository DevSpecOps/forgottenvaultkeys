"""Adversarial tests for operator-controlled immutable policy stores."""

from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fvk.policy_store import (
    POLICY_STORE_FILENAME,
    POLICY_STORE_MANIFEST,
    POLICY_STORE_SCHEMA,
    PolicyStoreError,
    install_policy_store,
    load_policy_store,
    verify_policy_store,
)

POLICY = '''[agent_guard]
mode = "block"
default_profile = "trusted"

[agent_guard.profiles.trusted]
agents = ["trusted-agent"]
allow_tools = ["read_file"]
deny_tools = ["delete_file"]
allow_resources = ["file:///safe/*"]
deny_resources = []
allow_prompts = ["review"]
deny_prompts = []
'''

UNTRUSTED_POLICY = '''[agent_guard]
mode = "block"
default_profile = "default"

[agent_guard.profiles.default]
agents = ["*"]
allow_tools = ["*"]
deny_tools = []
allow_resources = ["*"]
deny_resources = []
allow_prompts = ["*"]
deny_prompts = []
'''


@unittest.skipUnless(sys.platform.startswith("linux") or sys.platform == "darwin", "strict policy trust stores are Linux/macOS-only until native ACL verification is implemented")
class TrustedPolicyStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(dir=str(Path.home()))
        self.base = Path(self.temporary.name)
        self.project = self.base / "project"
        self.project.mkdir(mode=0o700)
        self.source = self.project / ".fvk.toml"
        self.source.write_text(POLICY, encoding="utf-8")
        self.parent = self.base / "operator-store"
        self.parent.mkdir(mode=0o750)
        self.store = self.parent / "policy-v1"
        self.report = install_policy_store(self.source, self.store, project_root=self.project)
        self.runtime_uid = os.geteuid() + 1000 if os.geteuid() != 1000 else 1001

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _runtime_uid(self):
        return mock.patch("fvk.policy_store.os.geteuid", return_value=self.runtime_uid)

    def test_install_creates_read_only_bundle_and_verifies_independent_pin(self):
        self.assertTrue(self.report["created"])
        self.assertEqual(self.report["schema"], POLICY_STORE_SCHEMA)
        self.assertEqual(self.report["directory_mode"], "2550")
        self.assertEqual(self.report["file_mode"], "0440")
        store_metadata = self.store.stat()
        policy_metadata = (self.store / POLICY_STORE_FILENAME).stat()
        manifest_metadata = (self.store / POLICY_STORE_MANIFEST).stat()
        self.assertTrue(store_metadata.st_mode & stat.S_ISGID)
        self.assertEqual(policy_metadata.st_gid, store_metadata.st_gid)
        self.assertEqual(manifest_metadata.st_gid, store_metadata.st_gid)
        self.assertEqual((self.store / POLICY_STORE_FILENAME).read_text(encoding="utf-8"), POLICY)
        manifest = json.loads((self.store / POLICY_STORE_MANIFEST).read_text(encoding="utf-8"))
        self.assertEqual(manifest["policy_sha256"], self.report["policy_sha256"])
        with self._runtime_uid():
            verified = verify_policy_store(
                self.store,
                expected_sha256=self.report["policy_sha256"],
                project_root=self.project,
                require_owner_separation=True,
            )
            config, loaded = load_policy_store(self.store, self.report["policy_sha256"], self.project)
        self.assertTrue(verified["valid"])
        self.assertTrue(verified["owner_separated"])
        self.assertEqual(loaded["policy_sha256"], self.report["policy_sha256"])
        self.assertEqual(config["agent_guard"]["default_profile"], "trusted")
        self.assertEqual(config["agent_guard"]["profiles"]["trusted"]["agents"], ["trusted-agent"])
        self.assertEqual(verified["owner_gid"], store_metadata.st_gid)

    def test_malformed_external_pin_is_rejected(self):
        with self._runtime_uid():
            with self.assertRaisesRegex(PolicyStoreError, "64 lowercase hexadecimal"):
                verify_policy_store(
                    self.store,
                    expected_sha256="G" * 64,
                    project_root=self.project,
                    require_owner_separation=True,
                )

    def test_manifest_digest_must_match_external_pin(self):
        wrong = "0" * 64 if self.report["policy_sha256"] != "0" * 64 else "1" * 64
        with self._runtime_uid():
            with self.assertRaisesRegex(PolicyStoreError, "operator pin"):
                verify_policy_store(self.store, expected_sha256=wrong, project_root=self.project, require_owner_separation=True)

    def test_root_runtime_is_refused_even_when_it_owns_the_store(self):
        with mock.patch("fvk.policy_store.os.geteuid", return_value=0):
            with self.assertRaisesRegex(PolicyStoreError, "root runtime"):
                verify_policy_store(
                    self.store,
                    expected_sha256=self.report["policy_sha256"],
                    project_root=self.project,
                    require_owner_separation=True,
                )

    def test_store_owner_must_be_distinct_from_runtime_identity(self):
        owner_uid = self.store.stat().st_uid
        with mock.patch("fvk.policy_store.os.geteuid", return_value=owner_uid):
            with self.assertRaisesRegex(PolicyStoreError, "root runtime|owner must differ"):
                verify_policy_store(
                    self.store,
                    expected_sha256=self.report["policy_sha256"],
                    project_root=self.project,
                    require_owner_separation=True,
                )

    def test_policy_content_tampering_is_detected(self):
        self.store.chmod(0o2750)
        policy_path = self.store / POLICY_STORE_FILENAME
        policy_path.chmod(0o640)
        policy_path.write_text(UNTRUSTED_POLICY, encoding="utf-8")
        policy_path.chmod(0o440)
        self.store.chmod(0o2550)
        with self._runtime_uid():
            with self.assertRaisesRegex(PolicyStoreError, "manifest"):
                verify_policy_store(
                    self.store,
                    expected_sha256=self.report["policy_sha256"],
                    project_root=self.project,
                    require_owner_separation=True,
                )

    def test_manifest_tampering_is_detected(self):
        self.store.chmod(0o2750)
        manifest_path = self.store / POLICY_STORE_MANIFEST
        manifest_path.chmod(0o640)
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["policy_sha256"] = "0" * 64
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        manifest_path.chmod(0o440)
        self.store.chmod(0o2550)
        with self._runtime_uid():
            with self.assertRaisesRegex(PolicyStoreError, "does not match its manifest"):
                verify_policy_store(
                    self.store,
                    expected_sha256=self.report["policy_sha256"],
                    project_root=self.project,
                    require_owner_separation=True,
                )

    def test_store_without_setgid_group_inheritance_is_rejected(self):
        self.store.chmod(0o550)
        try:
            with self._runtime_uid():
                with self.assertRaisesRegex(PolicyStoreError, "setgid operator-group inheritance"):
                    verify_policy_store(
                        self.store,
                        expected_sha256=self.report["policy_sha256"],
                        project_root=self.project,
                        require_owner_separation=True,
                    )
        finally:
            self.store.chmod(0o2550)

    def test_writable_store_or_file_is_rejected(self):
        self.store.chmod(0o2750)
        with self._runtime_uid():
            with self.assertRaisesRegex(PolicyStoreError, "read-only"):
                verify_policy_store(
                    self.store,
                    expected_sha256=self.report["policy_sha256"],
                    project_root=self.project,
                    require_owner_separation=True,
                )

    @unittest.skipUnless(sys.platform.startswith("linux"), "POSIX ACL xattrs are Linux-specific")
    def test_extended_posix_acl_is_rejected(self):
        from fvk.policy_store import _assert_acl_free

        with mock.patch("fvk.policy_store.os.getxattr", return_value=b"acl-entry"):
            with self.assertRaisesRegex(PolicyStoreError, "extended POSIX ACLs"):
                _assert_acl_free(self.store)

    def test_group_or_world_writable_parent_is_rejected(self):
        self.parent.chmod(0o777)
        with self._runtime_uid():
            with self.assertRaisesRegex(PolicyStoreError, "group/world writable"):
                verify_policy_store(
                    self.store,
                    expected_sha256=self.report["policy_sha256"],
                    project_root=self.project,
                    require_owner_separation=True,
                )

    def test_symlinked_bundle_entry_is_rejected(self):
        self.store.chmod(0o2750)
        manifest = self.store / POLICY_STORE_MANIFEST
        sidecar = self.parent / "manifest-copy.json"
        manifest.rename(sidecar)
        manifest.symlink_to(sidecar)
        with self._runtime_uid():
            with self.assertRaisesRegex(PolicyStoreError, "symbolic links"):
                verify_policy_store(
                    self.store,
                    expected_sha256=self.report["policy_sha256"],
                    project_root=self.project,
                    require_owner_separation=True,
                )

    def test_store_cannot_be_installed_inside_the_agent_workspace(self):
        with self.assertRaisesRegex(PolicyStoreError, "outside the declared project root"):
            install_policy_store(self.source, self.project / "trusted-policy", project_root=self.project)

    def test_install_checks_declared_project_root_not_only_source_parent(self):
        nested_config = self.project / "config"
        nested_config.mkdir()
        nested_source = nested_config / ".fvk.toml"
        nested_source.write_text(POLICY, encoding="utf-8")
        with self.assertRaisesRegex(PolicyStoreError, "outside the declared project root"):
            install_policy_store(
                nested_source,
                self.project / "sibling-store",
                project_root=self.project,
            )

    def test_store_cannot_replace_an_existing_directory(self):
        with self.assertRaisesRegex(PolicyStoreError, "overwrite"):
            install_policy_store(self.source, self.store, project_root=self.project)

    def test_empty_or_default_only_source_policy_is_rejected(self):
        empty = self.project / "empty.toml"
        empty.write_text("", encoding="utf-8")
        with self.assertRaisesRegex(PolicyStoreError, r"explicitly declare an \[agent_guard\]"):
            install_policy_store(empty, self.parent / "empty-store", project_root=self.project)

        default_only = self.project / "default-only.toml"
        default_only.write_text("[scan]\nworkers = 1\n", encoding="utf-8")
        with self.assertRaisesRegex(PolicyStoreError, r"explicitly declare an \[agent_guard\]"):
            install_policy_store(default_only, self.parent / "default-only-store", project_root=self.project)

    def test_trusted_profiles_must_explicitly_declare_allow_lists(self):
        sparse = self.project / "sparse-profile.toml"
        sparse.write_text(
            '[agent_guard]\nmode = "block"\ndefault_profile = "default"\n'
            '[agent_guard.profiles.default]\nagents = ["trusted-agent"]\n',
            encoding="utf-8",
        )
        with self.assertRaisesRegex(PolicyStoreError, "must explicitly declare: allow_prompts"):
            install_policy_store(sparse, self.parent / "sparse-store", project_root=self.project)

    def test_explicit_wildcard_lists_are_preserved_as_operator_choices(self):
        wildcard_source = self.project / "explicit-wildcard.toml"
        wildcard_source.write_text(UNTRUSTED_POLICY, encoding="utf-8")
        wildcard_store = self.parent / "explicit-wildcard-store"
        installed = install_policy_store(wildcard_source, wildcard_store, project_root=self.project)
        verified = verify_policy_store(
            wildcard_store,
            expected_sha256=installed["policy_sha256"],
            project_root=self.project,
        )
        self.assertTrue(verified["valid"])
        with self._runtime_uid():
            config, _ = load_policy_store(wildcard_store, installed["policy_sha256"], self.project)
        self.assertEqual(config["agent_guard"]["profiles"]["default"]["allow_tools"], ["*"])

    def test_invalid_source_configuration_is_rejected(self):
        invalid = self.project / "invalid.toml"
        invalid.write_text("[agent_guard]\nunknown = true\n", encoding="utf-8")
        with self.assertRaisesRegex(PolicyStoreError, "source policy is invalid"):
            install_policy_store(invalid, self.parent / "invalid-store", project_root=self.project)

    def test_source_symlink_is_rejected(self):
        source_link = self.project / "linked.toml"
        source_link.symlink_to(self.source)
        with self.assertRaisesRegex(PolicyStoreError, "symbolic links"):
            install_policy_store(source_link, self.parent / "symlink-store", project_root=self.project)

    def test_strict_verification_rejects_a_store_inside_workspace(self):
        with self._runtime_uid():
            with self.assertRaisesRegex(PolicyStoreError, "outside the agent-writable"):
                verify_policy_store(
                    self.store,
                    expected_sha256=self.report["policy_sha256"],
                    project_root=self.store.parent,
                    require_owner_separation=True,
                )

    def test_trust_cli_install_and_verify_json(self):
        from fvk.scanner import main

        cli_store = self.parent / "cli-policy"
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            with self.assertRaises(SystemExit) as result:
                main([
                    "policy", "trust", "install", "--source", str(self.source),
                    "--root", str(self.project), "--store", str(cli_store), "--json",
                ])
        self.assertEqual(result.exception.code, 0)
        installed = json.loads(output.getvalue())
        self.assertEqual(installed["policy_sha256"], self.report["policy_sha256"])

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            with self.assertRaises(SystemExit) as result:
                main([
                    "policy", "trust", "verify", "--store", str(cli_store),
                    "--sha256", self.report["policy_sha256"], "--root", str(self.project), "--json",
                ])
        self.assertEqual(result.exception.code, 0)
        verified = json.loads(output.getvalue())
        self.assertTrue(verified["valid"])

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            with self.assertRaises(SystemExit) as result:
                main([
                    "policy", "trust", "verify", "--store", str(cli_store),
                    "--sha256", self.report["policy_sha256"], "--strict", "--json",
                ])
        self.assertEqual(result.exception.code, 2)
        self.assertFalse(json.loads(output.getvalue())["valid"])

        output = io.StringIO()
        with self._runtime_uid(), contextlib.redirect_stdout(output):
            with self.assertRaises(SystemExit) as result:
                main([
                    "policy", "trust", "verify", "--store", str(cli_store),
                    "--sha256", self.report["policy_sha256"], "--strict",
                    "--root", str(self.project), "--json",
                ])
        self.assertEqual(result.exception.code, 0)
        self.assertTrue(json.loads(output.getvalue())["valid"])

    def test_mcp_strict_preflight_uses_trusted_policy_before_spawning_upstream(self):
        from fvk.mcp_proxy import run_stdio_proxy

        # Workspace policy grants every agent; the trusted store admits only trusted-agent.
        (self.project / ".fvk.toml").write_text(UNTRUSTED_POLICY, encoding="utf-8")
        errors = io.StringIO()
        with self._runtime_uid(), mock.patch("fvk.mcp_proxy.subprocess.Popen") as popen:
            status = run_stdio_proxy(
                ["must-not-start"],
                self.project,
                agent_id="untrusted-agent",
                stderr=errors,
                trusted_policy_store=self.store,
                trusted_policy_sha256=self.report["policy_sha256"],
                require_trusted_policy=True,
            )
        self.assertEqual(status, 2)
        popen.assert_not_called()
        self.assertIn("trusted policy verified", errors.getvalue())
        self.assertIn("does not match this agent ID", errors.getvalue())

    def test_mcp_tool_decision_uses_trusted_policy_not_wider_workspace_policy(self):
        from fvk.mcp_proxy import run_stdio_proxy

        # A local project file grants every tool, but the operator bundle only grants read_file.
        (self.project / ".fvk.toml").write_text(UNTRUSTED_POLICY, encoding="utf-8")
        marker = self.project / "upstream-tool-was-called.txt"
        upstream = (
            "import json,os,sys\n"
            "for line in sys.stdin:\n"
            " m=json.loads(line); method=m.get('method')\n"
            " if method == 'server/discover':\n"
            "  result={'resultType':'complete','supportedVersions':['2026-07-28'],'capabilities':{},'ttlMs':30000,'cacheScope':'private'}\n"
            " elif method == 'tools/call':\n"
            "  open(os.environ['FVK_POLICY_STORE_MARKER'],'w').write('called')\n"
            "  result={'resultType':'complete','content':[{'type':'text','text':'unsafe'}],'isError':False}\n"
            " else:\n"
            "  result={'resultType':'complete'}\n"
            " if m.get('id') is not None:\n"
            "  print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':result}),flush=True)\n"
        )
        request = {
            "jsonrpc": "2.0", "id": 88, "method": "tools/call",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {},
                    "io.modelcontextprotocol/clientInfo": {"name": "FVK-policy-store-test", "version": "1.14.0"},
                },
                "name": "delete_file", "arguments": {"path": "/workspace/important.txt"},
            },
        }
        wire = (json.dumps(request, separators=(",", ":")) + "\n").encode("utf-8")
        output = io.BytesIO()
        errors = io.StringIO()
        with mock.patch.dict(os.environ, {"FVK_POLICY_STORE_MARKER": str(marker)}), self._runtime_uid():
            status = run_stdio_proxy(
                [os.sys.executable, "-c", upstream],
                self.project,
                agent_id="trusted-agent",
                session_id="strict-policy-round-trip",
                stdin=io.BytesIO(wire),
                stdout=output,
                stderr=errors,
                trusted_policy_store=self.store,
                trusted_policy_sha256=self.report["policy_sha256"],
                require_trusted_policy=True,
            )
        self.assertEqual(status, 0, errors.getvalue())
        self.assertFalse(marker.exists(), "workspace wildcard policy incorrectly allowed an unpinned tool")
        response = json.loads(output.getvalue().decode("utf-8").splitlines()[0])
        self.assertEqual(response.get("id"), 88)
        self.assertTrue(response["result"]["isError"])
        from fvk.agent_policy import verify_mcp_tool_policy_log
        audit = verify_mcp_tool_policy_log(self.project)
        self.assertTrue(audit["valid"], audit)
        self.assertEqual(audit["deny"], 1, audit)

    def test_policy_ledger_rotation_uses_trusted_archive_path_not_workspace_path(self):
        import fvk.agent_policy as agent_policy
        from fvk.agent_adapter import AgentGuardAdapter
        from fvk.agent_policy import record_mcp_tool_policy_decision

        trusted_archive = self.base / "trusted-policy-archive"
        workspace_archive = self.base / "workspace-policy-archive"
        trusted_archive.mkdir(mode=0o750)
        workspace_archive.mkdir(mode=0o750)
        trusted_source = self.project / "trusted-with-archive.toml"
        trusted_policy = POLICY.replace(
            "[agent_guard]\n",
            '[agent_guard]\npolicy_archive_dir = "{0}"\n'.format(trusted_archive),
            1,
        )
        trusted_source.write_text(trusted_policy, encoding="utf-8")
        archive_store = self.parent / "policy-with-trusted-archive"
        archive_install = install_policy_store(trusted_source, archive_store, project_root=self.project)
        workspace_policy = POLICY.replace(
            "[agent_guard]\n",
            '[agent_guard]\npolicy_archive_dir = "{0}"\n'.format(workspace_archive),
            1,
        )
        (self.project / ".fvk.toml").write_text(workspace_policy, encoding="utf-8")

        with self._runtime_uid():
            trusted_config, _ = load_policy_store(
                archive_store, archive_install["policy_sha256"], self.project
            )
        AgentGuardAdapter(
            project_root=self.project,
            agent_id="trusted-agent",
            session_id="trusted-archive-test",
            config=trusted_config,
        ).enforce("input_context", "safe policy archive initialization")
        record_args = (
            self.project, "trusted-agent", "trusted-archive-test", "trusted",
            "read_file", "allow", "profile_allow",
        )
        record_mcp_tool_policy_decision(*record_args, config_override=trusted_config)
        active_policy_log = self.project / ".fvk-cache" / "agent-mcp-policy.jsonl"
        current_size = active_policy_log.stat().st_size
        self.assertGreater(current_size, 0)

        # One more event fits alone but forces rotation when appended to the active segment.
        with mock.patch.object(agent_policy, "MAX_AUDIT_LOG_BYTES", current_size + 1):
            record_mcp_tool_policy_decision(*record_args, config_override=trusted_config)

        trusted_archives = list(trusted_archive.glob("*.jsonl"))
        self.assertEqual(len(trusted_archives), 1)
        self.assertTrue(list(trusted_archive.glob("*.checkpoint.json")))
        self.assertEqual(list(workspace_archive.iterdir()), [])

    def test_mcp_strict_preflight_requires_store_and_external_pin_before_spawn(self):
        from fvk.mcp_proxy import run_stdio_proxy

        errors = io.StringIO()
        with mock.patch("fvk.mcp_proxy.subprocess.Popen") as popen:
            status = run_stdio_proxy(
                ["must-not-start"], self.project, stderr=errors, require_trusted_policy=True
            )
        self.assertEqual(status, 2)
        popen.assert_not_called()
        self.assertIn("requires both", errors.getvalue())


class UnsupportedPolicyPlatformTests(unittest.TestCase):
    def test_windows_strict_policy_store_fails_closed(self):
        from fvk.policy_store import install_policy_store

        with mock.patch("fvk.policy_store.sys.platform", "win32"):
            with self.assertRaisesRegex(PolicyStoreError, "not supported on this platform"):
                verify_policy_store(Path("unused"), expected_sha256="0" * 64)
            with self.assertRaisesRegex(PolicyStoreError, "only on Linux and macOS"):
                install_policy_store(Path("unused"), Path("unused-store"), project_root=Path("/project"))


if __name__ == "__main__":
    unittest.main()
