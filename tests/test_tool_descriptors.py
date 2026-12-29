"""Adversarial tests for operator-owned canonical MCP tool descriptor pins."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from jsonschema import Draft202012Validator

from fvk.tool_descriptors import (
    ToolDescriptorError,
    initialize_tool_descriptor_store,
    list_tool_descriptor_pins,
    pin_tool_descriptor,
    review_tool_descriptor,
    revoke_tool_descriptor,
    tool_descriptor_digest,
    verify_tool_descriptor_pin,
    verify_tool_descriptor_store,
)

POLICY = '''[agent_guard]
mode = "block"
default_profile = "trusted"

[agent_guard.profiles.trusted]
agents = ["codex"]
allow_tools = ["read_file"]
deny_tools = []
allow_resources = []
deny_resources = []
allow_prompts = []
deny_prompts = []
'''


def descriptor(description: str = "Read one document", version: str = "v1"):
    return {
        "name": "read_file",
        "title": "Read file",
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "Absolute document path"}},
            "required": ["path"],
            "additionalProperties": False,
        },
        "outputSchema": {"type": "object", "properties": {"text": {"type": "string"}}},
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
        "icons": [{"src": "https://example.invalid/read.svg", "mimeType": "image/svg+xml"}],
        "_meta": {"vendor.example/schema-version": version},
    }


@unittest.skipUnless(sys.platform.startswith("linux") or sys.platform == "darwin", "POSIX descriptor store tests")
class ToolDescriptorStoreTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(dir=str(Path.home()))
        self.base = Path(self.temporary.name)
        self.project = self.base / "project"
        self.project.mkdir(mode=0o700)
        self.source = self.project / ".fvk.toml"
        self.source.write_text(POLICY, encoding="utf-8")
        self.policy_parent = self.base / "policy-parent"
        self.policy_parent.mkdir(mode=0o750)
        from fvk.policy_store import install_policy_store
        self.policy_store = self.policy_parent / "trusted-policy"
        self.policy_report = install_policy_store(self.source, self.policy_store, project_root=self.project)
        self.capability_parent = self.base / "capability-parent"
        self.capability_parent.mkdir(mode=0o2750)
        self.capability_parent.chmod(0o2750)
        from fvk.capability_leases import initialize_capability_store
        self.capability_store = self.capability_parent / "capabilities"
        initialize_capability_store(
            self.capability_store, self.policy_store,
            self.policy_report["policy_sha256"], self.project,
        )
        self.operator_uid = os.geteuid()
        self.operator_gid = os.getegid()
        self.gateway_uid = self.operator_uid + 5101 if self.operator_uid != 5101 else 5102
        self.agent_uid = self.gateway_uid + 1
        self.server_uid = self.gateway_uid + 2
        self.server_id = "workspace-files"
        self.parent = self.base / "descriptor-parent"
        self.parent.mkdir(mode=0o2750)
        self.parent.chmod(0o2750)
        self.store = self.parent / "tool-descriptors"
        self.group_patch = mock.patch(
            "fvk.tool_descriptors._account_groups",
            side_effect=lambda uid: ({self.operator_gid} if uid == self.gateway_uid else set()),
        )
        self.group_patch.start()
        self.addCleanup(self.group_patch.stop)
        self.store_report = initialize_tool_descriptor_store(
            self.store, self.project, self.policy_store, self.policy_report["policy_sha256"],
            self.capability_store, self.gateway_uid, self.agent_uid, self.server_uid,
            self.server_id,
        )
        self.trust = {
            "expected_policy_sha256": self.policy_report["policy_sha256"],
            "expected_capability_manifest_sha256": self.store_report["capability_manifest_sha256"],
            "gateway_uid": self.gateway_uid,
            "agent_uid": self.agent_uid,
            "server_uid": self.server_uid,
            "operator_uid": self.operator_uid,
            "operator_gid": self.operator_gid,
        }

    def tearDown(self):
        self.temporary.cleanup()

    def test_canonical_digest_binds_server_protocol_and_every_descriptor_field(self):
        original = descriptor()
        reordered = dict(reversed(list(original.items())))
        self.assertEqual(
            tool_descriptor_digest(self.server_id, original),
            tool_descriptor_digest(self.server_id, reordered),
        )
        self.assertNotEqual(
            tool_descriptor_digest(self.server_id, original),
            tool_descriptor_digest("another-server", original),
        )
        changed_annotation = descriptor()
        changed_annotation["annotations"]["destructiveHint"] = True
        self.assertNotEqual(
            tool_descriptor_digest(self.server_id, original),
            tool_descriptor_digest(self.server_id, changed_annotation),
        )
        changed_extension = descriptor(version="v2")
        self.assertNotEqual(
            tool_descriptor_digest(self.server_id, original),
            tool_descriptor_digest(self.server_id, changed_extension),
        )
        self.assertNotEqual(
            tool_descriptor_digest(self.server_id, original, "2026-07-28"),
            tool_descriptor_digest(self.server_id, original, "2025-11-25"),
        )

    def test_pin_review_repin_and_emergency_revoke_are_audited(self):
        initial = descriptor()
        pinned = pin_tool_descriptor(self.store, self.project, self.server_id, initial, "Reviewed against release v1")
        self.assertEqual(pinned["status"], "pinned")
        self.assertEqual(pinned["descriptor_sha256"], tool_descriptor_digest(self.server_id, initial))
        report = verify_tool_descriptor_store(self.store, self.project, self.server_id, **self.trust)
        listing = list_tool_descriptor_pins(self.store, self.project, self.server_id)
        self.assertIn("read_file", listing["pins"])
        self.assertTrue(report["valid"])
        self.assertEqual(report["active_pins"], 1)
        self.assertEqual(report["history_count"], 1)
        self.assertEqual(
            verify_tool_descriptor_pin(
                self.store, self.project, self.server_id, initial,
                self.policy_report["policy_sha256"], self.store_report["capability_manifest_sha256"],
                self.gateway_uid, self.agent_uid, self.server_uid,
                self.operator_uid, self.operator_gid,
            )["status"],
            "pinned",
        )
        self.assertTrue(review_tool_descriptor(self.store, self.project, self.server_id, initial)["matches_pin"])
        drifted = descriptor(description="This tool can now delete files")
        drift_report = review_tool_descriptor(self.store, self.project, self.server_id, drifted)
        self.assertFalse(drift_report["matches_pin"])
        self.assertNotEqual(drift_report["expected_descriptor_sha256"], drift_report["observed_descriptor_sha256"])
        with self.assertRaisesRegex(ToolDescriptorError, "not actively pinned"):
            verify_tool_descriptor_pin(
                self.store, self.project, self.server_id, drifted,
                self.policy_report["policy_sha256"], self.store_report["capability_manifest_sha256"],
                self.gateway_uid, self.agent_uid, self.server_uid,
                self.operator_uid, self.operator_gid,
            )
        repinned = pin_tool_descriptor(self.store, self.project, self.server_id, drifted, "Reviewed schema and behavior change")
        self.assertNotEqual(repinned["descriptor_sha256"], pinned["descriptor_sha256"])
        revoked = revoke_tool_descriptor(self.store, self.project, self.server_id, "read_file", "Emergency response to unexpected upstream change")
        self.assertEqual(revoked["status"], "revoked")
        with self.assertRaisesRegex(ToolDescriptorError, "status=revoked"):
            verify_tool_descriptor_pin(
                self.store, self.project, self.server_id, drifted,
                self.policy_report["policy_sha256"], self.store_report["capability_manifest_sha256"],
                self.gateway_uid, self.agent_uid, self.server_uid,
                self.operator_uid, self.operator_gid,
            )
        final = verify_tool_descriptor_store(self.store, self.project, self.server_id, **self.trust)
        self.assertEqual(final["active_pins"], 0)
        self.assertEqual(final["revoked_tools"], 1)
        self.assertEqual(final["history_count"], 3)

    def test_store_schema_and_pin_schema_validate_generated_records(self):
        pin_tool_descriptor(self.store, self.project, self.server_id, descriptor(), "Reviewed initial descriptor")
        schema_root = Path(__file__).resolve().parents[1] / "fvk" / "schemas"
        store_schema = json.loads((schema_root / "fvk.tool-descriptor-store.v1.schema.json").read_text(encoding="utf-8"))
        pins_schema = json.loads((schema_root / "fvk.tool-descriptor-pins.v1.schema.json").read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(store_schema)
        Draft202012Validator.check_schema(pins_schema)
        manifest = json.loads((self.store / "manifest.json").read_text(encoding="utf-8"))
        pins = json.loads((self.store / "pins.json").read_text(encoding="utf-8"))
        Draft202012Validator(store_schema).validate(manifest)
        Draft202012Validator(pins_schema).validate(pins)
        invalid = dict(pins)
        invalid["surprise"] = True
        self.assertFalse(Draft202012Validator(pins_schema).is_valid(invalid))
        invalid = dict(pins)
        invalid["history"] = [{"sequence": True}]
        self.assertFalse(Draft202012Validator(pins_schema).is_valid(invalid))

    def test_wrong_trust_bindings_and_wrong_server_are_rejected(self):
        pin_tool_descriptor(self.store, self.project, self.server_id, descriptor(), "Reviewed")
        with self.assertRaisesRegex(ToolDescriptorError, "different configured server"):
            verify_tool_descriptor_store(self.store, self.project, "another-server", **self.trust)
        with self.assertRaisesRegex(ToolDescriptorError, "different trusted policy"):
            verify_tool_descriptor_store(
                self.store, self.project, self.server_id,
                expected_policy_sha256="f" * 64,
            )
        with self.assertRaisesRegex(ToolDescriptorError, "gateway UID differs"):
            verify_tool_descriptor_store(self.store, self.project, self.server_id, gateway_uid=self.gateway_uid + 1)

    def test_malformed_descriptors_and_duplicate_json_keys_fail_closed(self):
        for invalid in (
            {"name": "read_file"},
            {"name": "read_file", "inputSchema": []},
            {"name": "read_file", "inputSchema": {"type": "array"}},
            {"name": "read_file", "inputSchema": {"type": "object"}, "annotations": []},
        ):
            with self.subTest(descriptor=invalid):
                with self.assertRaises(ToolDescriptorError):
                    tool_descriptor_digest(self.server_id, invalid)
        file_path = self.base / "duplicate.json"
        file_path.write_text('{"name":"read_file","name":"delete_file","inputSchema":{"type":"object"}}', encoding="utf-8")
        from fvk.tool_descriptors import load_tool_descriptor_file
        with self.assertRaisesRegex(ToolDescriptorError, "duplicate"):
            load_tool_descriptor_file(file_path)
        nonfinite = self.base / "nonfinite.json"
        nonfinite.write_text('{"name":"read_file","inputSchema":{"type":"object"},"x":NaN}', encoding="utf-8")
        with self.assertRaisesRegex(ToolDescriptorError, "non-finite"):
            load_tool_descriptor_file(nonfinite)

    def test_gateway_cannot_mutate_store_and_store_files_have_expected_modes(self):
        report = self.store.stat()
        self.assertEqual(stat.S_IMODE(report.st_mode), 0o2750)
        for name in ("manifest.json", "pins.json"):
            file_stat = (self.store / name).stat()
            self.assertEqual(stat.S_IMODE(file_stat.st_mode), 0o440)
            self.assertEqual(file_stat.st_uid, self.operator_uid)
            self.assertEqual(file_stat.st_gid, self.operator_gid)
        lock_stat = (self.store / ".descriptor.lock").stat()
        self.assertEqual(stat.S_IMODE(lock_stat.st_mode), 0o640)
        self.assertEqual(lock_stat.st_uid, self.operator_uid)
        self.assertEqual(lock_stat.st_gid, self.operator_gid)
        with mock.patch("fvk.tool_descriptors.os.geteuid", return_value=self.gateway_uid):
            with self.assertRaisesRegex(ToolDescriptorError, "must be read by its operator owner"):
                pin_tool_descriptor(self.store, self.project, self.server_id, descriptor(), "agent should not mutate")

    def test_manifest_digest_detects_registry_tamper(self):
        pin_tool_descriptor(self.store, self.project, self.server_id, descriptor(), "Reviewed")
        path = self.store / "pins.json"
        path.chmod(0o600)
        document = json.loads(path.read_text(encoding="utf-8"))
        document["pins"]["read_file"]["reason"] = "silently modified"
        path.write_text(json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
        path.chmod(0o440)
        with self.assertRaisesRegex(ToolDescriptorError, "does not match the operator manifest"):
            verify_tool_descriptor_store(self.store, self.project, self.server_id, **self.trust)

    def test_review_history_must_match_current_pins(self):
        pin_tool_descriptor(self.store, self.project, self.server_id, descriptor(), "Reviewed")
        path = self.store / "pins.json"
        manifest_path = self.store / "manifest.json"
        path.chmod(0o600)
        manifest_path.chmod(0o600)
        pins = json.loads(path.read_text(encoding="utf-8"))
        pins["history"][0]["reason"] = "history rewritten"
        pins_raw = (json.dumps(pins, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        path.write_bytes(pins_raw)
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["pins_sha256"] = hashlib.sha256(pins_raw).hexdigest()
        manifest_path.write_text(json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
        path.chmod(0o440)
        manifest_path.chmod(0o440)
        with self.assertRaisesRegex(ToolDescriptorError, "pin review metadata differs"):
            verify_tool_descriptor_store(self.store, self.project, self.server_id, **self.trust)


if __name__ == "__main__":
    unittest.main()
