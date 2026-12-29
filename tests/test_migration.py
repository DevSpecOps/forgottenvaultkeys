"""Safety and compatibility tests for dry-run v1 policy migration plans."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator

from fvk.migration import (
    PolicyMigrationError,
    build_migration_plan,
    write_migration_plan,
)

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "fvk" / "schemas" / "fvk.policy-migration-plan.v1.schema.json"


class PolicyMigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.source = self.root / ".fvk.toml"

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _validate_schema(self, report):
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
        Draft202012Validator(schema).validate(report)

    def test_absent_v1_policy_reports_implicit_wildcards_without_granting_capabilities(self):
        self.source.write_text("# no explicit agent_guard table\n", encoding="utf-8")
        report = build_migration_plan(self.source)
        self._validate_schema(report)
        self.assertFalse(report["executable"])
        self.assertEqual(report["target"]["status"], "not_generated")
        self.assertEqual(report["compatibility"]["mode"], "review-deny-default")
        self.assertGreater(report["summary"]["critical_warnings"], 0)
        self.assertGreater(report["summary"]["implicit_default_fields"], 0)
        self.assertTrue(any(item["code"] == "implicit_agent_guard_section" for item in report["warnings"]))
        self.assertTrue(all(action["status"] == "not-expandable-without-catalogue" for action in report["profiles"][0]["candidate_actions"]))

    def test_explicit_v1_patterns_distinguish_exact_candidates_from_wildcards(self):
        self.source.write_text(
            '[agent_guard]\nmode = "block"\ndefault_profile = "review"\n'
            '[agent_guard.profiles.review]\n'
            'agents = ["reviewer-*"]\n'
            'allow_tools = ["read_file", "search_*"]\n'
            'deny_tools = ["delete_*"]\n'
            'allow_resources = ["file:///workspace/docs/*"]\n'
            'deny_resources = []\n'
            'allow_prompts = ["summarize"]\n'
            'deny_prompts = []\n',
            encoding="utf-8",
        )
        report = build_migration_plan(self.source)
        self._validate_schema(report)
        profile = report["profiles"][0]
        exact = [item for item in profile["candidate_actions"] if item["status"] == "exact-target-review-required"]
        wildcard = [item for item in profile["candidate_actions"] if item["status"] == "not-expandable-without-catalogue"]
        self.assertEqual({item["target"] for item in exact}, {"read_file", "summarize"})
        self.assertEqual({item["target_pattern"] for item in wildcard}, {"search_*", "file:///workspace/docs/*"})
        self.assertIn("deny_tools", profile["effective_patterns"]["deny"])
        self.assertFalse(report["compatibility"]["runtime_compatibility_enabled"])

    def test_warn_and_audit_modes_are_reported_as_compatibility_gaps(self):
        self.source.write_text(
            '[agent_guard]\nmode = "warn"\ndefault_profile = "default"\n'
            '[agent_guard.profiles.default]\n'
            'agents = ["*"]\nallow_tools = ["read_file"]\nallow_resources = []\nallow_prompts = []\n',
            encoding="utf-8",
        )
        report = build_migration_plan(self.source)
        profile = report["profiles"][0]
        self.assertTrue(any(item["code"] == "non_blocking_legacy_mode" for item in profile["warnings"]))

    def test_explicit_acceptance_only_marks_review_mode_and_does_not_enable_runtime_compatibility(self):
        self.source.write_text(
            '[agent_guard]\nmode = "block"\ndefault_profile = "default"\n'
            '[agent_guard.profiles.default]\n'
            'agents = ["codex"]\nallow_tools = ["read_file"]\nallow_resources = []\nallow_prompts = []\n',
            encoding="utf-8",
        )
        report = build_migration_plan(self.source, accept_legacy_semantics=True)
        self._validate_schema(report)
        self.assertEqual(report["compatibility"]["mode"], "legacy-semantics-review-requested")
        self.assertTrue(report["compatibility"]["legacy_semantics_requested"])
        self.assertFalse(report["compatibility"]["runtime_compatibility_enabled"])
        self.assertFalse(report["executable"])

    def test_write_requires_explicit_acceptance_and_never_overwrites(self):
        self.source.write_text(
            '[agent_guard]\nmode = "block"\ndefault_profile = "default"\n'
            '[agent_guard.profiles.default]\n'
            'agents = ["codex"]\nallow_tools = ["read_file"]\nallow_resources = []\nallow_prompts = []\n',
            encoding="utf-8",
        )
        output = self.root / "migration-plan.json"
        with self.assertRaises(PolicyMigrationError):
            write_migration_plan(self.source, output, accept_legacy_semantics=False)
        written = write_migration_plan(self.source, output, accept_legacy_semantics=True)
        self.assertTrue(output.is_file())
        self.assertEqual(written["plan"]["executable"], False)
        self._validate_schema(json.loads(output.read_text(encoding="utf-8")))
        if os.name == "posix":
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(PolicyMigrationError):
            write_migration_plan(self.source, output, accept_legacy_semantics=True)
        self.assertTrue(output.is_file(), "an existing migration artifact must never be deleted on EEXIST")
        self.assertEqual(json.loads(output.read_text(encoding="utf-8"))["schema"], "fvk.policy-migration-plan.v1")

    def test_source_symlink_and_symlinked_destination_are_rejected(self):
        self.source.write_text("[agent_guard]\nmode = \"block\"\n", encoding="utf-8")
        source_link = self.root / "source-link.toml"
        source_link.symlink_to(self.source)
        with self.assertRaises(PolicyMigrationError):
            build_migration_plan(source_link)
        output_link = self.root / "out.json"
        output_link.symlink_to(self.source)
        with self.assertRaises(PolicyMigrationError):
            write_migration_plan(self.source, output_link, accept_legacy_semantics=True)

    def test_source_must_be_named_fvk_toml_and_bounded(self):
        wrong_name = self.root / "policy.toml"
        wrong_name.write_text("[agent_guard]\nmode = \"block\"\n", encoding="utf-8")
        with self.assertRaises(PolicyMigrationError):
            build_migration_plan(wrong_name)
        self.source.write_bytes(b"#" + b"x" * (1_000_001))
        with self.assertRaises(PolicyMigrationError):
            build_migration_plan(self.source)


if __name__ == "__main__":
    unittest.main()
