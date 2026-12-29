"""CLI integration tests for migration and remediation planning commands."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from fvk.scanner import main


class MigrationRemediationCLITests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        (self.root / ".fvk.toml").write_text(
            '[agent_guard]\nmode = "block"\ndefault_profile = "default"\n'
            '[agent_guard.profiles.default]\n'
            'agents = ["codex"]\nallow_tools = ["read_file"]\nallow_resources = []\nallow_prompts = []\n',
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _invoke(self, arguments):
        output = io.StringIO()
        with redirect_stdout(output):
            try:
                main(arguments)
            except SystemExit as exc:
                return int(exc.code), output.getvalue()
        return 0, output.getvalue()

    def test_policy_migrate_defaults_to_non_executable_json_dry_run(self):
        code, output = self._invoke(["policy", "migrate", "--from-v1", str(self.root / ".fvk.toml"), "--json"])
        self.assertEqual(code, 0)
        report = json.loads(output)
        self.assertEqual(report["schema"], "fvk.policy-migration-plan.v1")
        self.assertFalse(report["executable"])
        self.assertFalse(report["compatibility"]["runtime_compatibility_enabled"])

    def test_policy_migrate_human_summary_is_rendered(self):
        code, output = self._invoke(["policy", "migrate", "--from-v1", str(self.root / ".fvk.toml")])
        self.assertEqual(code, 0)
        self.assertIn("[FVK POLICY MIGRATION]", output)
        self.assertIn("executable=False", output)
        self.assertIn("Target capability lease: not generated", output)

    def test_policy_migrate_requires_explicit_legacy_acceptance_to_write(self):
        output = self.root / "migration.json"
        code, _ = self._invoke([
            "policy", "migrate", "--from-v1", str(self.root / ".fvk.toml"),
            "--out", str(output), "--json",
        ])
        self.assertEqual(code, 2)
        self.assertFalse(output.exists())
        code, rendered = self._invoke([
            "policy", "migrate", "--from-v1", str(self.root / ".fvk.toml"),
            "--out", str(output), "--accept-legacy-semantics", "--json",
        ])
        self.assertEqual(code, 0)
        self.assertTrue(output.is_file())
        report = json.loads(rendered)
        self.assertFalse(report["executable"])
        self.assertTrue(report["compatibility"]["legacy_semantics_requested"])

    def test_remediate_plan_json_cli_does_not_disclose_detected_value(self):
        marker = "sk-proj-"
        exposed = marker + ("A" * 40)
        target = self.root / "settings.py"
        target.write_text('API_TOKEN = "' + exposed + '"\n', encoding="utf-8")
        from fvk.config import load_config
        from fvk.scanner import scan_directory

        finding = next(
            item for item in scan_directory(self.root, workers=1, config=load_config(self.root))
            if item["rule_id"] == "FVK-003"
        )
        code, output = self._invoke([
            "remediate", "plan", finding["finding_id"], "--root", str(self.root), "--json",
        ])
        self.assertEqual(code, 0)
        self.assertNotIn(exposed, output)
        report = json.loads(output)
        self.assertEqual(report["schema"], "fvk.remediation-plan.v1")
        self.assertFalse(report["sensitive_value_included"])
        self.assertEqual(report["automated_actions_performed"], [])
        code, human_output = self._invoke([
            "remediate", "plan", finding["finding_id"], "--root", str(self.root),
        ])
        self.assertEqual(code, 0)
        self.assertIn("[FVK REMEDIATION PLAN]", human_output)
        self.assertNotIn(exposed, human_output)


if __name__ == "__main__":
    unittest.main()
