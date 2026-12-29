"""Secret-disclosure and non-destructive behavior tests for remediation plans."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator

from fvk.config import load_config
from fvk.remediation import RemediationPlanError, build_remediation_plan
from fvk.scanner import scan_directory

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "fvk" / "schemas" / "fvk.remediation-plan.v1.schema.json"


class RemediationPlanTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        (self.root / ".fvk.toml").write_text('[agent_guard]\nmode = "block"\n', encoding="utf-8")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _validate_schema(self, plan):
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
        Draft202012Validator(schema).validate(plan)

    def _write_provider_fixture(self):
        marker = "sk-proj-"
        token = marker + ("A" * 40)
        target = self.root / "settings.py"
        target.write_text('API_TOKEN = "' + token + '"\n', encoding="utf-8")
        return token, target

    def _finding_id(self, target):
        findings = scan_directory(target, workers=1, config=load_config(self.root))
        item = next(item for item in findings if item["rule_id"] == "FVK-003")
        return item["finding_id"]

    def test_current_finding_plan_is_secret_free_and_provider_aware(self):
        token, target = self._write_provider_fixture()
        finding_id = self._finding_id(target)
        plan = build_remediation_plan(self.root, finding_id)
        self._validate_schema(plan)
        rendered = json.dumps(plan, sort_keys=True)
        self.assertNotIn(token, rendered)
        self.assertNotIn("snippet", rendered)
        self.assertEqual(plan["finding"]["provider_category"], "OpenAI")
        self.assertEqual(plan["finding"]["evidence"]["provider_prefix"], "sk-proj-")
        self.assertEqual(plan["finding"]["location"]["path"], "settings.py")
        self.assertEqual(plan["status"], "operator_action_required")
        self.assertEqual(plan["automated_actions_performed"], [])
        self.assertFalse(plan["sensitive_value_included"])
        self.assertTrue(all(item["automation"] == "manual-only" for item in plan["actions"]))
        self.assertTrue(any(item["phase"] == "history-cleanup" for item in plan["actions"]))

    def test_working_tree_exposure_context_contains_only_commit_id_and_date(self):
        token, target = self._write_provider_fixture()
        subprocess.run(["git", "-C", str(self.root), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(self.root), "config", "user.name", "FVK Test"], check=True)
        subprocess.run(["git", "-C", str(self.root), "config", "user.email", "fvk-test@example.invalid"], check=True)
        subprocess.run(["git", "-C", str(self.root), "add", ".fvk.toml", "settings.py"], check=True)
        subprocess.run(["git", "-C", str(self.root), "commit", "-qm", "fixture with no credential data in message"], check=True)
        plan = build_remediation_plan(self.root, self._finding_id(target))
        self._validate_schema(plan)
        self.assertEqual(plan["source_exposure"]["status"], "available")
        self.assertEqual(len(plan["source_exposure"]["commits"]), 1)
        commit = plan["source_exposure"]["commits"][0]
        self.assertRegex(commit["commit"], r"^[0-9a-f]{40,64}$")
        self.assertRegex(commit["date"], r"^\d{4}-\d{2}-\d{2}$")
        self.assertNotIn(token, json.dumps(plan))

    def test_history_finding_discloses_original_path_limitation(self):
        token, target = self._write_provider_fixture()
        subprocess.run(["git", "-C", str(self.root), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(self.root), "config", "user.name", "FVK Test"], check=True)
        subprocess.run(["git", "-C", str(self.root), "config", "user.email", "fvk-test@example.invalid"], check=True)
        subprocess.run(["git", "-C", str(self.root), "add", "settings.py"], check=True)
        subprocess.run(["git", "-C", str(self.root), "commit", "-qm", "add synthetic incident fixture"], check=True)
        target.unlink()
        findings = __import__("fvk.scanner", fromlist=["scan_git_history"]).scan_git_history(self.root)
        item = next(item for item in findings if item["rule_id"] == "FVK-003")
        plan = build_remediation_plan(self.root, item["finding_id"], include_history=True)
        self._validate_schema(plan)
        self.assertEqual(plan["finding"]["location"]["kind"], "git_history")
        self.assertIsNone(plan["finding"]["location"]["path"])
        self.assertEqual(plan["source_exposure"]["status"], "limited")
        self.assertIn("does not retain the original commit path", plan["source_exposure"]["reason"])
        self.assertNotIn(token, json.dumps(plan))

    def test_invalid_missing_and_ambiguous_identifiers_fail_closed(self):
        self._write_provider_fixture()
        with self.assertRaises(RemediationPlanError):
            build_remediation_plan(self.root, "short")
        with self.assertRaises(RemediationPlanError):
            build_remediation_plan(self.root, "f" * 12)

    def test_outside_root_and_symlinked_roots_are_refused(self):
        token, target = self._write_provider_fixture()
        finding_id = self._finding_id(target)
        outside = Path(self.temporary.name).parent / "outside-fvk-plan"
        try:
            outside.mkdir()
            link = outside / "linked-root"
            link.symlink_to(self.root)
            with self.assertRaises(RemediationPlanError):
                build_remediation_plan(link, finding_id)
        finally:
            if outside.exists():
                for child in outside.iterdir():
                    child.unlink()
                outside.rmdir()


if __name__ == "__main__":
    unittest.main()
