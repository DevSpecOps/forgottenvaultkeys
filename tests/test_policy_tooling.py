"""Tests for the deterministic, dependency-free policy operator workflow."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from fvk.policy_tooling import (
    POLICY_PROFILE_SCHEMA,
    POLICY_TEST_SUITE_SCHEMA,
    PolicyToolingError,
    explain_policy,
    render_policy_json,
    validate_policy,
)
from fvk.policy_tooling import test_policy as run_policy_suite
from fvk.scanner import main

CONFIG = '''[agent_guard]
mode = "block"
default_profile = "read_only"

[agent_guard.profiles.read_only]
agents = ["codex", "reviewer-*"]
allow_tools = ["read_*", "search_*"]
deny_tools = ["read_private_*", "*delete*"]
allow_resources = ["file:///workspace/*"]
deny_resources = ["*secret*"]
allow_prompts = ["review_*", "summarize_*"]
deny_prompts = ["*_root"]

[agent_guard.profiles.audit_only]
agents = ["auditor"]
allow_tools = []
deny_tools = []
allow_resources = []
deny_resources = []
allow_prompts = []
deny_prompts = []
mode = "audit"
'''


def suite(*cases):
    return {
        "schema": "fvk.policy-tests.v1",
        "schema_version": 1,
        "tests": list(cases),
    }


def case(case_id, kind, target, decision, reason, matched_pattern, profile="read_only"):
    return {
        "id": case_id,
        "profile": profile,
        "kind": kind,
        "target": target,
        "expect": {
            "decision": decision,
            "reason": reason,
            "matched_pattern": matched_pattern,
        },
    }


class TestPolicyTooling(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="fvk-policy-tools-")
        self.root = Path(self.temporary.name)
        (self.root / ".fvk.toml").write_text(CONFIG, encoding="utf-8")
        self.suite_path = self.root / "policy-tests.json"

    def tearDown(self):
        self.temporary.cleanup()

    def write_suite(self, document):
        self.suite_path.write_text(json.dumps(document, indent=2), encoding="utf-8")
        return self.suite_path

    def invoke_cli(self, arguments):
        output = io.StringIO()
        errors = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            with self.assertRaises(SystemExit) as status:
                main(arguments)
        return status.exception.code, output.getvalue(), errors.getvalue()

    def test_versioned_schema_documents_are_valid_json_with_fixed_ids(self):
        schema_dir = Path(__file__).resolve().parents[1] / "fvk" / "schemas"
        profile_schema = json.loads((schema_dir / "fvk.agent-guard.profiles.v1.schema.json").read_text(encoding="utf-8"))
        tests_schema = json.loads((schema_dir / "fvk.policy-tests.v1.schema.json").read_text(encoding="utf-8"))
        self.assertEqual(profile_schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
        self.assertEqual(profile_schema["properties"]["schema"]["const"], POLICY_PROFILE_SCHEMA)
        self.assertEqual(tests_schema["properties"]["schema"]["const"], POLICY_TEST_SUITE_SCHEMA)
        self.assertEqual(tests_schema["properties"]["schema_version"]["const"], 1)

    def test_validate_returns_versioned_normalized_policy_projection(self):
        report = validate_policy(self.root)
        self.assertTrue(report["valid"])
        self.assertEqual(report["schema"], "fvk.policy-validation-report.v1")
        self.assertEqual(report["policy_schema"], POLICY_PROFILE_SCHEMA)
        self.assertEqual(report["profile_count"], 2)
        self.assertEqual(report["default_profile"], "read_only")
        self.assertEqual(report["policy"]["schema"], POLICY_PROFILE_SCHEMA)
        self.assertEqual(report["policy"]["schema_version"], 1)
        self.assertEqual(report["policy"]["profiles"]["audit_only"]["allow_tools"], [])
        self.assertEqual(report["warnings"], [{"profile": "audit_only", "field": "mode", "mode": "audit"}])

    def test_validate_can_filter_summary_but_still_checks_all_profiles(self):
        report = validate_policy(self.root, profile_name="read_only")
        self.assertEqual(report["validated_profile_count"], 1)
        self.assertEqual([item["name"] for item in report["profiles"]], ["read_only"])
        self.assertEqual(report["profile_count"], 2)
        with self.assertRaises(PolicyToolingError):
            validate_policy(self.root, profile_name="missing")

    def test_validate_uses_built_in_defaults_when_config_is_absent(self):
        (self.root / ".fvk.toml").unlink()
        report = validate_policy(self.root)
        self.assertEqual(report["source"], "built-in defaults")
        self.assertEqual(report["default_profile"], "default")
        self.assertEqual(report["profile_count"], 1)

    def test_validation_error_does_not_emit_absolute_project_path(self):
        (self.root / ".fvk.toml").write_text("[agent_guard]\ndefault_profile='missing'\n", encoding="utf-8")
        with self.assertRaises(PolicyToolingError) as error:
            validate_policy(self.root)
        self.assertNotIn(str(self.root), str(error.exception))

    def test_validate_rejects_malformed_config(self):
        (self.root / ".fvk.toml").write_text(
            '[agent_guard]\ndefault_profile="missing"\n', encoding="utf-8"
        )
        with self.assertRaisesRegex(PolicyToolingError, "invalid .fvk.toml"):
            validate_policy(self.root)

    def test_test_suite_executes_agent_tool_resource_prompt_cases(self):
        document = suite(
            case("agent-allow", "agent", "codex", "allow", "agent_profile_match", "codex"),
            case("tool-allow", "tool", "read_file", "allow", "profile_allow", "read_*"),
            case("tool-deny", "tool", "read_private_key", "deny", "profile_denylist", "read_private_*"),
            case("tool-not-allowlisted", "tool", "execute_shell", "deny", "profile_not_allowlisted", None),
            case("resource-allow", "resource", "file:///workspace/readme.txt", "allow", "profile_allow", "file:///workspace/*"),
            case("resource-deny", "resource", "file:///workspace/secret.txt", "deny", "profile_denylist", "*secret*"),
            case("prompt-allow", "prompt", "review_design", "allow", "profile_allow", "review_*"),
            case("prompt-deny", "prompt", "review_root", "deny", "profile_denylist", "*_root"),
            case("empty-allowlist", "tool", "read_file", "deny", "profile_not_allowlisted", None, profile="audit_only"),
        )
        self.write_suite(document)
        report = run_policy_suite(self.root, self.suite_path)
        self.assertTrue(report["valid"])
        self.assertEqual(report["schema"], "fvk.policy-test-report.v1")
        self.assertEqual(report["policy_test_schema"], POLICY_TEST_SUITE_SCHEMA)
        self.assertEqual((report["total"], report["passed"], report["failed"]), (9, 9, 0))
        self.assertEqual([item["id"] for item in report["results"]], [item["id"] for item in document["tests"]])

    def test_test_suite_failure_is_reported_without_echoing_target(self):
        secret_like_target = "file:///workspace/private-project-token-123"
        self.write_suite(suite(case("incorrect-expectation", "tool", secret_like_target, "allow", "profile_allow", "read_*")))
        report = run_policy_suite(self.root, self.suite_path)
        self.assertFalse(report["valid"])
        self.assertEqual((report["passed"], report["failed"]), (0, 1))
        self.assertNotIn(secret_like_target, json.dumps(report))

    def test_test_suite_rejects_unknown_keys_duplicate_ids_and_bad_reason_contract(self):
        valid = case("duplicate", "tool", "read_file", "allow", "profile_allow", "read_*")
        invalid_documents = [
            {"schema": "fvk.policy-tests.v1", "schema_version": 1, "tests": [valid], "extra": True},
            suite(valid, valid),
            suite(case("bad-reason", "tool", "read_file", "deny", "agent_not_in_profile", None)),
            suite(case("bad-pattern", "tool", "execute_shell", "deny", "profile_not_allowlisted", "read_*")),
        ]
        for document in invalid_documents:
            with self.subTest(document=document):
                self.write_suite(document)
                with self.assertRaises(PolicyToolingError):
                    run_policy_suite(self.root, self.suite_path)

    def test_test_suite_rejects_non_unicode_target(self):
        document = suite(case("bad-unicode", "tool", "safe", "allow", "profile_allow", "read_*"))
        document["tests"][0]["target"] = "\ud800"
        self.write_suite(document)
        with self.assertRaisesRegex(PolicyToolingError, "invalid target identifier"):
            run_policy_suite(self.root, self.suite_path)

    def test_test_suite_rejects_boolean_schema_version(self):
        self.write_suite({"schema": "fvk.policy-tests.v1", "schema_version": True, "tests": []})
        with self.assertRaisesRegex(PolicyToolingError, "unsupported"):
            run_policy_suite(self.root, self.suite_path)

    def test_explain_rejects_non_unicode_target(self):
        with self.assertRaisesRegex(PolicyToolingError, "not valid Unicode"):
            explain_policy(self.root, "read_only", "tool", "\ud800")

    def test_test_suite_rejects_duplicate_json_keys_and_unsupported_schema(self):
        self.suite_path.write_text(
            '{"schema":"fvk.policy-tests.v1","schema":"fvk.policy-tests.v1","schema_version":1,"tests":[]}',
            encoding="utf-8",
        )
        with self.assertRaisesRegex(PolicyToolingError, "duplicate JSON"):
            run_policy_suite(self.root, self.suite_path)
        self.write_suite({"schema": "fvk.policy-tests.v2", "schema_version": 2, "tests": []})
        with self.assertRaisesRegex(PolicyToolingError, "unsupported"):
            run_policy_suite(self.root, self.suite_path)

    def test_test_suite_rejects_unknown_profile_and_oversized_file(self):
        self.write_suite(suite(case("unknown", "tool", "read_file", "allow", "profile_allow", "read_*", profile="missing")))
        with self.assertRaisesRegex(PolicyToolingError, "unknown profile"):
            run_policy_suite(self.root, self.suite_path)
        self.suite_path.write_bytes(b" " * (1_000_001))
        with self.assertRaisesRegex(PolicyToolingError, "1 MiB"):
            run_policy_suite(self.root, self.suite_path)

    def test_explain_reports_matched_rule_and_optional_agent_selection(self):
        report = explain_policy(self.root, "read_only", "tool", "read_file", agent_id="codex")
        self.assertEqual(report["decision"], "allow")
        self.assertEqual(report["reason"], "profile_allow")
        self.assertEqual(report["matched_pattern"], "read_*")
        self.assertEqual(report["agent_context"]["reason"], "agent_profile_match")

    def test_explain_effective_decision_denies_when_agent_label_does_not_match(self):
        report = explain_policy(self.root, "read_only", "tool", "read_file", agent_id="cursor")
        self.assertEqual(report["target_evaluation"]["decision"], "allow")
        self.assertEqual(report["decision"], "deny")
        self.assertEqual(report["reason"], "agent_not_in_profile")

    def test_explain_default_profile_and_agent_target(self):
        report = explain_policy(self.root, None, "agent", "reviewer-review")
        self.assertTrue(report["default_profile"])
        self.assertEqual(report["decision"], "allow")
        self.assertEqual(report["reason"], "agent_profile_match")

    def test_deterministic_json_rendering(self):
        report = validate_policy(self.root)
        self.assertEqual(render_policy_json(report), render_policy_json(report))
        self.assertTrue(render_policy_json(report).endswith("\n"))
        self.assertIn('"schema": "fvk.policy-validation-report.v1"', render_policy_json(report))

    def test_cli_validate_json_and_error_exit_codes(self):
        code, stdout, stderr = self.invoke_cli(["policy", "validate", str(self.root), "--json"])
        self.assertEqual(code, 0, stderr)
        report = json.loads(stdout)
        self.assertTrue(report["valid"])
        self.assertEqual(report["policy_schema"], POLICY_PROFILE_SCHEMA)
        (self.root / ".fvk.toml").write_text("[agent_guard]\ndefault_profile='missing'\n", encoding="utf-8")
        code, stdout, stderr = self.invoke_cli(["policy", "validate", str(self.root), "--json"])
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(stdout)["schema"], "fvk.policy-tool-error.v1")

    def test_cli_policy_test_json_and_failure_exit_codes(self):
        self.write_suite(suite(case("good", "tool", "read_file", "allow", "profile_allow", "read_*")))
        code, stdout, stderr = self.invoke_cli(["policy", "test", "--root", str(self.root), "--tests", str(self.suite_path), "--json"])
        self.assertEqual(code, 0, stderr)
        self.assertEqual(json.loads(stdout)["passed"], 1)
        self.write_suite(suite(case("bad", "tool", "read_file", "deny", "profile_not_allowlisted", None)))
        code, stdout, stderr = self.invoke_cli(["policy", "test", "--root", str(self.root), "--tests", str(self.suite_path), "--json"])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(stdout)["failed"], 1)

    def test_cli_policy_explain_json_and_deny_exit_code(self):
        args = ["policy", "explain", "--root", str(self.root), "--profile", "read_only", "--kind", "tool", "--target", "read_private_key", "--agent", "codex", "--json"]
        code, stdout, stderr = self.invoke_cli(args)
        self.assertEqual(code, 1)
        report = json.loads(stdout)
        self.assertEqual(report["reason"], "profile_denylist")
        self.assertEqual(report["matched_pattern"], "read_private_*")

    def test_cli_help_advertises_new_policy_commands(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            with self.assertRaises(SystemExit) as status:
                main(["policy", "--help"])
        self.assertEqual(status.exception.code, 0)
        for command in ("audit", "validate", "test", "explain"):
            self.assertIn(command, output.getvalue())


if __name__ == "__main__":
    unittest.main()
