"""Versioned, policy-digest-bound offline fixture runner tests."""

from __future__ import annotations

import copy
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional

from fvk.policy_v2 import (
    POLICY_TESTS_SCHEMA,
    PolicyV2Error,
    policy_digest,
    run_policy_test_suite,
    validate_policy_test_suite_document,
)

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = ROOT / "docs" / "policy-v2-contract.md"
DOC_SCHEMA = ROOT / "docs" / "schemas" / "fvk.policy-tests.v2.schema.json"
PACKAGE_SCHEMA = ROOT / "fvk" / "schemas" / "fvk.policy-tests.v2.schema.json"


def policy_example() -> Dict[str, Any]:
    fence = chr(96) * 3
    match = re.search(fence + r"json\s*(\{.*?\})\s*" + fence, CONTRACT.read_text(encoding="utf-8"), re.DOTALL)
    if match is None:
        raise AssertionError("policy-v2 contract has no JSON example")
    policy = json.loads(match.group(1))
    policy["rules"][0]["actions"][0]["constraints"] = {
        "allowed_keys": ["path"],
        "required_keys": ["path"],
        "properties": {"path": {"op": "path_prefix", "value": "/workspace/docs"}},
    }
    deny = copy.deepcopy(policy["rules"][0])
    deny["rule_id"] = "deny-private-documents"
    deny["effect"] = "deny"
    deny.pop("grant")
    deny["actions"][0]["constraints"]["properties"]["path"]["value"] = "/workspace/docs/private"
    policy["rules"].append(deny)

    search_one = copy.deepcopy(policy["rules"][0])
    search_one["rule_id"] = "search-documents-a"
    search_one["actions"][0] = {
        "method": "tools/call",
        "target": "search_docs",
        "constraints": {"allowed_keys": [], "required_keys": [], "properties": {}},
    }
    search_two = copy.deepcopy(search_one)
    search_two["rule_id"] = "search-documents-b"
    policy["rules"].extend((search_one, search_two))

    approval = copy.deepcopy(policy["rules"][0])
    approval["rule_id"] = "export-needs-approval"
    approval["actions"][0] = {
        "method": "tools/call",
        "target": "export_doc",
        "constraints": {"allowed_keys": [], "required_keys": [], "properties": {}},
    }
    approval["grant"]["approval"] = "required"
    policy["rules"].append(approval)
    return policy


def fixture(
    test_id: str,
    *,
    principal_id: str = "agent:review",
    server_id: str = "mcp:workspace-files",
    target: str = "read_file",
    arguments: Optional[Dict[str, Any]] = None,
    decision: str = "deny",
    reason: str = "no_matching_allow_rule",
    matched: Optional[List[str]] = None,
) -> Dict[str, Any]:
    return {
        "test_id": test_id,
        "principal_id": principal_id,
        "server_id": server_id,
        "method": "tools/call",
        "target": target,
        "arguments": {} if arguments is None else arguments,
        "expect": {
            "decision": decision,
            "reason": reason,
            "matched_rule_ids": [] if matched is None else matched,
        },
    }


def suite_for(policy: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "schema": "fvk.policy-tests.v2",
        "schema_version": 2,
        "policy_sha256": policy_digest(policy),
        "tests": [
            fixture(
                "allow-documents",
                arguments={"path": "/workspace/docs/guide.md"},
                decision="allow",
                reason="single_matching_allow_rule",
                matched=["read-documents"],
            ),
            fixture(
                "deny-precedence",
                arguments={"path": "/workspace/docs/private/notes.md"},
                decision="deny",
                reason="deny_rule_matched",
                matched=["deny-private-documents"],
            ),
            fixture(
                "ambiguous-allow",
                target="search_docs",
                decision="deny",
                reason="ambiguous_allow_rules",
                matched=["search-documents-a", "search-documents-b"],
            ),
            fixture(
                "approval-required",
                target="export_doc",
                decision="require_approval",
                reason="single_allow_requires_approval",
                matched=["export-needs-approval"],
            ),
            fixture(
                "path-outside-grant",
                arguments={"path": "/workspace/private/notes.md"},
            ),
            fixture(
                "principal-unknown",
                principal_id="agent:unknown",
                reason="principal_not_configured",
            ),
            fixture(
                "server-unknown",
                server_id="mcp:unknown",
                reason="server_not_configured",
            ),
        ],
    }


def run_cli(*arguments: str) -> subprocess.CompletedProcess:
    import os

    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(ROOT) + os.pathsep + environment.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "fvk.scanner", "policy", "v2", *arguments],
        cwd=str(ROOT), env=environment, capture_output=True, text=True,
        timeout=30, check=False,
    )


class PolicyV2FixtureSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        try:
            from jsonschema import Draft202012Validator
        except ImportError as exc:  # pragma: no cover - test environment installs jsonschema
            raise unittest.SkipTest("jsonschema test dependency is unavailable") from exc
        cls.validator_type = Draft202012Validator
        cls.schema = json.loads(PACKAGE_SCHEMA.read_text(encoding="utf-8"))

    def setUp(self) -> None:
        self.policy = policy_example()
        self.suite = suite_for(self.policy)

    def test_schema_copy_matches_documentation_and_is_valid_draft_2020_12(self) -> None:
        self.assertEqual(PACKAGE_SCHEMA.read_bytes(), DOC_SCHEMA.read_bytes())
        self.validator_type.check_schema(self.schema)
        self.assertEqual(self.schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
        self.assertEqual(self.schema["$id"], "https://forgottenvaultkeys.dev/schemas/fvk.policy-tests.v2.schema.json")

    def test_normative_fixture_suite_passes_packaged_json_schema(self) -> None:
        self.validator_type(self.schema).validate(self.suite)
        self.assertEqual(self.suite["schema"], POLICY_TESTS_SCHEMA)

    def test_schema_rejects_unknown_top_level_and_case_members(self) -> None:
        for mutate in (
            lambda value: value.update({"unexpected": True}),
            lambda value: value["tests"][0].update({"shell": "echo unsafe"}),
            lambda value: value["tests"][0]["expect"].update({"priority": 99}),
        ):
            candidate = copy.deepcopy(self.suite)
            mutate(candidate)
            with self.subTest(candidate=candidate):
                self.assertTrue(list(self.validator_type(self.schema).iter_errors(candidate)))


class PolicyV2FixtureSemanticTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = policy_example()
        self.suite = suite_for(self.policy)
        self.digest = policy_digest(self.policy)

    def test_full_fixture_suite_passes_and_covers_decision_matrix(self) -> None:
        result = run_policy_test_suite(self.policy, self.suite)
        self.assertTrue(result["valid"])
        self.assertTrue(result["success"])
        self.assertEqual(result["test_count"], 7)
        self.assertEqual(result["passed"], 7)
        self.assertEqual(result["failed"], 0)
        by_id = {item["test_id"]: item["actual"] for item in result["results"]}
        self.assertEqual(by_id["allow-documents"]["decision"], "allow")
        self.assertEqual(by_id["deny-precedence"]["reason"], "deny_rule_matched")
        self.assertEqual(by_id["ambiguous-allow"]["reason"], "ambiguous_allow_rules")
        self.assertEqual(by_id["approval-required"]["decision"], "require_approval")
        self.assertEqual(by_id["path-outside-grant"]["reason"], "no_matching_allow_rule")
        self.assertEqual(by_id["principal-unknown"]["reason"], "principal_not_configured")
        self.assertEqual(by_id["server-unknown"]["reason"], "server_not_configured")

    def test_suite_is_bound_to_exact_semantic_policy_digest(self) -> None:
        candidate = copy.deepcopy(self.suite)
        candidate["policy_sha256"] = "0" * 64
        with self.assertRaisesRegex(PolicyV2Error, "different policy digest"):
            run_policy_test_suite(self.policy, candidate)

    def test_semantically_unordered_policy_source_has_same_fixture_pin(self) -> None:
        candidate = copy.deepcopy(self.policy)
        candidate["rules"].reverse()
        result = run_policy_test_suite(candidate, copy.deepcopy(self.suite))
        self.assertTrue(result["success"])

    def test_valid_but_wrong_expectation_is_a_fixture_failure_not_invalid_input(self) -> None:
        candidate = copy.deepcopy(self.suite)
        candidate["tests"][0]["expect"] = {
            "decision": "deny", "reason": "no_matching_allow_rule", "matched_rule_ids": [],
        }
        result = run_policy_test_suite(self.policy, candidate)
        self.assertTrue(result["valid"])
        self.assertFalse(result["success"])
        self.assertEqual(result["passed"], 6)
        self.assertEqual(result["failed"], 1)

    def test_duplicate_test_ids_are_rejected(self) -> None:
        candidate = copy.deepcopy(self.suite)
        candidate["tests"].append(copy.deepcopy(candidate["tests"][0]))
        with self.assertRaisesRegex(PolicyV2Error, "duplicate test IDs"):
            validate_policy_test_suite_document(candidate, expected_policy_sha256=self.digest)

    def test_expectation_reason_decision_pairing_is_closed(self) -> None:
        mutations = (
            ("allow", "deny_rule_matched", ["deny-private-documents"]),
            ("deny", "single_matching_allow_rule", ["read-documents"]),
            ("allow", "single_allow_requires_approval", ["export-needs-approval"]),
        )
        for decision, reason, matched in mutations:
            candidate = copy.deepcopy(self.suite)
            candidate["tests"][0]["expect"] = {
                "decision": decision, "reason": reason, "matched_rule_ids": matched,
            }
            with self.subTest(decision=decision, reason=reason):
                with self.assertRaisesRegex(PolicyV2Error, "does not match its reason"):
                    validate_policy_test_suite_document(candidate, expected_policy_sha256=self.digest)

    def test_expected_rule_ids_must_be_sorted_unique_and_have_correct_cardinality(self) -> None:
        mutations = (
            ["search-documents-b", "search-documents-a"],
            ["search-documents-a", "search-documents-a"],
            ["search-documents-a"],
        )
        for matched in mutations:
            candidate = copy.deepcopy(self.suite)
            candidate["tests"][2]["expect"]["matched_rule_ids"] = matched
            with self.subTest(matched=matched):
                with self.assertRaises(PolicyV2Error):
                    validate_policy_test_suite_document(candidate, expected_policy_sha256=self.digest)

    def test_nested_or_oversized_fixture_arguments_are_rejected(self) -> None:
        invalid_arguments = (
            {"object": {"nested": True}},
            {"array": [1, 2]},
            {"too_big": "x" * 1025},
            {"bad key": "value"},
        )
        for arguments in invalid_arguments:
            candidate = copy.deepcopy(self.suite)
            candidate["tests"][0]["arguments"] = arguments
            with self.subTest(arguments=repr(arguments)[:30]):
                with self.assertRaises(PolicyV2Error):
                    validate_policy_test_suite_document(candidate, expected_policy_sha256=self.digest)

    def test_duplicate_members_unknown_fields_and_future_versions_are_rejected(self) -> None:
        from fvk.policy_v2 import parse_json_bytes

        raw_documents = (
            b'{"schema":"fvk.policy-tests.v2","schema":"other"}',
            b'{"schema":"fvk.policy-tests.v2","schema_version":2,"policy_sha256":"' + self.digest.encode() + b'","tests":[],"extra":1}',
        )
        for raw in raw_documents:
            with self.subTest(raw=raw[:32]):
                with self.assertRaises(PolicyV2Error):
                    validate_policy_test_suite_document(parse_json_bytes(raw), expected_policy_sha256=self.digest)
        candidate = copy.deepcopy(self.suite)
        candidate["schema_version"] = 3
        with self.assertRaises(PolicyV2Error):
            validate_policy_test_suite_document(candidate, expected_policy_sha256=self.digest)

    def test_reports_never_echo_targets_or_argument_values_even_on_failure(self) -> None:
        candidate = copy.deepcopy(self.suite)
        candidate["tests"][0]["target"] = "private-fixture-target"
        candidate["tests"][0]["arguments"] = {"path": "/private/fixture/argument-value"}
        candidate["tests"][0]["expect"] = {
            "decision": "allow", "reason": "single_matching_allow_rule", "matched_rule_ids": ["read-documents"],
        }
        result = run_policy_test_suite(self.policy, candidate)
        rendered = json.dumps(result, sort_keys=True)
        self.assertFalse(result["success"])
        self.assertFalse(result["arguments_included"])
        self.assertFalse(result["targets_included"])
        self.assertFalse(result["execution_performed"])
        self.assertNotIn("private-fixture-target", rendered)
        self.assertNotIn("argument-value", rendered)

    def test_empty_suite_and_unsupported_methods_are_rejected(self) -> None:
        candidate = copy.deepcopy(self.suite)
        candidate["tests"] = []
        with self.assertRaises(PolicyV2Error):
            validate_policy_test_suite_document(candidate, expected_policy_sha256=self.digest)
        candidate = copy.deepcopy(self.suite)
        candidate["tests"][0]["method"] = "tools/delete"
        with self.assertRaises(PolicyV2Error):
            validate_policy_test_suite_document(candidate, expected_policy_sha256=self.digest)

    def test_non_scalar_runtime_arguments_are_denied_even_on_unconstrained_keys(self) -> None:
        policy = policy_example()
        policy["rules"][0]["actions"][0]["constraints"] = {
            "allowed_keys": ["payload"], "required_keys": ["payload"], "properties": {},
        }
        policy["rules"][0]["actions"][0]["target"] = "write_unconstrained"
        from fvk.policy_v2 import evaluate_policy

        result = evaluate_policy(
            policy,
            principal_id="agent:review", server_id="mcp:workspace-files",
            method="tools/call", target="write_unconstrained", arguments={"payload": {"nested": True}},
        )
        self.assertEqual(result["decision"], "deny")
        self.assertEqual(result["reason"], "no_matching_allow_rule")


class PolicyV2FixtureCLITests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = policy_example()
        self.suite = suite_for(self.policy)

    def write_inputs(self, directory: str) -> tuple[Path, Path]:
        policy_path = Path(directory) / "policy.json"
        suite_path = Path(directory) / "fixtures.json"
        policy_path.write_text(json.dumps(self.policy, ensure_ascii=False), encoding="utf-8")
        suite_path.write_text(json.dumps(self.suite, ensure_ascii=False), encoding="utf-8")
        return policy_path, suite_path

    @unittest.skipUnless(sys.version_info >= (3, 11), "v2 CLI runtime contract starts at Python 3.11")
    def test_cli_fixture_suite_round_trip_returns_zero_and_safe_json(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            policy_path, suite_path = self.write_inputs(directory)
            result = run_cli("test", str(policy_path), str(suite_path), "--json")
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report["schema"], "fvk.policy-test-results.v2")
            self.assertEqual(report["passed"], 7)
            self.assertEqual(report["failed"], 0)
            self.assertFalse(report["execution_performed"])
            self.assertFalse(report["arguments_included"])

    @unittest.skipUnless(sys.version_info >= (3, 11), "v2 CLI runtime contract starts at Python 3.11")
    def test_cli_returns_one_for_expectation_mismatch_and_two_for_invalid_suite(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            policy_path, suite_path = self.write_inputs(directory)
            self.suite["tests"][0]["expect"] = {
                "decision": "deny", "reason": "no_matching_allow_rule", "matched_rule_ids": [],
            }
            suite_path.write_text(json.dumps(self.suite), encoding="utf-8")
            mismatch = run_cli("test", str(policy_path), str(suite_path), "--json")
            self.assertEqual(mismatch.returncode, 1)
            self.assertEqual(json.loads(mismatch.stdout)["failed"], 1)
            self.suite["policy_sha256"] = "0" * 64
            suite_path.write_text(json.dumps(self.suite), encoding="utf-8")
            invalid = run_cli("test", str(policy_path), str(suite_path), "--json")
            self.assertEqual(invalid.returncode, 2)
            self.assertFalse(json.loads(invalid.stdout)["valid"])

    @unittest.skipUnless(sys.version_info >= (3, 11), "v2 CLI runtime contract starts at Python 3.11")
    def test_cli_non_json_summary_does_not_print_targets_or_arguments(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            policy_path, suite_path = self.write_inputs(directory)
            self.suite["tests"][0]["target"] = "secret-target-fixture"
            self.suite["tests"][0]["arguments"] = {"path": "/private/argument-fixture"}
            self.suite["tests"][0]["expect"] = {
                "decision": "deny", "reason": "no_matching_allow_rule", "matched_rule_ids": [],
            }
            suite_path.write_text(json.dumps(self.suite), encoding="utf-8")
            result = run_cli("test", str(policy_path), str(suite_path))
            rendered = result.stdout + result.stderr
            self.assertEqual(result.returncode, 0)
            self.assertNotIn("secret-target-fixture", rendered)
            self.assertNotIn("argument-fixture", rendered)
            self.assertIn("7/7 passed", rendered)

    @unittest.skipUnless(sys.version_info >= (3, 11), "v2 CLI runtime contract starts at Python 3.11")
    def test_help_lists_test_command_without_replacing_v1_cli(self) -> None:
        result = subprocess.run(
            [sys.executable, "-m", "fvk.scanner", "policy", "v2", "--help"],
            cwd=str(ROOT), capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        for command in ("validate", "compile", "verify", "explain", "test"):
            self.assertIn(command, result.stdout)


if __name__ == "__main__":
    unittest.main()
