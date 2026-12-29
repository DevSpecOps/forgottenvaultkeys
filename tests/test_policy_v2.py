"""Tests for the independent, closed v2 policy compiler and evaluator."""

from __future__ import annotations

import copy
import json
import os
import re
import struct
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict

from fvk.policy_v2 import (
    CANONICALIZATION,
    COMPILED_POLICY_SCHEMA,
    COMPILER_VERSION,
    PolicyV2Error,
    compile_policy_document,
    evaluate_policy,
    jcs_dumps,
    load_policy_file,
    parse_json_bytes,
    policy_digest,
    validate_policy_document,
    verify_compiled_document,
    write_compiled_policy,
)

ROOT = Path(__file__).resolve().parents[1]
DOC_SCHEMA_ROOT = ROOT / "docs" / "schemas"
PKG_SCHEMA_ROOT = ROOT / "fvk" / "schemas"
POLICY_EXAMPLE_PATH = ROOT / "docs" / "policy-v2-contract.md"


def policy_example() -> Dict[str, Any]:
    match = re.search(
        r"```json\s*(\{.*?\})\s*```",
        POLICY_EXAMPLE_PATH.read_text(encoding="utf-8"),
        flags=re.DOTALL,
    )
    if match is None:
        raise AssertionError("policy-v2 contract has no normative JSON example")
    return json.loads(match.group(1))


def with_path_constraint(policy: Dict[str, Any], operator: str = "path_prefix", value: Any = "/workspace/docs") -> Dict[str, Any]:
    result = copy.deepcopy(policy)
    result["rules"][0]["actions"][0]["constraints"] = {
        "allowed_keys": ["path"],
        "required_keys": ["path"],
        "properties": {"path": {"op": operator, "value": value}},
    }
    return result


def policy_decision(policy: Dict[str, Any], *, arguments: Any = None, target: str = "read_file") -> Dict[str, Any]:
    return evaluate_policy(
        policy,
        principal_id="agent:review",
        server_id="mcp:workspace-files",
        method="tools/call",
        target=target,
        arguments=arguments,
    )


class PolicyV2SchemaAndValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        try:
            from jsonschema import Draft202012Validator, FormatChecker
            from referencing import Registry, Resource
        except ImportError as exc:  # pragma: no cover - test environment installs these explicitly
            raise unittest.SkipTest("jsonschema test dependency is unavailable") from exc
        cls.Draft202012Validator = Draft202012Validator
        cls.FormatChecker = FormatChecker
        cls.Registry = Registry
        cls.Resource = Resource
        cls.policy_schema = json.loads((PKG_SCHEMA_ROOT / "fvk.policy.v2.schema.json").read_text())
        cls.compiled_schema = json.loads((PKG_SCHEMA_ROOT / "fvk.compiled-policy.v2.schema.json").read_text())
        cls.policy = policy_example()
        cls.registry = Registry().with_resource(
            cls.policy_schema["$id"], Resource.from_contents(cls.policy_schema)
        )

    def test_packaged_schema_copies_match_documentation_contract(self) -> None:
        for name in ("fvk.policy.v2.schema.json", "fvk.compiled-policy.v2.schema.json"):
            self.assertEqual((PKG_SCHEMA_ROOT / name).read_bytes(), (DOC_SCHEMA_ROOT / name).read_bytes())

    def test_both_packaged_json_schemas_are_valid_draft_2020_12(self) -> None:
        self.Draft202012Validator.check_schema(self.policy_schema)
        self.Draft202012Validator.check_schema(self.compiled_schema)
        self.assertEqual(self.policy_schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
        self.assertEqual(self.compiled_schema["$schema"], "https://json-schema.org/draft/2020-12/schema")

    def test_normative_source_example_passes_json_schema_and_semantic_validation(self) -> None:
        validator = self.Draft202012Validator(self.policy_schema, format_checker=self.FormatChecker())
        validator.validate(self.policy)
        normalized = validate_policy_document(self.policy)
        self.assertEqual(normalized["policy_id"], "workspace-review")
        self.assertEqual(normalized["defaults"], {"effect": "deny"})

    def test_compiled_envelope_passes_packaged_schema(self) -> None:
        validator = self.Draft202012Validator(
            self.compiled_schema,
            registry=self.registry,
            format_checker=self.FormatChecker(),
        )
        source = json.dumps(self.policy, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        compiled = compile_policy_document(self.policy, source)
        validator.validate(compiled)
        self.assertEqual(compiled["schema"], COMPILED_POLICY_SCHEMA)
        self.assertEqual(compiled["canonicalization"], CANONICALIZATION)
        self.assertEqual(compiled["compiler_version"], COMPILER_VERSION)

    def test_unknown_missing_and_future_members_are_rejected(self) -> None:
        for mutate in (
            lambda item: item.update({"unexpected": True}),
            lambda item: item.pop("policy_id"),
            lambda item: item.update({"schema_version": 3}),
        ):
            candidate = copy.deepcopy(self.policy)
            mutate(candidate)
            with self.subTest(candidate=candidate):
                with self.assertRaises(PolicyV2Error):
                    validate_policy_document(candidate)

    def test_default_allow_is_rejected(self) -> None:
        candidate = copy.deepcopy(self.policy)
        candidate["defaults"]["effect"] = "allow"
        with self.assertRaisesRegex(PolicyV2Error, "deny"):
            validate_policy_document(candidate)

    def test_duplicate_principal_server_and_rule_ids_are_rejected(self) -> None:
        cases = []
        item = copy.deepcopy(self.policy)
        item["principals"].append(copy.deepcopy(item["principals"][0]))
        cases.append(item)
        item = copy.deepcopy(self.policy)
        item["servers"].append(copy.deepcopy(item["servers"][0]))
        cases.append(item)
        item = copy.deepcopy(self.policy)
        item["rules"].append(copy.deepcopy(item["rules"][0]))
        cases.append(item)
        for candidate in cases:
            with self.subTest(candidate=candidate):
                with self.assertRaises(PolicyV2Error):
                    validate_policy_document(candidate)

    def test_unordered_oauth_client_ids_are_normalized(self) -> None:
        candidate = copy.deepcopy(self.policy)
        candidate["principals"][0]["identity"] = {
            "kind": "oauth_identity", "issuer": "https://identity.example.test/issuer",
            "subject": "reviewer",
            "client_ids": ["client-z", "client-a"],
        }
        normalized = validate_policy_document(candidate)
        self.assertEqual(normalized["principals"][0]["identity"]["client_ids"], ["client-a", "client-z"])

    def test_one_trusted_principal_identity_cannot_map_to_two_principal_ids(self) -> None:
        candidate = copy.deepcopy(self.policy)
        second = copy.deepcopy(candidate["principals"][0])
        second["principal_id"] = "agent:other"
        candidate["principals"].append(second)
        with self.assertRaisesRegex(PolicyV2Error, "multiple principal IDs"):
            validate_policy_document(candidate)

    def test_transport_identity_pairing_is_semantically_enforced(self) -> None:
        candidate = copy.deepcopy(self.policy)
        candidate["servers"][0]["transport"] = "streamable-http"
        with self.assertRaises(PolicyV2Error):
            validate_policy_document(candidate)

    def test_rule_references_must_resolve(self) -> None:
        for member, value in (("principal_ids", ["agent:missing"]), ("server_id", "mcp:missing")):
            candidate = copy.deepcopy(self.policy)
            candidate["rules"][0][member] = value
            with self.subTest(member=member):
                with self.assertRaisesRegex(PolicyV2Error, "unknown"):
                    validate_policy_document(candidate)

    def test_allow_requires_grant_and_deny_forbids_grant(self) -> None:
        candidate = copy.deepcopy(self.policy)
        candidate["rules"][0].pop("grant")
        with self.assertRaises(PolicyV2Error):
            validate_policy_document(candidate)
        candidate = copy.deepcopy(self.policy)
        candidate["rules"][0]["effect"] = "deny"
        with self.assertRaises(PolicyV2Error):
            validate_policy_document(candidate)

    def test_duplicate_exact_actions_within_one_rule_are_rejected(self) -> None:
        candidate = copy.deepcopy(self.policy)
        candidate["rules"][0]["actions"].append(copy.deepcopy(candidate["rules"][0]["actions"][0]))
        with self.assertRaisesRegex(PolicyV2Error, "duplicate exact action"):
            validate_policy_document(candidate)

    def test_argument_constraint_key_subsets_and_closed_operators(self) -> None:
        cases = []
        item = with_path_constraint(self.policy)
        item["rules"][0]["actions"][0]["constraints"]["required_keys"] = ["not_allowed"]
        cases.append(item)
        item = with_path_constraint(self.policy)
        item["rules"][0]["actions"][0]["constraints"]["properties"] = {
            "not_allowed": {"op": "equals", "value": True}
        }
        cases.append(item)
        item = with_path_constraint(self.policy, "regular_expression", ".*")
        cases.append(item)
        for candidate in cases:
            with self.subTest(candidate=candidate):
                with self.assertRaises(PolicyV2Error):
                    validate_policy_document(candidate)

    def test_constraint_numeric_bounds_reject_booleans_and_inverted_ranges(self) -> None:
        for constraint in (
            {"op": "int_range", "min": True},
            {"op": "int_range", "min": 5, "max": 4},
            {"op": "number_range", "min": 5.5, "max": 5},
            {"op": "number_range", "min": 1e20},
            {"op": "max_length", "max": True},
        ):
            candidate = with_path_constraint(self.policy, "equals", None)
            candidate["rules"][0]["actions"][0]["constraints"]["properties"]["path"] = constraint
            with self.subTest(constraint=constraint):
                with self.assertRaises(PolicyV2Error):
                    validate_policy_document(candidate)

    def test_one_of_numeric_equivalence_duplicates_are_rejected(self) -> None:
        candidate = with_path_constraint(self.policy, "equals", None)
        candidate["rules"][0]["actions"][0]["constraints"]["properties"]["path"] = {
            "op": "one_of", "values": [3, 3.0]
        }
        with self.assertRaisesRegex(PolicyV2Error, "JCS-equivalent"):
            validate_policy_document(candidate)

    def test_paths_must_be_absolute_and_normalized(self) -> None:
        for path in ("relative/path", "/workspace/../secrets", "/workspace/./docs", "/workspace\\docs", "/workspace//docs", "/workspace/docs/"):
            candidate = with_path_constraint(self.policy, "path_prefix", path)
            with self.subTest(path=path):
                with self.assertRaises(PolicyV2Error):
                    validate_policy_document(candidate)

    def test_http_identities_require_ascii_https_without_userinfo_query_or_fragment(self) -> None:
        invalid_uris = (
            "http://example.test/resource",
            "https://user@example.test/resource",
            "https://example.test/resource?",
            "https://example.test/resource#",
            "https:///resource",
            "https://example.test:",
            "https://éxample.test/resource",
            "https://bad host.test/resource",
            "https://bad|host.test/resource",
            "https://bad_host.test/resource",
            "https://foo..bar/resource",
            "https://-bad.test/resource",
            "https://bad-.test/resource",
            "https://example.test/%GG",
            "HTTPS://example.test/resource",
        )
        for uri in invalid_uris:
            candidate = copy.deepcopy(self.policy)
            candidate["servers"][0] = {
                "server_id": "mcp:http",
                "transport": "streamable-http",
                "identity": {"kind": "https_resource", "audience": uri},
            }
            with self.subTest(uri=uri):
                with self.assertRaises(PolicyV2Error):
                    validate_policy_document(candidate)

    def test_valid_streamable_http_ipv6_audience_is_accepted(self) -> None:
        candidate = copy.deepcopy(self.policy)
        candidate["servers"][0] = {
            "server_id": "mcp:http",
            "transport": "streamable-http",
            "identity": {"kind": "https_resource", "audience": "https://[2001:db8::1]:9443/mcp"},
        }
        candidate["rules"][0]["server_id"] = "mcp:http"
        normalized = validate_policy_document(candidate)
        self.assertEqual(normalized["servers"][0]["identity"]["audience"], "https://[2001:db8::1]:9443/mcp")

    def test_strict_json_parser_rejects_duplicate_members_and_nonfinite_numbers(self) -> None:
        with self.assertRaisesRegex(PolicyV2Error, "duplicate"):
            parse_json_bytes(b'{"schema":"x","schema":"y"}')
        with self.assertRaisesRegex(PolicyV2Error, "non-finite"):
            parse_json_bytes(b'{"n":NaN}')

    def test_normalization_is_deterministic_for_semantically_unordered_collections(self) -> None:
        original = validate_policy_document(self.policy)
        candidate = copy.deepcopy(self.policy)
        candidate["principals"].reverse()
        candidate["servers"].reverse()
        candidate["rules"].reverse()
        candidate["rules"][0]["principal_ids"].reverse()
        candidate["rules"][0]["actions"].reverse()
        candidate["rules"][0]["actions"][0]["constraints"]["allowed_keys"].reverse()
        candidate["rules"][0]["actions"][0]["constraints"]["required_keys"].reverse()
        candidate["rules"][0]["actions"][0]["constraints"]["properties"] = dict(
            reversed(list(candidate["rules"][0]["actions"][0]["constraints"]["properties"].items()))
        )
        normalized = validate_policy_document(candidate)
        self.assertEqual(original, normalized)
        self.assertEqual(policy_digest(original), policy_digest(normalized))


class JCSCanonicalizationTests(unittest.TestCase):
    def test_rfc8785_appendix_b_binary64_number_vectors(self) -> None:
        vectors = (
            ("0000000000000000", "0"),
            ("8000000000000000", "0"),
            ("0000000000000001", "5e-324"),
            ("8000000000000001", "-5e-324"),
            ("7fefffffffffffff", "1.7976931348623157e+308"),
            ("ffefffffffffffff", "-1.7976931348623157e+308"),
            ("4430000000000000", "295147905179352830000"),
            ("44b52d" + "02c7e14af5", "9.9999" + "999999" + "99997e" + "+22"),
            ("44b52d" + "02c7e14af6", "1e+23"),
            ("44b52d" + "02c7e14af7", "1.0000" + "000000" + "000001" + "e+23"),
            ("444b1ae4" + "d6e2ef4e", "9999999" + "9999999" + "9700000"),
            ("444b1ae4" + "d6e2ef4f", "9999999" + "9999999" + "9900000"),
            ("444b1ae4" + "d6e2ef50", "1e+21"),
        )
        for bits, expected in vectors:
            number = struct.unpack(">d", bytes.fromhex(bits))[0]
            with self.subTest(bits=bits):
                self.assertEqual(jcs_dumps(number), expected)

    def test_rfc8785_ecmascript_primitive_serialization_vector(self) -> None:
        source = r'''{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],"string":"\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/","literals":[null,true,false]}'''
        value = parse_json_bytes(source.encode("utf-8"))
        expected = r'''{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\u000f\nA'B\"\\\\\"/"}'''
        self.assertEqual(jcs_dumps(value), expected)

    def test_rfc8785_utf16_property_sorting_vector(self) -> None:
        sample = {
            "\u20ac": "Euro Sign",
            "\r": "Carriage Return",
            "\ufb33": "Hebrew Letter Dalet With Dagesh",
            "1": "One",
            "\U0001f600": "Emoji: Grinning Face",
            "\u0080": "Control",
            "\u00f6": "Latin Small Letter O With Diaeresis",
        }
        expected_order = ["\r", "1", "\u0080", "\u00f6", "\u20ac", "\U0001f600", "\ufb33"]
        canonical = jcs_dumps(sample)
        observed = [key for key, _value in sorted(sample.items(), key=lambda item: canonical.index(jcs_dumps(item[0])))]
        self.assertEqual(observed, expected_order)

    def test_jcs_rejects_out_of_range_i_json_integer_values(self) -> None:
        with self.assertRaisesRegex(PolicyV2Error, "safe-integer"):
            jcs_dumps(9007199254740992)

    def test_jcs_rejects_nonfinite_and_lone_surrogate_values(self) -> None:
        for value in (float("nan"), float("inf"), "\ud800", {"\udfff": 1}):
            with self.subTest(value=repr(value)):
                with self.assertRaises(PolicyV2Error):
                    jcs_dumps(value)


class PolicyV2CompilationAndVerificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = policy_example()
        self.source_bytes = json.dumps(self.policy, ensure_ascii=False, indent=2).encode("utf-8")
        self.compiled = compile_policy_document(self.policy, self.source_bytes)

    def test_compilation_is_deterministic_and_has_separate_source_and_semantic_digests(self) -> None:
        again = compile_policy_document(self.policy, self.source_bytes)
        self.assertEqual(self.compiled, again)
        self.assertEqual(self.compiled["source_sha256"], __import__("hashlib").sha256(self.source_bytes).hexdigest())
        self.assertEqual(self.compiled["policy_sha256"], policy_digest(self.compiled["policy"]))

    def test_compiler_rejects_source_bytes_that_do_not_match_the_policy(self) -> None:
        different_policy = copy.deepcopy(self.policy)
        different_policy["policy_id"] = "different-policy"
        source = json.dumps(different_policy, separators=(",", ":")).encode("utf-8")
        with self.assertRaisesRegex(PolicyV2Error, "do not represent"):
            compile_policy_document(self.policy, source)

    def test_reformatting_source_changes_source_digest_not_semantic_policy_digest(self) -> None:
        compact = json.dumps(self.policy, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        reformatted = compile_policy_document(self.policy, compact)
        self.assertNotEqual(self.compiled["source_sha256"], reformatted["source_sha256"])
        self.assertEqual(self.compiled["policy_sha256"], reformatted["policy_sha256"])

    def test_independent_verification_succeeds_and_discloses_source_digest_limitation(self) -> None:
        report = verify_compiled_document(self.compiled, self.compiled["policy_sha256"])
        self.assertTrue(report["valid"])
        self.assertFalse(report["source_bytes_verified"])

    def test_verification_rejects_wrong_expected_digest_and_tampered_content(self) -> None:
        with self.assertRaisesRegex(PolicyV2Error, "independently supplied"):
            verify_compiled_document(self.compiled, "0" * 64)
        tampered = copy.deepcopy(self.compiled)
        tampered["policy"]["revision"] += 1
        with self.assertRaisesRegex(PolicyV2Error, "digest"):
            verify_compiled_document(tampered, self.compiled["policy_sha256"])

    def test_verification_rejects_unormalized_compiled_policy_and_unknown_compiler(self) -> None:
        tampered = copy.deepcopy(self.compiled)
        tampered["policy"]["principals"].append(
            {"principal_id": "agent:aaa", "identity": {"kind": "posix_uid", "uid": 2103}}
        )
        with self.assertRaisesRegex(PolicyV2Error, "canonical semantic order"):
            verify_compiled_document(tampered, self.compiled["policy_sha256"])
        tampered = copy.deepcopy(self.compiled)
        tampered["compiler_version"] = "future-compiler"
        with self.assertRaisesRegex(PolicyV2Error, "unsupported compiler"):
            verify_compiled_document(tampered, self.compiled["policy_sha256"])

    def test_compiled_envelope_rejects_unknown_fields(self) -> None:
        tampered = copy.deepcopy(self.compiled)
        tampered["trusted"] = True
        with self.assertRaises(PolicyV2Error):
            verify_compiled_document(tampered, self.compiled["policy_sha256"])

    def test_compiled_output_is_create_only_mode_0600_and_never_changes_source(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "policy.json"
            output = Path(directory) / "compiled.json"
            source.write_bytes(self.source_bytes)
            original = source.read_bytes()
            report = write_compiled_policy(source, output)
            self.assertTrue(report["valid"])
            self.assertEqual(source.read_bytes(), original)
            output_bytes = output.read_bytes()
            if os.name == "posix":
                self.assertEqual(os.stat(str(output)).st_mode & 0o777, 0o600)
            with self.assertRaises(PolicyV2Error):
                write_compiled_policy(source, output)
            self.assertEqual(output.read_bytes(), output_bytes)

    def test_source_symlink_is_rejected(self) -> None:
        if not hasattr(os, "symlink"):
            self.skipTest("symlinks are unavailable")
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "target.json"
            link = Path(directory) / "policy.json"
            target.write_bytes(self.source_bytes)
            os.symlink(str(target), str(link))
            with self.assertRaisesRegex(PolicyV2Error, "symbolic link"):
                load_policy_file(link)

    def test_output_symlink_cannot_replace_or_modify_its_target(self) -> None:
        if not hasattr(os, "symlink"):
            self.skipTest("symlinks are unavailable")
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "policy.json"
            victim = Path(directory) / "victim.json"
            output = Path(directory) / "compiled.json"
            source.write_bytes(self.source_bytes)
            victim.write_bytes(b"operator-owned bytes")
            os.symlink(str(victim), str(output))
            with self.assertRaises(PolicyV2Error):
                write_compiled_policy(source, output)
            self.assertEqual(victim.read_bytes(), b"operator-owned bytes")


class PolicyV2EvaluationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = with_path_constraint(policy_example())

    def test_one_exact_allow_rule_allows_matching_action_and_arguments(self) -> None:
        report = policy_decision(self.policy, arguments={"path": "/workspace/docs/guide.md"})
        self.assertEqual(report["decision"], "allow")
        self.assertEqual(report["reason"], "single_matching_allow_rule")
        self.assertEqual(report["matched_rule_ids"], ["read-documents"])

    def test_default_deny_and_exact_target_matching(self) -> None:
        self.assertEqual(policy_decision(self.policy, target="write_file", arguments={"path": "/workspace/docs/a"})["decision"], "deny")
        self.assertEqual(policy_decision(self.policy, target="read_*", arguments={"path": "/workspace/docs/a"})["decision"], "deny")
        self.assertEqual(policy_decision(self.policy, arguments={"path": "/workspace/private/a"})["decision"], "deny")

    def test_any_matching_deny_overrides_matching_allow(self) -> None:
        denied = copy.deepcopy(self.policy["rules"][0])
        denied["rule_id"] = "deny-this-action"
        denied["effect"] = "deny"
        denied.pop("grant")
        self.policy["rules"].append(denied)
        report = policy_decision(self.policy, arguments={"path": "/workspace/docs/guide.md"})
        self.assertEqual(report["decision"], "deny")
        self.assertEqual(report["reason"], "deny_rule_matched")
        self.assertEqual(report["matched_rule_ids"], ["deny-this-action"])

    def test_multiple_matching_allow_rules_are_ambiguous_deny(self) -> None:
        second = copy.deepcopy(self.policy["rules"][0])
        second["rule_id"] = "read-documents-second-grant"
        second["grant"]["max_uses"] = 1
        self.policy["rules"].append(second)
        report = policy_decision(self.policy, arguments={"path": "/workspace/docs/guide.md"})
        self.assertEqual(report["decision"], "deny")
        self.assertEqual(report["reason"], "ambiguous_allow_rules")
        self.assertEqual(report["matched_rule_ids"], ["read-documents", "read-documents-second-grant"])

    def test_approval_requirement_is_not_reported_as_allow(self) -> None:
        self.policy["rules"][0]["grant"]["approval"] = "required"
        report = policy_decision(self.policy, arguments={"path": "/workspace/docs/guide.md"})
        self.assertEqual(report["decision"], "require_approval")

    def test_argument_key_and_value_constraints_fail_closed(self) -> None:
        self.assertEqual(policy_decision(self.policy, arguments={"path": "/workspace/docs/a", "extra": True})["decision"], "deny")
        self.assertEqual(policy_decision(self.policy, arguments={})["decision"], "deny")
        self.assertEqual(policy_decision(self.policy, arguments={"path": "/workspace/docstore/a"})["decision"], "deny")
        self.assertEqual(policy_decision(self.policy, arguments={"path": "/workspace/docs/../private"})["decision"], "deny")

    def test_bool_is_not_treated_as_integer_for_argument_constraints(self) -> None:
        policy = with_path_constraint(policy_example(), "int_range", None)
        policy["rules"][0]["actions"][0]["constraints"]["properties"]["path"] = {
            "op": "int_range", "min": 1, "max": 5
        }
        policy["rules"][0]["actions"][0]["constraints"] = {
            "allowed_keys": ["count"], "required_keys": ["count"],
            "properties": {"count": {"op": "int_range", "min": 1, "max": 5}},
        }
        report = policy_decision(policy, arguments={"count": True})
        self.assertEqual(report["decision"], "deny")
        self.assertEqual(policy_decision(policy, arguments={"count": 3})["decision"], "allow")

    def test_unknown_principal_and_server_deny(self) -> None:
        principal = evaluate_policy(
            self.policy, principal_id="agent:unknown", server_id="mcp:workspace-files",
            method="tools/call", target="read_file", arguments={"path": "/workspace/docs/a"},
        )
        server = evaluate_policy(
            self.policy, principal_id="agent:review", server_id="mcp:unknown",
            method="tools/call", target="read_file", arguments={"path": "/workspace/docs/a"},
        )
        self.assertEqual(principal["reason"], "principal_not_configured")
        self.assertEqual(server["reason"], "server_not_configured")

    def test_invalid_evaluation_argument_object_is_rejected(self) -> None:
        with self.assertRaises(PolicyV2Error):
            policy_decision(self.policy, arguments=[("path", "/workspace/docs/a")])


if __name__ == "__main__":
    unittest.main()
