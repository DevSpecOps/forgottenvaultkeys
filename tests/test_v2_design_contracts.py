"""Regression tests for the accepted, not-yet-implemented v2 design schemas."""

from __future__ import annotations

import copy
import json
import re
import unittest
from pathlib import Path
from typing import Any, Dict

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_ROOT = ROOT / "docs" / "schemas"
POLICY_SCHEMA_PATH = SCHEMA_ROOT / "fvk.policy.v2.schema.json"
COMPILED_SCHEMA_PATH = SCHEMA_ROOT / "fvk.compiled-policy.v2.schema.json"
POLICY_CONTRACT_PATH = ROOT / "docs" / "policy-v2-contract.md"


def _read_json(path: Path) -> Dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _policy_example() -> Dict[str, Any]:
    markdown = POLICY_CONTRACT_PATH.read_text(encoding="utf-8")
    match = re.search(r"```json\s*(\{.*?\})\s*```", markdown, flags=re.DOTALL)
    if match is None:
        raise AssertionError("Policy v2 contract must contain one normative JSON example")
    return json.loads(match.group(1))


class V2DesignContractSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.policy_schema = _read_json(POLICY_SCHEMA_PATH)
        cls.compiled_schema = _read_json(COMPILED_SCHEMA_PATH)
        Draft202012Validator.check_schema(cls.policy_schema)
        Draft202012Validator.check_schema(cls.compiled_schema)
        cls.format_checker = FormatChecker()
        cls.policy_validator = Draft202012Validator(
            cls.policy_schema, format_checker=cls.format_checker
        )
        registry = Registry().with_resource(
            cls.policy_schema["$id"], Resource.from_contents(cls.policy_schema)
        )
        cls.compiled_validator = Draft202012Validator(
            cls.compiled_schema,
            registry=registry,
            format_checker=cls.format_checker,
        )
        cls.policy = _policy_example()

    def _with_constraint(self, constraint: Dict[str, Any]) -> Dict[str, Any]:
        policy = copy.deepcopy(self.policy)
        action_constraints = policy["rules"][0]["actions"][0]["constraints"]
        action_constraints["allowed_keys"] = ["value"]
        action_constraints["required_keys"] = ["value"]
        action_constraints["properties"] = {"value": constraint}
        return policy

    def test_schemas_and_normative_source_example_are_valid(self) -> None:
        self.assertEqual(
            self.policy_schema["$schema"],
            "https://json-schema.org/draft/2020-12/schema",
        )
        self.assertEqual(
            self.compiled_schema["$schema"],
            "https://json-schema.org/draft/2020-12/schema",
        )
        self.policy_validator.validate(self.policy)

    def test_compiled_policy_resolves_local_source_schema_reference(self) -> None:
        compiled = {
            "schema": "fvk.compiled-policy.v2",
            "schema_version": 2,
            "canonicalization": "RFC8785-JCS",
            "compiler_version": "2.0.0",
            "source_sha256": "a" * 64,
            "policy_sha256": "b" * 64,
            "policy": self.policy,
        }
        self.compiled_validator.validate(compiled)

    def test_schema_rejects_unknown_fields_and_non_deny_default(self) -> None:
        unknown = copy.deepcopy(self.policy)
        unknown["unexpected"] = True
        self.assertFalse(self.policy_validator.is_valid(unknown))

        default_allow = copy.deepcopy(self.policy)
        default_allow["defaults"]["effect"] = "allow"
        self.assertFalse(self.policy_validator.is_valid(default_allow))

    def test_schema_rejects_transport_identity_mismatch(self) -> None:
        invalid = copy.deepcopy(self.policy)
        invalid["servers"][0]["transport"] = "streamable-http"
        self.assertFalse(self.policy_validator.is_valid(invalid))

    def test_schema_requires_grants_only_for_allow_rules(self) -> None:
        allow_without_grant = copy.deepcopy(self.policy)
        allow_without_grant["rules"][0].pop("grant")
        self.assertFalse(self.policy_validator.is_valid(allow_without_grant))

        deny_with_grant = copy.deepcopy(self.policy)
        deny_with_grant["rules"][0]["effect"] = "deny"
        self.assertFalse(self.policy_validator.is_valid(deny_with_grant))

    def test_schema_rejects_unknown_methods_and_argument_operators(self) -> None:
        invalid_method = copy.deepcopy(self.policy)
        invalid_method["rules"][0]["actions"][0]["method"] = "tools/delete"
        self.assertFalse(self.policy_validator.is_valid(invalid_method))

        invalid_operator = self._with_constraint({"op": "regex", "value": ".*"})
        self.assertFalse(self.policy_validator.is_valid(invalid_operator))

    def test_scalar_equality_accepts_typed_values_in_the_jcs_domain(self) -> None:
        for value in (3, 3.0, 3.5, True, None, "value"):
            with self.subTest(value=value):
                self.policy_validator.validate(
                    self._with_constraint({"op": "equals", "value": value})
                )

    def test_scalar_and_numeric_ranges_reject_unsafe_integer_values(self) -> None:
        for value in (9007199254740992, 1e20):
            with self.subTest(value=value):
                policy = self._with_constraint({"op": "equals", "value": value})
                self.assertFalse(self.policy_validator.is_valid(policy))

        unsafe_range = self._with_constraint({"op": "number_range", "min": 1e20})
        self.assertFalse(self.policy_validator.is_valid(unsafe_range))

    def test_number_range_accepts_safe_integers_and_finite_fractions(self) -> None:
        for bounds in ({"min": 3}, {"min": 3.5}, {"max": 4.0}):
            with self.subTest(bounds=bounds):
                self.policy_validator.validate(
                    self._with_constraint({"op": "number_range", **bounds})
                )

    def test_one_of_rejects_duplicate_values_after_numeric_equivalence(self) -> None:
        policy = self._with_constraint({"op": "one_of", "values": [3, 3.0]})
        self.assertFalse(self.policy_validator.is_valid(policy))


if __name__ == "__main__":
    unittest.main()
