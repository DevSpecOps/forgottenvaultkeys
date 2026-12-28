"""Unit tests for the transport-neutral v1 profile policy engine."""

from __future__ import annotations

import unittest

from fvk.policy_engine import PolicyEngineError, ProfilePolicyEngine


def profile(**overrides):
    value = {
        "agents": ["codex", "reviewer-*"],
        "allow_tools": ["read_*", "search_?ocs"],
        "deny_tools": ["read_private_*", "*delete*"],
        "allow_resources": ["file:///workspace/*", "https://docs.example/*"],
        "deny_resources": ["*secret*"],
        "allow_prompts": ["safe_*"],
        "deny_prompts": ["*_admin"],
    }
    value.update(overrides)
    return value


class TestProfilePolicyEngine(unittest.TestCase):
    def test_allowed_tool_returns_legacy_allow_reason_and_matched_pattern(self):
        engine = ProfilePolicyEngine(profile())
        result = engine.evaluate_tool("read_file")
        self.assertTrue(result.allowed)
        self.assertEqual(result.decision, "allow")
        self.assertEqual(result.reason, "profile_allow")
        self.assertEqual(result.matched_pattern, "read_*")

    def test_deny_pattern_takes_precedence_over_allow_pattern(self):
        engine = ProfilePolicyEngine(profile())
        result = engine.evaluate_tool("read_private_key")
        self.assertFalse(result.allowed)
        self.assertEqual(result.decision, "deny")
        self.assertEqual(result.reason, "profile_denylist")
        self.assertEqual(result.matched_pattern, "read_private_*")

    def test_unmatched_target_uses_legacy_not_allowlisted_reason(self):
        engine = ProfilePolicyEngine(profile())
        result = engine.evaluate_tool("execute_shell")
        self.assertFalse(result.allowed)
        self.assertEqual(result.reason, "profile_not_allowlisted")
        self.assertIsNone(result.matched_pattern)

    def test_empty_allowlist_denies_every_target_even_without_deny_patterns(self):
        engine = ProfilePolicyEngine(profile(allow_tools=[], deny_tools=[]))
        result = engine.evaluate_tool("read_file")
        self.assertFalse(result.allowed)
        self.assertEqual(result.reason, "profile_not_allowlisted")

    def test_resource_and_prompt_rules_use_their_own_pattern_sets(self):
        engine = ProfilePolicyEngine(profile())
        resource_allow = engine.evaluate_resource("file:///workspace/README.md")
        resource_deny = engine.evaluate_resource("file:///workspace/secret.txt")
        prompt_allow = engine.evaluate_prompt("safe_review")
        prompt_deny = engine.evaluate_prompt("safe_admin")
        self.assertEqual((resource_allow.allowed, resource_allow.reason), (True, "profile_allow"))
        self.assertEqual((resource_deny.allowed, resource_deny.reason), (False, "profile_denylist"))
        self.assertEqual((prompt_allow.allowed, prompt_allow.reason), (True, "profile_allow"))
        self.assertEqual((prompt_deny.allowed, prompt_deny.reason), (False, "profile_denylist"))

    def test_matching_is_case_sensitive_like_fnmatchcase(self):
        engine = ProfilePolicyEngine(profile())
        self.assertTrue(engine.evaluate_tool("read_file").allowed)
        result = engine.evaluate_tool("Read_file")
        self.assertFalse(result.allowed)
        self.assertEqual(result.reason, "profile_not_allowlisted")

    def test_question_mark_wildcard_matches_exactly_one_character(self):
        engine = ProfilePolicyEngine(profile())
        self.assertTrue(engine.evaluate_tool("search_docs").allowed)
        self.assertFalse(engine.evaluate_tool("search_docsx").allowed)

    def test_agent_profile_selection_is_evaluated_by_the_same_engine(self):
        engine = ProfilePolicyEngine(profile())
        self.assertTrue(engine.evaluate_agent("codex").allowed)
        self.assertTrue(engine.evaluate_agent("reviewer-ci").allowed)
        result = engine.evaluate_agent("cursor")
        self.assertFalse(result.allowed)
        self.assertEqual(result.reason, "agent_not_in_profile")

    def test_engine_snapshots_patterns_instead_of_retaining_mutable_lists(self):
        original = profile()
        engine = ProfilePolicyEngine(original)
        original["allow_tools"].clear()
        original["deny_tools"].append("read_*")
        self.assertTrue(engine.evaluate_tool("read_file").allowed)

    def test_first_matching_pattern_is_reported_deterministically(self):
        engine = ProfilePolicyEngine(profile(allow_tools=["read_*", "read_file"]))
        result = engine.evaluate_tool("read_file")
        self.assertEqual(result.matched_pattern, "read_*")

    def test_rejects_missing_or_malformed_pattern_fields(self):
        invalid_profiles = [
            {},
            profile(agents=[]),
            profile(allow_tools="read_*"),
            profile(deny_resources=["", "*secret*"]),
            profile(allow_prompts=["safe_*", "safe_*"]),
        ]
        for invalid in invalid_profiles:
            with self.subTest(invalid=invalid):
                with self.assertRaises(PolicyEngineError):
                    ProfilePolicyEngine(invalid)

    def test_rejects_invalid_agent_or_target_identifiers(self):
        engine = ProfilePolicyEngine(profile())
        for invalid in (None, ""):
            with self.subTest(agent=invalid):
                with self.assertRaises(PolicyEngineError):
                    engine.evaluate_agent(invalid)  # type: ignore[arg-type]
            with self.subTest(target=invalid):
                with self.assertRaises(PolicyEngineError):
                    engine.evaluate_tool(invalid)  # type: ignore[arg-type]

    def test_rejects_unknown_target_kind(self):
        engine = ProfilePolicyEngine(profile())
        for invalid_kind in ("server", [], None):
            with self.subTest(kind=invalid_kind):
                with self.assertRaises(PolicyEngineError):
                    engine.evaluate_target(invalid_kind, "example")  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
