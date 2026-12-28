"""Pure, transport-neutral evaluation of the existing v1 agent policy profiles."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass
from typing import Any, Dict, Mapping, Optional, Tuple


class PolicyEngineError(ValueError):
    """Raised when a profile cannot be represented by the policy engine."""


@dataclass(frozen=True)
class PolicyEvaluation:
    """A deterministic profile decision with safe, stable explanation metadata."""

    decision: str
    reason: str
    matched_pattern: Optional[str] = None

    @property
    def allowed(self) -> bool:
        """Whether the evaluated identity or target is allowed by the profile."""
        return self.decision == "allow"


@dataclass(frozen=True)
class _TargetRules:
    allow: Tuple[str, ...]
    deny: Tuple[str, ...]


class ProfilePolicyEngine:
    """Evaluate v1 profile agent and MCP-target rules without transport dependencies.

    This class intentionally preserves the established v1 semantics:

    * case-sensitive :func:`fnmatch.fnmatchcase` pattern matching;
    * deny patterns take precedence over allow patterns;
    * an empty allow list denies every target of that kind;
    * decisions use the existing ``profile_allow``, ``profile_denylist`` and
      ``profile_not_allowlisted`` reason codes.

    The engine snapshots profile patterns into immutable tuples. It performs no
    configuration I/O, MCP parsing, audit writes, payload inspection or network
    operations. Configuration syntax and detailed pattern validation remain the
    responsibility of :mod:`fvk.config`.
    """

    __slots__ = ("_agents", "_targets")

    _TARGET_FIELDS = {
        "tool": ("allow_tools", "deny_tools"),
        "resource": ("allow_resources", "deny_resources"),
        "prompt": ("allow_prompts", "deny_prompts"),
    }

    def __init__(self, profile: Mapping[str, Any]) -> None:
        if not isinstance(profile, Mapping):
            raise PolicyEngineError("policy profile must be a mapping")
        self._agents = self._read_patterns(profile, "agents", allow_empty=False)
        targets: Dict[str, _TargetRules] = {}
        for kind, (allow_field, deny_field) in self._TARGET_FIELDS.items():
            targets[kind] = _TargetRules(
                allow=self._read_patterns(profile, allow_field, allow_empty=True),
                deny=self._read_patterns(profile, deny_field, allow_empty=True),
            )
        self._targets = targets

    @staticmethod
    def _read_patterns(
        profile: Mapping[str, Any], field: str, allow_empty: bool
    ) -> Tuple[str, ...]:
        value = profile.get(field)
        if not isinstance(value, (list, tuple)):
            raise PolicyEngineError("policy profile {0} must be a list of patterns".format(field))
        if (not allow_empty and not value) or any(
            not isinstance(pattern, str) or not pattern for pattern in value
        ):
            raise PolicyEngineError("policy profile {0} contains an invalid pattern list".format(field))
        patterns = tuple(value)
        if len(patterns) != len(set(patterns)):
            raise PolicyEngineError("policy profile {0} contains duplicate patterns".format(field))
        return patterns

    @staticmethod
    def _first_match(identifier: str, patterns: Tuple[str, ...]) -> Optional[str]:
        for pattern in patterns:
            if fnmatch.fnmatchcase(identifier, pattern):
                return pattern
        return None

    def evaluate_agent(self, agent_id: str) -> PolicyEvaluation:
        """Evaluate whether an agent identifier selects this profile."""
        if not isinstance(agent_id, str) or not agent_id:
            raise PolicyEngineError("agent identifier must be a non-empty string")
        matched = self._first_match(agent_id, self._agents)
        if matched is None:
            return PolicyEvaluation("deny", "agent_not_in_profile")
        return PolicyEvaluation("allow", "agent_profile_match", matched)

    def evaluate_target(self, kind: str, identifier: str) -> PolicyEvaluation:
        """Evaluate a tool, resource or prompt target using v1 profile semantics."""
        if not isinstance(kind, str) or kind not in self._TARGET_FIELDS:
            raise PolicyEngineError("unsupported policy target kind")
        if not isinstance(identifier, str) or not identifier:
            raise PolicyEngineError("policy target identifier must be a non-empty string")
        rules = self._targets[kind]
        denied = self._first_match(identifier, rules.deny)
        if denied is not None:
            return PolicyEvaluation("deny", "profile_denylist", denied)
        allowed = self._first_match(identifier, rules.allow)
        if allowed is None:
            return PolicyEvaluation("deny", "profile_not_allowlisted")
        return PolicyEvaluation("allow", "profile_allow", allowed)

    def evaluate_tool(self, tool_name: str) -> PolicyEvaluation:
        """Evaluate one MCP tool name."""
        return self.evaluate_target("tool", tool_name)

    def evaluate_resource(self, resource_uri: str) -> PolicyEvaluation:
        """Evaluate one MCP resource URI or resource-link target."""
        return self.evaluate_target("resource", resource_uri)

    def evaluate_prompt(self, prompt_name: str) -> PolicyEvaluation:
        """Evaluate one MCP prompt name."""
        return self.evaluate_target("prompt", prompt_name)
