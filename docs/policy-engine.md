# Policy Engine Core (v1 profile semantics)

**Introduced in:** 1.10.0 internal milestone
**Module:** `fvk.policy_engine`
**Runtime dependencies:** none (Python standard library only)

## Purpose

The Policy Engine Core extracts the existing agent identity and MCP target matcher from the stdio proxy into a pure evaluator. It is the shared decision point for the current v1 profile rules and a foundation for adding another transport without copying authorization logic.

The extraction intentionally does not change the policy model. Existing `.fvk.toml` profiles continue to use agent, tool, resource and prompt glob patterns. New v2 capabilities, argument constraints, leases, approvals and trusted policy distribution are out of scope for this milestone.

## Public API

```python
from fvk import ProfilePolicyEngine

profile = {
    "agents": ["codex", "reviewer-*"],
    "allow_tools": ["read_*", "search_*"],
    "deny_tools": ["read_private_*", "*delete*"],
    "allow_resources": ["file:///workspace/*"],
    "deny_resources": ["*secret*"],
    "allow_prompts": ["review_*"],
    "deny_prompts": ["*_admin"],
}

engine = ProfilePolicyEngine(profile)

agent = engine.evaluate_agent("codex")
tool = engine.evaluate_tool("read_file")
resource = engine.evaluate_resource("file:///workspace/README.md")
prompt = engine.evaluate_prompt("review_design")

assert agent.allowed
assert tool.allowed
assert resource.allowed
assert prompt.allowed
```

`ProfilePolicyEngine` snapshots all pattern arrays into tuples during construction. Mutating the caller's original mapping later does not change the evaluator. The profile must contain an `agents` array and the allow/deny arrays for tools, resources and prompts. Empty allow/deny arrays are valid; an empty allow array means no target of that kind is allowed.

Each evaluation returns a frozen `PolicyEvaluation`:

| Field | Meaning |
|---|---|
| `decision` | `allow` or `deny` |
| `allowed` | Boolean convenience property |
| `reason` | Stable decision reason used by the existing MCP policy ledger |
| `matched_pattern` | First matching pattern in the corresponding configured list, or `None` when no allow pattern matched |

`PolicyEngineError` is raised for incomplete/malformed rule mappings, empty identifiers or unsupported target kinds. The engine does not silently reinterpret invalid policy data.

## Compatibility contract

The engine preserves these v1 rules exactly:

1. Matching uses `fnmatch.fnmatchcase` and is case-sensitive. The `.fvk.toml` validator currently permits `*` and `?` wildcard metacharacters in profile patterns and rejects bracket character-class syntax; callers should normally construct the engine from a profile returned by `load_config`.
2. Deny rules take precedence over allow rules, even when both match.
3. An empty allowlist denies every target of that kind.
4. A target that matches no deny rule and no allow rule is denied.
5. The existing MCP policy ledger reason codes remain `profile_allow`, `profile_denylist` and `profile_not_allowlisted`.
6. Agent IDs must match one of the selected profile's `agents` patterns. A mismatch still refuses proxy startup before the upstream process is launched.
7. Tool, resource and prompt lists stay separate. A pattern in one category cannot grant access in another.
8. The engine does not change Agent Guard inspection modes (`block`, `warn`, `audit`), payload scanning, request/result validation, or policy-ledger durability.

## Responsibility boundaries

| Layer | Owns |
|---|---|
| `fvk.config` | `.fvk.toml` parsing, default merging, key/type/character validation, profile selection defaults and size/mode validation |
| `fvk.policy_engine` | Pure v1 agent/profile and target allow/deny decisions, stable reason codes and matched-pattern explanation |
| `fvk.mcp_proxy` | MCP protocol validation, request/response routing, catalogue shape validation/filtering, cancellation/progress lifecycle and calling the shared engine |
| `fvk.agent_adapter` / `fvk.agent_guard` | Content inspection, block/warn/audit stage semantics, HMAC event ledger and checkpoint lifecycle |
| `fvk.agent_policy` | Payload-free MCP policy decision event persistence and verification |

The engine never reads a file, launches a process, parses a wire message, inspects a secret, writes a ledger or calls a network endpoint. It has no dependency on MCP or the Agent Guard modules.

The `agent_id` evaluated here is the configured v1 profile-selection label supplied by the existing launcher/CLI. Matching that label is not authentication of the process or human principal and does not establish a trust boundary. The v2 RFC requires a separate trusted identity context before issuing capabilities.

## Tests

`tests/test_policy_engine.py` covers allow/deny decisions, deny precedence, empty allowlists, tool/resource/prompt isolation, case sensitivity, wildcard semantics, agent matching, deterministic first-match explanation, immutable snapshots and malformed inputs. The existing MCP proxy and policy-ledger suites exercise the engine end to end, including catalogue filtering, embedded resource restrictions, startup refusal and stable audit reason codes.

Run the focused suite:

```bash
uv run --no-project --python 3.11 --with pytest python -m pytest -q \
  tests/test_policy_engine.py tests/test_agent_policy.py tests/test_mcp_proxy.py
```

The complete `scripts/validate-internal.sh` remains mandatory for an intermediate milestone. This extraction does not relax any test, platform, security or release gate.
