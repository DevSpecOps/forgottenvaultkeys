# v1 policy migration and compatibility (v1.19)

v1.19 adds a **dry-run-first migration review plan** for the existing `.fvk.toml` Agent Guard policy. The command preserves the source and does not issue a capability lease, change runtime authorization, or rewrite configuration.

## Why migration is review-only

The v1 policy consists of agent selectors and `allow_*` / `deny_*` glob patterns. The v2 capability lease is materially different: it is bound to an exact principal, agent/server OS identities, task, session, server, MCP method and target, argument constraints, expiry, use/rate budgets, approval and policy digest. Most of those values do not exist in a v1 profile and cannot be inferred safely.

In addition, absent v1 configuration and partially specified profiles inherit FVK defaults. Those defaults can include `"*"` for agents, tools, resources and prompts. A migration tool must expose inherited wildcards instead of silently turning them into v2 grants.

The migration output is schema `fvk.policy-migration-plan.v1`. It has `executable: false` and `target.status: not_generated`. It lists explicit exact targets as review candidates, but they still need principal/server/task binding and argument constraints. Wildcards are never expanded into guessed targets: the operator must compare each against an independently reviewed upstream catalogue. The plan is not a v2 policy bundle and cannot be used as a lease spec.

## Dry-run workflow

Start with validation and test fixtures on the existing project:

```bash
fvk policy validate /srv/project --json
fvk policy test --root /srv/project --tests /srv/project/policy-tests.json --json

# Default behavior is a dry-run. No file is written.
fvk policy migrate --from-v1 /srv/project/.fvk.toml --dry-run --json

# Capture the review plan explicitly if it is needed for review or CI artifacts.
fvk policy migrate --from-v1 /srv/project/.fvk.toml --dry-run --json > migration-review.json
```

The plan includes the exact source SHA-256, every effective profile, explicit versus inherited fields, effective allow/deny patterns, exact-target candidates, wildcard warnings and missing operator inputs. It does not include source file bytes, source comments or detected secret values. Policy patterns and resource identifiers may still be sensitive operational metadata; protect the report like the source policy.

## Explicit legacy-semantics acknowledgement

Writing a standalone review artifact requires an explicit acknowledgement:

```bash
fvk policy migrate \
  --from-v1 /srv/project/.fvk.toml \
  --out /srv/operator/reviews/project-v1-migration.json \
  --accept-legacy-semantics \
  --json
```

The output still has `executable: false`. The acknowledgement means only that the operator wants the v1 decision intent represented in a review artifact. It does **not** enable a runtime compatibility switch or authorize any v2 action. The destination must be new, must not be a symlink, and is created without overwriting an existing file (mode `0600` on POSIX). The source is never edited.

Without the explicit acknowledgement, the dry-run plan selects `review-deny-default`: it makes no claim that any v1 allow decision should survive migration.

## Review checklist

For each profile:

1. Confirm the effective agent identity mapping. A v1 `agents` glob selects a profile; it is not authentication of a process or principal.
2. Review every wildcard, broad target, inherited default and deny rule. Query the actual upstream catalogue independently; do not turn an observed catalogue into automatic grants.
3. For each intended action, select one exact server, MCP method and target. Define allowed/required argument keys and path/URI/value constraints.
4. Identify separate agent, gateway, upstream and operator identities. They are required lease inputs and must not be guessed from agent patterns.
5. Set lease lifetime, use/rate budgets, revocation and delegation boundaries, and whether an exact-action approval is required.
6. Add positive, negative and boundary cases to versioned policy fixtures and run them before deployment.
7. Verify the resulting operator-owned trust store, capability registry, approval provider, descriptor pins and action receipt sink independently.

A v1 `warn` or `audit` content-inspection mode is not equivalent to a v2 authorization grant. It may not turn a denied capability into permission to execute.

## Compatibility and deprecation policy

- During the 1.x line, `.fvk.toml` and the established v1 glob evaluator remain the runtime configuration contract. `fvk policy migrate` is additive and does not change it.
- The 2.0 runtime policy is expected to use explicit capabilities and deny-by-default semantics. There is no implicit automatic v1-to-v2 conversion.
- The v1.19 `--accept-legacy-semantics` option is offline review metadata only. It is not a production compatibility toggle.
- Any future runtime compatibility mode requires a separately reviewed design, an explicit operator opt-in, a visible degraded/temporary status, a bounded deprecation policy and tests proving that it cannot widen permissions. No such runtime mode is enabled by this feature.
- Existing Agent Guard/MCP policy events, archived ledgers and v1.15 receipts remain read/verify compatible. The migration command does not rewrite, upgrade or synthesize historical records.

See [the v2 RFC](rfcs/0001-agent-security-gateway-v2.md), [capability leases](capability-leases.md), [policy-as-code](policy-as-code.md) and [release policy](release-policy.md).
