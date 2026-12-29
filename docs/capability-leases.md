# Capability Leases and Invocation-bound Operator Approval (v1.14)

- **Capability leases introduced in:** 1.13.0; invocation-bound approval added in 1.14.0 (both internal milestones)
- **Runtime dependencies:** none
- **Strict transport in this milestone:** MCP stdio
- **Supported runtime platforms:** Linux and macOS POSIX filesystems; other platforms fail closed

## What a lease means

A capability lease grants one principal a bounded set of exact MCP actions for one task, session, and configured upstream server. It is an additional narrowing layer on top of the v1 trusted Agent Guard profile:

1. The v1 profile must allow the agent and target.
2. The operator-issued lease must grant the exact MCP method and exact target name/URI.
3. The request arguments must match the lease's bounded top-level constraint grammar.
4. The complete lease-parent chain must remain active, unexpired, unrevoked, and within every ancestor's budget.
5. The gateway must reserve each applicable use/rate budget before writing the request upstream.

The lease cannot widen the v1 profile. A profile denial remains a denial even when a lease grants that action. v1.13 does not replace v1 glob profiles with the v2 capability model; it adds an exact-action lease on top.

## Trust domains and OS identities

A production strict deployment must use four distinct local non-root/root identities:

| Identity | Responsibility | Must be able to write |
|---|---|---|
| `root` / policy operator | Owns trusted policy and capability registry; issues, attenuates and revokes leases | Operator policy/capability stores |
| `fvk-gateway` | Runs FVK, validates leases and reserves runtime budgets | Its own 0700 runtime-state directory only |
| `fvk-agent` | Downstream AI-agent process | Its own workspace; not FVK stores or gateway state |
| `fvk-mcp` | Upstream MCP server/tool process | Only the narrowly provisioned workspace/resources it needs |

The agent and MCP server accounts must not be members of the operator store group. Both UIDs must resolve through the local account database so FVK can inspect supplementary groups. The gateway, agent, server and operator UIDs must all be distinct. The gateway state directory must be owned by `fvk-gateway`, mode `0700`, outside the project and both operator stores. Its parent directories cannot be owned by the agent/server identities.

**Important identity limitation:** stdio carries JSON-RPC bytes, not an authenticated operating-system peer credential. `--agent-uid` and `--server-uid` are assertions supplied by a protected supervisor/launcher and bound into the lease; FVK does not cryptographically authenticate the peer from the stdio stream. The surrounding process manager must ensure only the intended agent can reach the gateway and that the agent cannot start the upstream server directly or access operator stores.

The upstream MCP command must actually run under `fvk-mcp`, separately from the gateway. `run_stdio_proxy` itself does not change the child UID; configure the protected launcher to use a privilege-dropping wrapper (shown below), and use a narrowly scoped `sudoers` rule or equivalent supervisor policy that permits only the intended server command. The `--server-uid` value is the operator's expected UID, not proof that the wrapper dropped privileges. Do not deploy strict capability mode with an upstream that inherits the gateway UID: a same-UID upstream could alter the gateway's private usage counters.

## Provision the operator stores

First create the same operator group used by the v1.12 Trusted Policy Store. For example:

```bash
sudo groupadd --system fvk-policy
sudo install -d -o root -g fvk-policy -m 2750 /etc/fvk/policies
sudo install -d -o root -g fvk-policy -m 2750 /etc/fvk/capabilities
sudo usermod -aG fvk-policy fvk-gateway
```

Provision local, non-login OS accounts for the gateway, downstream agent and upstream MCP server (for example `fvk-gateway`, `fvk-agent` and `fvk-mcp`). Add only `fvk-gateway` to `fvk-policy`; do not add `fvk-agent` or `fvk-mcp`. Restart the gateway service after changing supplementary groups so the process picks up its new group membership. The gateway needs group-read access to policy/capability stores; the agent and upstream server must not.

Install and pin the trusted `.fvk.toml` as described in [Trusted Policy Store](policy-trust-store.md). Then initialize a separate capability registry against that exact policy digest:

```bash
sudo fvk capability store-init \
  --store /etc/fvk/capabilities/workspace-files \
  --root /srv/agent-project \
  --trusted-policy-store /etc/fvk/policies/production-2026-12-29 \
  --trusted-policy-sha256 <64-lowercase-hex-policy-digest> \
  --json
```

The capability store is new and immutable as a deployment location; it is not the same directory as the trusted policy store. The registry directory and `leases/` directory use mode `2750` (setgid, operator owner read/write/traverse, operator group read/traverse); manifest, registry and immutable lease records use mode `0440`. The `.registry.lock` coordination file uses mode `0640`: it is owned by the operator and its group is `fvk-policy`; the owner can take an exclusive mutation lock, while the gateway group has read-only access for a shared read/forward lock. The agent and MCP server accounts are not members of this group. Directory/file ownership must match the trusted policy operator UID/GID. The setgid bit ensures new leases and metadata inherit the operator group. The operator account that owns the policy store initializes, issues, attenuates and revokes leases. The agent-facing runtime can only read the registry and lease files through the operator group.

## Lease specification and issuance

Write the reviewed lease specification to an operator-controlled file. Example: one exact `read_file` tool, restricted to paths below `/workspace/docs`, and no recursive read:

```json
{
  "principal": "codex",
  "agent_uid": 2101,
  "server_uid": 2102,
  "task_id": "review-task",
  "session_id": "session-001",
  "server_id": "workspace-files",
  "ttl_seconds": 900,
  "max_uses": 40,
  "rate_limit": {"max_calls": 10, "window_seconds": 60},
  "approval": "never",
  "actions": [
    {
      "method": "tools/call",
      "target": "read_file",
      "constraints": {
        "allowed_keys": ["path", "recursive"],
        "required_keys": ["path"],
        "properties": {
          "path": {"op": "path_prefix", "value": "/workspace/docs"},
          "recursive": {"op": "equals", "value": false}
        }
      }
    }
  ]
}
```

`agent_uid` and `server_uid` are positive, distinct, non-root UIDs, and both must differ from the operator and gateway UIDs. They must map to existing local accounts; the agent/server supplementary groups must exclude the operator store group. The server UID is bound into the lease so it cannot change during attenuation.

Issue the lease as the operator account:

```bash
sudo fvk capability issue \
  --store /etc/fvk/capabilities/workspace-files \
  --root /srv/agent-project \
  --spec /etc/fvk/lease-specs/review-task.json \
  --json
```

The returned opaque `lease_id` belongs in the protected launcher configuration. Do not expose it, the store paths, or the policy digest to the agent. The JSON specification has bounded fields: TTL is at most 24 hours; use count is capped at 100,000; a sliding-window budget supports at most 10,000 calls over at most 86,400 seconds; there are at most 64 exact action grants. Unknown fields and duplicate method/target pairs are rejected.

## Supported action and argument constraints

v1.13 supports the exact MCP methods `tools/call`, `resources/read` and `prompts/get`. There is no glob or wildcard matching in leases. `target` is the exact tool name, resource URI or prompt name. The action's `constraints` object has exactly three members:

- `allowed_keys`: permitted top-level argument names; any extra key denies.
- `required_keys`: arguments that must be present; this must be a subset of `allowed_keys`.
- `properties`: optional typed constraints for selected allowed keys.

Every supplied top-level argument value must be a finite JSON scalar, even when its key has no additional property rule: strings are limited to 1,024 characters, integers to signed 64-bit, and floats must be finite. Nested objects and arrays are rejected rather than passed through unconstrained. The bounded scalar operators are `equals`, `one_of`, `string_prefix`, `path_prefix`, `int_range`, `number_range` and `max_length` (maximum 1,024). Booleans are not accepted as integers/numbers. `path_prefix` accepts a normalized absolute POSIX path and enforces a path-component boundary; dot segments, backslashes, control characters and prefix-confusion such as `/workspace/docsmith` for `/workspace/docs` are denied. This is a lexical argument check, not filesystem canonicalization: the MCP server/tool must independently resolve paths and enforce symlink containment before accessing files. Arbitrary expressions/regex are deliberately unsupported in this version. Resource reads and prompt retrieval can use empty argument constraints when no argument object is required by the method.

## Attenuation-only delegation

A child lease is issued by the operator with:

```bash
sudo fvk capability attenuate \
  --store /etc/fvk/capabilities/workspace-files \
  --root /srv/agent-project \
  --parent <parent-lease-id> \
  --spec /etc/fvk/lease-specs/review-child.json \
  --json
```

The child must preserve principal, agent UID, server UID, task, session, server and policy digest. It may remove exact actions, reduce allowed keys, add required keys, tighten property constraints, shorten expiry, lower use/rate budgets, or add an approval requirement. It cannot extend expiry, increase budgets, change the target/server/principal/identity, weaken an approval requirement or add a new action. The full chain is re-read and verified on every invocation; maximum depth is one root plus eight child leases.

## Verify and revoke

```bash
sudo fvk capability verify \
  --store /etc/fvk/capabilities/workspace-files \
  --root /srv/agent-project \
  --lease <lease-id> \
  --policy-sha256 <64-lowercase-hex-policy-digest> \
  --principal codex --agent-uid 2101 --server-uid 2102 \
  --task review-task --session session-001 \
  --server-id workspace-files --json

sudo fvk capability revoke \
  --store /etc/fvk/capabilities/workspace-files \
  --root /srv/agent-project --lease <lease-id> --json
```

Revocation is idempotent. Revoking a parent invalidates every descendant because the complete ancestry is evaluated for every request. Lease files are not edited or deleted; the operator registry records revocation. A missing, corrupt, replaced or malformed registry/lease record fails closed.

## Launch the strict gateway

Create a persistent runtime-state directory owned by the gateway account:

```bash
sudo install -d -o fvk-gateway -g fvk-gateway -m 0700 /var/lib/fvk/gateway-state
```

The gateway launcher then supplies the protected policy digest, capability store/lease, exact task/session/server, and the two asserted process UIDs. The upstream command is wrapped so the MCP process actually runs with its separate UID:

```bash
sudo -u fvk-gateway -- fvk mcp-proxy \
  --root /srv/agent-project \
  --agent codex \
  --session session-001 \
  --trusted-policy-store /etc/fvk/policies/production-2026-12-29 \
  --trusted-policy-sha256 <64-lowercase-hex-policy-digest> \
  --require-trusted-policy \
  --capability-store /etc/fvk/capabilities/workspace-files \
  --capability-lease <opaque-lease-id> \
  --capability-state-dir /var/lib/fvk/gateway-state \
  --task review-task \
  --server-id workspace-files \
  --agent-uid 2101 \
  --server-uid 2102 \
  -- sudo -n -u fvk-mcp -- python -m example_mcp_server
```

Adapt the launcher to your service manager and configure `sudoers`/the supervisor so `fvk-gateway` can execute only the intended MCP server command as `fvk-mcp`, with the minimum environment and filesystem permissions needed. Do not grant the agent direct access to the upstream executable, gateway state directory, trusted policy store or capability registry. The agent and server accounts must not belong to `fvk-policy`. The proxy's `--agent-uid`/`--server-uid` values are configuration assertions and bindings, not a way to authenticate a stdio peer; the supervisor/process topology is the trust anchor.

## Runtime accounting and failure behavior

The gateway takes a shared `.registry.lock` from capability verification through the upstream pipe write; operator mutations (including revocation) take the exclusive lock. This makes revocation wait for already admitted calls to cross the forwarding boundary and ensures later calls observe the new registry. Revocation cannot undo a request already written to the upstream process, nor stop work which is already executing. The gateway reserves all parent/child budgets before forwarding. A crash during multi-lease counter updates can conservatively over-consume a budget, but cannot create extra allowance. Per-lease use counters and sliding-window timestamps are stored atomically in the gateway's mode-0700 state directory. A wall-clock rollback after first use denies further invocation until the clock is corrected; an unexplained state/clock corruption also fails closed. Keep this directory persistent across restarts: deleting it resets accounting. It is trusted runtime state, not an immutable operator receipt; a compromised gateway account or privileged administrator can alter it. v1.15 adds the operator-owned action receipt service; v1.16 adds the separate operator-owned [MCP Tool Descriptor Integrity](tool-descriptor-integrity.md) store. Both checks are independent of lease enforcement.

Every request is re-checked against the current operator registry, full parent chain, revocation list, policy digest, process identity assertions, exact action and argument constraints. Only after a successful check and budget reservation is the request forwarded. A denied capability returns a local MCP error, is recorded with reason `capability_lease_deny` in the existing FVK policy ledger, and never reaches the upstream server. Denied actions do not consume use/rate budgets. Existing raw payloads and argument values are not copied into the policy ledger.

`approval = "required"` is now enforced by the v1.14 independent operator approval provider. The v1.13 behavior (no provider and fail-closed denial) remains the historical behavior of that milestone; a v1.14 gateway must be explicitly configured with `--approval-store` or it refuses startup for a required-approval lease. `approval = "never"` continues without an operator pause.

## Invocation-bound operator approval (v1.14)

Approval is a separate OS-level trust domain, not an MCP conversation. The gateway creates an immutable challenge after validating the exact lease action and arguments. The trusted operator reviews it from a separate interactive terminal and approves or denies by typing the complete invocation SHA-256. The MCP client, agent prompt, Elicitation form, `inputResponses` and server `requestState` cannot produce an approval.

### Provision the approval store

Reuse the trusted operator group (`fvk-policy`) and keep the approval store outside the project, trusted policy store and capability registry. The gateway account must be a member of `fvk-policy`; the agent and upstream MCP server accounts must not be members. The operator owns the store and decisions; the gateway can create request files and read decisions but cannot replace them.

```bash
sudo install -d -o root -g fvk-policy -m 2750 /etc/fvk/approvals
sudo fvk approval store-init \
  --store /etc/fvk/approvals/workspace-files \
  --root /srv/agent-project \
  --trusted-policy-store /etc/fvk/policies/production-2026-12-29 \
  --trusted-policy-sha256 <64-lowercase-hex-policy-digest> \
  --capability-store /etc/fvk/capabilities/workspace-files \
  --gateway-uid "$(id -u fvk-gateway)" \
  --state-dir /var/lib/fvk/gateway-state \
  --json
```

The operator store root is mode `2710`, the request inbox is sticky mode `3730`, and the decisions directory is mode `2710`. The manifest, gateway request records and operator decision records are mode `0440`. The manifest also binds the single persistent gateway runtime-state path and its filesystem device/inode (mode `0700`, owned by `fvk-gateway`); startup refuses to attach the approval store to a different, deleted/recreated or replaced state directory. This keeps capability budgets and one-use approval markers in one persistent location. The request inbox is not listable by the gateway group; the gateway opens only the request ID it created. Parent directories must be real, protected directories with the operator group and setgid bit. Initialization refuses existing paths and binds the exact policy digest, capability manifest bytes and gateway UID. If a capability-store manifest or policy binding changes, create and review a new approval store rather than editing the immutable manifest. Linux/macOS POSIX ACL and ownership checks are enforced; unsupported platforms fail closed.

### Configure the gateway

Add the approval store and bounded wait to the existing strict launcher. For the earlier example, the invocation becomes:

```bash
sudo -u fvk-gateway -- fvk mcp-proxy \
  --root /srv/agent-project \
  --agent codex \
  --session session-001 \
  --trusted-policy-store /etc/fvk/policies/production-2026-12-29 \
  --trusted-policy-sha256 <64-lowercase-hex-policy-digest> \
  --require-trusted-policy \
  --capability-store /etc/fvk/capabilities/workspace-files \
  --capability-lease <opaque-lease-id> \
  --capability-state-dir /var/lib/fvk/gateway-state \
  --approval-store /etc/fvk/approvals/workspace-files \
  --approval-timeout 120 \
  --task review-task \
  --server-id workspace-files \
  --agent-uid 2101 \
  --server-uid 2102 \
  -- sudo -n -u fvk-mcp -- python -m example_mcp_server
```

`--approval-timeout` accepts 1–600 seconds (default 120). A request expires at the earlier of the configured wait deadline and its capability lease expiry. If a lease marked `required` is loaded without a valid approval store, startup fails closed before the upstream server is spawned. Do not mount or expose the approval store to the agent or MCP server.

### Review and decide

Run these commands as the trusted policy operator from a real interactive terminal (for example, a separate SSH operator session):

```bash
sudo fvk approval list \
  --store /etc/fvk/approvals/workspace-files \
  --root /srv/agent-project

sudo fvk approval approve \
  --store /etc/fvk/approvals/workspace-files \
  --root /srv/agent-project \
  --request-id <32-lowercase-hex-request-id>

# Or explicitly reject the exact request:
sudo fvk approval deny \
  --store /etc/fvk/approvals/workspace-files \
  --root /srv/agent-project \
  --request-id <32-lowercase-hex-request-id>
```

The interactive screen shows principal/task/session, all four UIDs, server, lease and policy digests, method/target, redacted scalar arguments, MCP parameter keys, the semantic-context digest and both expiries. Common credential fields, bearer values and URL credentials are redacted; the digest always covers the original values. Raw `inputResponses`, `requestState` and vendor-specific context values are not displayed, because they may carry secrets. Their names and full-context digest are shown and the values are cryptographically bound to the approved challenge. **Do not approve a request when the undisplayed context could materially change the operation or when the visible summary is insufficient to make an informed decision.**

The operator must type the complete 64-character invocation SHA-256 shown on screen. There is no `--yes` mode, no unattended approve command and no approval protocol on the agent's stdin. Approve/deny refuses non-interactive callers. A decision is immutable and bound to the exact request bytes, challenge nonce, invocation digest and operator UID. A different request, changed argument/context, expired challenge, replayed decision or wrong operator identity is denied.

### Forwarding, revocation and runtime state

The gateway does not hold the capability registry shared lock while a person reviews the request, so the operator can revoke a lease or ancestor during the wait. After approval, the gateway reacquires the lock and revalidates the trusted policy, complete lease ancestry, identity bindings, exact action/arguments, expiry and revocation state. Revocation during the wait wins. Only after these checks does the gateway atomically mark the challenge as consumed and reserve parent/child use/rate budgets; the shared registry lock remains held through the upstream pipe write. Denied, timed-out, expired, malformed, mismatched and replayed approvals do not reserve budgets or reach the upstream server.

The private gateway runtime-state directory stores one durable mode-0600 consumption marker per successful approval, in addition to lease budget state. Keep it persistent and protected across restarts. Do not remove markers or reset the state directory while any bound lease can still be active; deleting runtime state can reset budgets and replay protection. Plan retention/retirement of a task-scoped state directory only after all leases bound to it have expired and the gateway using it is stopped. This is replay-protection state, not the separate operator-owned v1.15 action receipt/checkpoint store.

## Security limitations

- Capability registry and immutable lease digests are protected by operator-owned POSIX permissions and the independent v1.12 trusted policy store; this is not a public-key signature or a non-repudiation protocol.
- Local OS UIDs and supplementary groups are checked at gateway startup and on each call. If the launcher lies about `agent_uid`/`server_uid`, stdio itself cannot detect that. The upstream UID is actually dropped by the protected supervisor command wrapper, not by `run_stdio_proxy`.
- The agent-facing OS identity must not have direct access to the MCP server or bypass the gateway by launching an equivalent command. The gateway cannot prevent arbitrary execution available under the agent's own account.
- The MCP server must not share the gateway UID or operator store group; otherwise it could interfere with private runtime usage state or read operator policy/lease files.
- Runtime use counters and approval-consumption markers are mutable by the gateway account. One approval store binds to one persistent mode-0700 runtime-state path and filesystem identity; do not delete/recreate it or attach the store to multiple gateways/state directories. Recovery from a lost state directory requires re-provisioning the capability/approval stores and issuing new leases. Root/operator/gateway compromise is outside this local permission boundary.
- Linux/macOS POSIX ACL checks are implemented; Windows and other POSIX variants fail closed pending native ACL/account-group support.
- v1.14 implements exact invocation approval for strict MCP stdio capability leases. v1.15 adds the operator-owned intent/outcome receipt service for strict stdio `tools/call`, `resources/read` and `prompts/get`; its HMAC key and receipt/checkpoint files are inaccessible to the gateway and agent. The local checkpoint directory is not remote WORM storage and does not defend against operator/root/host compromise. v1.16 adds canonical tool descriptor pins, and v1.17 adds the stateless Streamable HTTP ingress described in [its operations guide](streamable-http.md).
