# MCP stdio proxy, policy profiles, capability leases and operator approval (v1.14)

ForgottenVaultKeys v1.5 introduced an SDK-free Model Context Protocol (MCP) stdio bridge. v1.7 extended that bridge beyond `tools/call` to guard resource reads and prompt retrieval, filter tool/resource/prompt catalogues, and scan additional content-bearing results and upstream logging notifications. v1.8 aligns modern per-request metadata with MCP 2026-07-28 and adds strict multi-round-trip request/response (MRTR) handling. v1.9 adds modern request cancellation, progress correlation and inspection, bounded request lifetimes, and backward-compatible legacy progress forwarding. v1.10 extracts v1 profile matching into the transport-neutral `ProfilePolicyEngine` used by the stdio bridge. v1.11 adds the operator-facing `policy validate`, `policy test` and `policy explain` commands; see [Policy-as-Code Tooling](policy-as-code.md). The bridge uses only the Python standard library and adds no runtime dependency. v1.12 adds the immutable, operator-controlled [Trusted Policy Store](policy-trust-store.md). v1.13 adds [Capability Leases](capability-leases.md): exact task-scoped MCP action grants with expiry, argument constraints, use/rate budgets, revocation and attenuation-only delegation. v1.14 adds independent invocation-bound operator approval for `approval = "required"` leases through a protected POSIX approval store and TTY-only operator CLI; see [the approval deployment and review procedure](capability-leases.md#invocation-bound-operator-approval-v114).

## Run an upstream stdio server through FVK

```bash
fvk mcp-proxy \
  --root . \
  --agent codex \
  --session opaque-session-id \
  --request-timeout 300 \
  --max-request-timeout 1800 \
  -- \
  python -m example_mcp_server
```

The `--` separates FVK options from the exact upstream argument vector. FVK starts that executable with `shell=False`; it does not interpolate shell syntax or invoke a shell. The child's environment is inherited as a normal subprocess environment, so an MCP server can read credentials it was configured to receive. FVK does not copy, transform, forward or accept OAuth access tokens, and it does not implement an OAuth proxy.

Configure the MCP client to launch the FVK command above as its stdio server. Do not configure the client to launch the upstream server directly as well, or the guard will be bypassed.

## Boundaries and behavior

- Client-to-server `tools/call`: FVK inspects the complete `params.arguments` together with the tool name and any MRTR `params.inputResponses` before writing the request to upstream stdin. The profile's tool allow/deny rules are also applied. A blocked or denied call is answered locally with a protocol-valid ToolResult carrying `isError: true`; the upstream tool is not invoked.
- Client-to-server `resources/read` and `prompts/get`: FVK validates the URI/prompt name and request parameters, scans `inputResponses` and other content-bearing parameters at the `mcp_request` boundary, applies the profile's resource/prompt allow/deny patterns, and durably records an allow/deny decision before forwarding. The server-owned `requestState` string is excluded from content inspection and is forwarded unchanged; only its type is checked. Denied or uninspectable requests never reach the upstream server. Only a keyed target digest is stored; raw URIs, prompt names and prompt arguments are not written to the policy ledger.
- Server-to-client responses: FVK correlates the JSON-RPC response ID and validates the response shape for modern and legacy peers. It accepts `InputRequiredResult` only for `prompts/get`, `resources/read` and `tools/call`; its `inputRequests` are restricted to `elicitation/create`, `sampling/createMessage` and `roots/list`, each gated by the matching capability in the originating request's `params._meta`. `requestState` is treated as opaque server-owned state: it is not parsed or scanned and is preserved unchanged. Other textual response content, including elicitation `message` fields, sampling `systemPrompt` and content blocks, elicitation response values, resource contents, prompt messages and embedded resources, is scanned before release. A blocked or uninspectable response is replaced by a payload-free JSON-RPC/ToolResult error.
- Content-bearing catalogues and completion: `tools/list`, `resources/list`, `resources/templates/list`, `prompts/list` and `completion/complete` are scanned before release. Tool, resource and prompt catalogues are additionally filtered by the selected profile's corresponding allow/deny patterns, so denied targets are not exposed through list metadata. Each filtered target is recorded as a method-scoped keyed digest. Malformed catalogue entries fail closed.
- Upstream `notifications/message` logging notifications are scanned before forwarding and suppressed on a finding or audit/inspection failure. Upstream stderr is separately buffered as one bounded UTF-8 `command_output` payload and scanned before any of it is copied to the proxy's stderr; it is suppressed on a finding, invalid UTF-8, scan/audit error or size overflow. Consequently, stderr forwarding occurs after the child process exits; it is not a real-time log stream.
- Other JSON-RPC methods and notifications are forwarded without being reinterpreted as resource/prompt permissions. For modern MCP 2026-07-28 peers, standalone upstream server-initiated JSON-RPC requests (including old direct `sampling/createMessage`, `roots/list` and `elicitation/create` calls) are suppressed: these interactions must use MRTR `InputRequiredResult` instead. Legacy 2025-11-25 peers retain the historical forwarding behavior for compatibility; it is not an authorization boundary for arbitrary legacy server requests.
- FVK stdout is reserved for newline-delimited JSON-RPC messages. Diagnostics are written only to stderr. Input and output messages are bounded to 16 MiB per line, must be UTF-8, newline-terminated JSON-RPC 2.0 objects, and duplicate JSON object keys/non-finite numbers are rejected.
- Modern client-to-server `notifications/cancelled`: FVK accepts cancellation only for a currently tracked request ID, marks that request cancelled before forwarding the notification, and scans an optional reason before forwarding it. Unknown/completed cancellation targets are ignored. Legacy peers retain forwarding compatibility for cancellation notifications that may target server-originated requests.
- Modern server-to-client `notifications/progress`: FVK requires a string/integer `progressToken` that belongs to an active request, finite non-negative numeric progress, and a strictly increasing value for that request. The token is treated as opaque correlation metadata: its raw value is neither scanned as content nor written to policy/audit logs; only a one-way digest is retained in bounded in-memory pending state. An optional text message is inspected by Agent Guard before release. Unmatched, malformed, stale, non-increasing, unsafe and excessive notifications are suppressed; progress is rate-limited to at most 10 forwarded notifications per second per active token. Legacy 2025-11-25 progress remains transparent in both directions.
- Ordinary request timeout defaults to 300 seconds without accepted progress; valid progress resets that idle deadline. The hard request lifetime defaults to 1,800 seconds and is never reset by progress. On expiry, FVK sends `notifications/cancelled` upstream and returns a local timeout error (a ToolResult error for `tools/call`). Late upstream progress/results are suppressed. Configure both deadlines with `--request-timeout` and `--max-request-timeout`; each must be finite and between 0.1 and 86,400 seconds, and the maximum must not be smaller than the idle timeout.
- `subscriptions/listen` is a long-lived stream and is intentionally exempt from the ordinary and hard request deadlines. The client closes it with `notifications/cancelled`; in MCP 2026-07-28, a server teardown may also signal cancellation for that active subscription, which FVK forwards and marks closed. A successful `subscriptions/listen` response also closes the pending stream normally. Server-originated cancellation for any other modern request is suppressed. Legacy server-originated cancellation remains transparent for compatibility with legacy server-initiated requests. Cancellation is cooperative: FVK can stop releasing late data, but cannot undo side effects already performed by an upstream server. Cancelled request IDs remain protected by bounded 30-second tombstones; responses arriving after expiry are still treated as unmatched and suppressed unless the client reuses that ID for a new active request.
- On client EOF, FVK closes upstream stdin to request graceful shutdown, waits for the configured child-shutdown timeout, then terminates/kills a non-responsive child.

The `--request-timeout` setting is an inactivity deadline, not a limit on the number of progress notifications; only accepted, increasing progress for the request resets it. `--max-request-timeout` is a hard wall-clock limit. `subscriptions/listen` is exempt because MCP defines it as a long-lived notification stream. Cancellation is best-effort at the upstream boundary: the bridge suppresses late replies but cannot reverse work that the server already performed.

For MCP 2026-07-28, every modern request (including `server/discover`) carries the required `io.modelcontextprotocol/protocolVersion` and `io.modelcontextprotocol/clientCapabilities` inside `params._meta`; optional `clientInfo` is carried there as well. FVK does not treat a top-level JSON-RPC `_meta` as modern protocol metadata. Notifications use the separate, optional `NotificationMetaObject` in `params._meta` (for example, `io.modelcontextprotocol/subscriptionId`); they are not required to carry request protocol-version or capability fields. MRTR `inputResponses` are structurally validated as a keyed object map and then scanned as untrusted content at the relevant tool/resource/prompt request boundary. `requestState`, when present, must be a string, but its contents are never inspected, rewritten or logged: clients must return it unchanged. The client capability map is captured per request and is used to validate the server's `inputRequests`. Empty `elicitation` capability objects imply form-mode support; URL mode needs its explicit `url` capability. Deprecated `sampling/createMessage` and `roots/list` remain accepted only when the corresponding per-request capability is explicitly declared. Sampling `tools`/`toolChoice` require `sampling.tools`, and non-`none` `includeContext` requires `sampling.context`. Form elicitation is limited to the protocol's primitive and enum schema subset, without nested object properties. At startup, FVK sends `server/discover` to the upstream process before accepting client messages. A valid discovery result selects a supported modern version; a recognized modern unsupported-version response selects only versions explicitly listed by the server; any other discovery error or timeout selects the legacy compatibility path. FVK never sends a modern per-request-metadata message to a legacy-only upstream. Modern clients must provide protocol version and client capabilities in `params._meta` on every request; optional client identity is carried there as `clientInfo`. Legacy clients must complete a valid `initialize` handshake before any other request. Mixing modern and legacy client modes within one connection is rejected. Modern ToolResult/CacheableResult discriminators and legacy InitializeResult fields are validated before data is returned.

Current protocol revisions that advertise `io.modelcontextprotocol/protocolVersion` in `params._meta` use the complete ToolResult discriminator. Older clients that use the legacy `initialize` handshake receive the legacy ToolResult shape. FVK does not change successful upstream response bodies.

## Shared v1 policy engine

`fvk.policy_engine.ProfilePolicyEngine` is a pure, transport-neutral evaluator for the existing v1 profile model. The MCP stdio bridge delegates agent/profile matching and tool, resource, prompt, catalogue and embedded-resource decisions to this core. The engine returns an immutable `PolicyEvaluation` containing `decision`, `reason`, and the first `matched_pattern`; existing ledger reason strings remain unchanged.

The engine does not load `.fvk.toml`, validate the complete configuration schema, parse MCP messages, inspect payloads or write audit records. Those responsibilities remain in the configuration, Agent Guard, transport and ledger layers. This separation is intentional: later transports can call the same evaluator without copying glob-policy code. Capability authorization and invocation-bound approval are orchestrated in the capability layer, not by this profile evaluator; the engine itself does not implement leases, argument constraints, human approval or deny-by-default v2 policy.

The public Python API is available from `fvk`:

```python
from fvk import ProfilePolicyEngine

profile = {
    "agents": ["codex"],
    "allow_tools": ["read_*"],
    "deny_tools": ["read_private_*"],
    "allow_resources": ["file:///workspace/*"],
    "deny_resources": [],
    "allow_prompts": ["review_*"],
    "deny_prompts": [],
}
engine = ProfilePolicyEngine(profile)

decision = engine.evaluate_tool("read_file")
assert decision.allowed
assert decision.reason == "profile_allow"
```

The constructor snapshots pattern lists, so later mutation of the original configuration mapping does not change an existing evaluator. It defensively checks the shape of the pattern lists; the full policy syntax and allowed pattern character set are still validated by `fvk.config.load_config`.

See [Policy Engine Core](policy-engine.md) for the API, invariants and test coverage.

## Policy profiles

Add named profiles to `.fvk.toml`:

```toml
[agent_guard]
mode = "block"
max_payload_bytes = 1000000
default_profile = "read_only"

[agent_guard.profiles.read_only]
agents = ["codex", "cursor"]
allow_tools = ["read_*", "search_*", "list_*"]
deny_tools = ["read_private_*", "*delete*", "*write_secret*"]
allow_resources = ["file:///workspace/*", "https://docs.example/*"]
deny_resources = ["*private*", "*secret*"]
allow_prompts = ["review_*", "summarize_*"]
deny_prompts = ["*_admin", "*_secret"]
tool_arguments_mode = "block"
tool_result_mode = "block"
mcp_request_mode = "block"
mcp_response_mode = "block"
max_payload_bytes = 500000

[agent_guard.profiles.review]
agents = ["reviewer-*", "codex-review"]
allow_tools = ["read_*", "search_*", "review_*"]
deny_tools = ["*delete*"]
mode = "block"
```

Run a specific profile explicitly:

```bash
fvk mcp-proxy --root . --agent codex --profile read_only -- python -m example_mcp_server
```

The selected profile must match the configured agent patterns. Tool, resource URI and prompt-name matching is case-sensitive glob matching (`*` and `?`); deny patterns always take precedence over allow patterns. An empty `allow_tools`, `allow_resources` or `allow_prompts` list denies every corresponding target. A target not matching an allow pattern is denied. Resource URI patterns are bounded ASCII glob patterns (URI characters should be percent-encoded where required by the URI scheme). Existing v1.5/v1.6 profiles that omit the new resource/prompt keys receive `allow_resources = ["*"]` and `allow_prompts = ["*"]`, preserving their earlier behavior. These profiles govern only the MCP stdio boundary; they do not grant OS permissions or replace the upstream server's own authorization.

Profile `mode` overrides the global Agent Guard mode. `tool_arguments_mode`, `tool_result_mode`, `mcp_request_mode` and `mcp_response_mode` may override the mode separately for their respective boundaries. Each mode is `block`, `warn` or `audit`. `warn`/`audit` are explicit policy downgrades: findings are recorded but the corresponding payload is allowed through. Use `block` for sensitive workloads. A mode does not turn off inspection or profile allow/deny decisions.

A profile may lower `max_payload_bytes`, never raise it above the global Agent Guard limit. The limit applies to a whole scanned payload and to bounded stderr buffering. Profile names and values are validated strictly; unknown keys, duplicate patterns, malformed patterns, invalid modes, empty agent matchers, invalid defaults and excessive limits fail startup before the upstream process is launched.

## Audit, export and MCP policy-ledger lifecycle (v1.6)

Agent Guard findings continue to use the unchanged `fvk.agent-guard.event.v1` ledger. MCP allow/deny decisions remain in the separate `fvk.agent-mcp-policy.event.v1` JSONL ledger at `.fvk-cache/agent-mcp-policy.jsonl`. The event schema is unchanged from v1.5: each record contains safe agent/session/profile labels, a fixed decision/reason, a keyed HMAC of a tool name or method-scoped resource/prompt target digest, and the previous/current event HMAC. The historical JSON property remains named `tool_hmac` for compatibility. Tool names, resource URIs, prompt names, argument keys/values, result content, secret snippets and raw payloads are never stored.

v1.6 adds a separate policy-ledger lifecycle. Signed local anchors preserve the global event count and terminal HMAC between active segments; signed external checkpoints bind each segment to its exact byte length, SHA-256 digest, event count and HMAC boundary. A signed write-ahead rotation journal plus a bounded recovery copy allow the next verification/append to complete or roll back an interrupted rotation. The metadata formats have their own schemas:

- [MCP policy anchor](../fvk/schemas/fvk.agent-mcp-policy.anchor.v1.schema.json)
- [MCP policy checkpoint](../fvk/schemas/fvk.agent-mcp-policy.checkpoint.v1.schema.json)
- [MCP policy rotation transaction](../fvk/schemas/fvk.agent-mcp-policy.rotation.v1.schema.json)

The active ledger remains capped at 16 MiB. To enable automatic archival before an append would exceed that limit, provision an existing directory outside the project root and configure its absolute path:

```toml
[agent_guard]
mode = "block"
max_payload_bytes = 1000000
policy_archive_dir = "/secure/audit/mcp-policy"
```

The directory must already exist, must not be a symlink, and must be outside the project. FVK does not create it, rotate or delete old archives, or enforce external filesystem retention. Archived JSONL and checkpoint files are written with owner-only permissions where supported. Protect the directory and its parent permissions as operator-controlled security state. When the active ledger would exceed 16 MiB, FVK writes and verifies the archive/checkpoint pair, journals the rotation, preserves a local recovery copy, starts a new active segment linked to the preceding HMAC, verifies the result, and only then appends the pending allow/deny decision. If the archive directory is absent, unavailable, full, unsafe, or any verification/recovery step fails, FVK fails closed and does not forward the tool call. Without `policy_archive_dir`, the previous behavior remains: an append that would exceed the limit is rejected until the operator archives the active segment manually.

Manual lifecycle commands:

```bash
# Create a signed checkpoint for the current active segment without rotating it.
fvk agent-guard policy-checkpoint --root . \
  --out /secure/audit/mcp-policy-current.checkpoint.json

# Archive and rotate the active policy segment. Both destinations must be new files.
fvk agent-guard policy-archive --root . \
  --out /secure/audit/mcp-policy-segment-000001.jsonl \
  --checkpoint /secure/audit/mcp-policy-segment-000001.checkpoint.json

# Verify one archived segment against its signed checkpoint.
fvk agent-guard policy-verify-checkpoint --root . \
  --checkpoint /secure/audit/mcp-policy-segment-000001.checkpoint.json \
  --ledger /secure/audit/mcp-policy-segment-000001.jsonl

# Verify the newest periodic checkpoint against the live active ledger.
# This detects valid-tail truncation below that saved snapshot.
fvk agent-guard policy-verify-checkpoint --root . \
  --checkpoint /secure/audit/mcp-policy-latest.checkpoint.json

# Verify the complete ordered archive set and its active continuation.
# Repeat --segment in chronological order, oldest first.
fvk agent-guard policy-verify-chain --root . \
  --segment /secure/audit/mcp-policy-segment-000001.jsonl /secure/audit/mcp-policy-segment-000001.checkpoint.json \
  --segment /secure/audit/mcp-policy-segment-000002.jsonl /secure/audit/mcp-policy-segment-000002.checkpoint.json

# Verify both active ledgers and produce a payload-free summary.
fvk agent-guard verify --json
fvk agent-guard report --json

# Export active ledgers outside .fvk-cache. --policy-out also writes
# <policy-out>.checkpoint.json (or use --policy-checkpoint-out explicitly).
fvk agent-guard export \
  --out /secure/audit/agent-guard.jsonl \
  --policy-out /secure/audit/mcp-policy-active.jsonl
```

`policy-verify-chain` requires a complete segment sequence beginning at the zero anchor, with each checkpoint's starting event count, event ID and HMAC matching the preceding checkpoint's terminal boundary. It also checks that the current signed local anchor continues the last archived checkpoint and verifies the active ledger. Supplying segments out of order, omitting a segment, substituting a checkpoint, or changing archive bytes fails verification. A legacy v1.5 ledger without an anchor is treated as one zero-based segment; its events remain appendable and its first v1.6 rotation establishes the signed anchor without rewriting the existing event records. Any v1.5 administrator resets that created independent chains before v1.6 remain independent histories and cannot be retroactively linked.

`fvk agent-guard verify` reports the active MCP segment count and global `total_events`. `report` contains payload-free aggregates for the active segment; archived decisions are validated by `policy-verify-chain` but their per-profile/reason counts are not merged into the active report. Export verifies both source ledgers before writing. When `--policy-out` is supplied, it also writes a signed checkpoint for the active policy segment; with `--force`, it attempts to restore the previous output set if any replacement fails. Export is a verified copy, not a rotation.

The archive/checkpoint pairs are security metadata and must be retained together, in chronological order, along with access to the matching Agent Guard key. A local HMAC proves integrity relative to that key; it is not remote immutability. A same-OS-user attacker who can read the key and replace local state may be able to forge local metadata. Store the archive set and key backup independently of the agent's security context, preferably off-host or in immutable/append-only storage. FVK never automatically deletes archived segments. A periodic active-segment checkpoint must also be retained independently: without one, a local HMAC chain cannot detect removal of valid trailing events from the active segment. `policy-verify-checkpoint` without `--ledger` compares a saved checkpoint to the live active ledger prefix. If the key is lost, the HMAC chain cannot be verified; do not generate a replacement key and treat it as the old one.

## Strict operator-controlled policy

For deployments where an agent can edit its project workspace, do not treat that workspace's `.fvk.toml` as the strict policy authority. v1.12 supports an external immutable policy bundle and independent digest pin:

```bash
fvk mcp-proxy \
  --root /srv/agent-project \
  --agent codex \
  --trusted-policy-store /etc/fvk/policies/production-2026-12-29 \
  --trusted-policy-sha256 <64-lowercase-hex-digest> \
  --require-trusted-policy \
  -- python -m example_mcp_server
```

The complete strict-mode installation, permission, ACL and identity requirements are documented in [Trusted Policy Store](policy-trust-store.md). The operator pin must come from a protected launcher/configuration outside the agent workspace. The gateway refuses to spawn the upstream server if any trust check fails. Linux and macOS are supported for strict checks; Windows and unsupported POSIX platforms fail closed pending native ACL verification. Run the gateway as a dedicated non-root service account distinct from the policy-store owner.

Without these flags, the v1 project-local policy behavior remains available for compatibility. That mode should not be described as a trusted policy root when the agent can write the same workspace.

## Capability lease enforcement (v1.13)

Strict capability mode is additive to v1 profiles and v1.12 trusted policy. The operator-issued lease must grant the exact method/target and argument constraints, and all ancestors must remain active, unexpired, unrevoked and within use/rate budgets. Runtime state is stored separately in a gateway-owned mode-0700 directory. Configure all capability options together: `--capability-store`, `--capability-lease`, `--capability-state-dir`, `--task`, `--server-id`, `--agent-uid` and `--server-uid`, in addition to strict trusted-policy flags and `--session`. Missing fields or any verification failure refuses startup or denies the invocation locally before upstream forwarding.

The operator registry and lease lifecycle are exposed as `fvk capability store-init`, `issue`, `attenuate`, `verify` and `revoke`. Exact methods are `tools/call`, `resources/read` and `prompts/get`; wildcard action matching is not performed in leases. See [Capability Leases](capability-leases.md) for the OS identity and operational contract. Launch the MCP server through an operator-controlled privilege-dropping wrapper as a distinct `--server-uid`; FVK binds that configured UID, but stdio does not authenticate its peer and the proxy itself does not switch the child UID.

## Invocation-bound operator approval (v1.14)

A lease with `approval = "required"` pauses the exact invocation until the independent operator approval provider returns a valid one-use grant. Strict startup requires `--approval-store`; `--approval-timeout` bounds the wait to 1–600 seconds (default 120). Provisioning, the protected directory layout, the `fvk approval store-init|list|approve|deny|prune` commands and an end-to-end launcher example are documented in [Capability Leases — Invocation-bound operator approval](capability-leases.md#invocation-bound-operator-approval-v114).

The operator review runs in a separate TTY as the trusted policy owner. It displays the method/target, redacted arguments, task/server/identity bindings, policy/lease digests, expiry, MCP context keys and a digest over the semantic request context. The operator types the full invocation SHA-256 to confirm. The gateway never reads approval from MCP stdio, agent chat, Elicitation or `inputResponses`. MRTR `inputResponses`, opaque `requestState` and other semantic parameters remain bound by the context digest; their raw values are not shown because they may contain secrets. Decline whenever this hidden context could materially affect the operation or the visible summary is insufficient.

The capability registry lock is released during the human wait, then reacquired for full policy/lease/identity/expiry/revocation revalidation. A concurrent revocation therefore wins before forwarding. A grant is atomically consumed and use/rate budgets are reserved only after successful revalidation; the lock remains held through the upstream pipe write. Deny, timeout, expiry, mismatch, replay or trust-store mutation fails closed and does not forward the invocation. This approval mechanism is distinct from the v1.15 operator-owned action receipt/checkpoint ledger described in [Action Receipt Ledger](action-receipt-ledger.md). v1.15 records the approved lease/provenance and request/response digests. v1.16 adds an independently operated canonical [tool descriptor pin](tool-descriptor-integrity.md), checked against a fresh paginated `tools/list` result before every `tools/call` and recorded in new action receipts.

## Trust model and limitations

This bridge is a content-inspection and policy gate, not a sandbox, prompt-injection classifier, general-purpose tool authorization server or rollback system. Strict capability mode now supports exact invocation-bound operator approval, but this is not a general consent workflow and cannot undo side effects performed by the upstream server after a request has been written. It cannot prevent an agent from launching the upstream executable directly unless the surrounding host/client configuration enforces use of the FVK command. Protect the FVK executable, policy/approval stores and audit key from the agent's security context, and run hostile tools under a separate OS/container/VM identity with least privilege.

The guard inspects textual content blocks, text resource contents and UTF-8 resource blobs. Opaque binary resource blobs and base64 image/audio data are not decoded as text; FVK does not perform OCR or speech recognition. Do not treat opaque media as having passed semantic secret inspection.

MCP stdio credentials should be supplied to the server through its normal environment/configuration. Do not use a server that requires the FVK bridge to relay an OAuth bearer token. A local HMAC ledger is not remotely immutable: an attacker with the same OS-user privileges may be able to read the key and forge local metadata. Export verified audit ledgers to independently controlled storage as part of the host's retention policy.
