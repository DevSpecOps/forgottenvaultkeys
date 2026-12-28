# MCP stdio proxy and policy profiles (v1.5)

ForgottenVaultKeys v1.5 adds an SDK-free Model Context Protocol (MCP) stdio bridge. It runs an upstream MCP server as a child process and checks `tools/call` arguments before forwarding them, then checks tool results before returning them to the client. The bridge uses only the Python standard library and adds no runtime dependency.

## Run an upstream stdio server through FVK

```bash
fvk mcp-proxy \
  --root . \
  --agent codex \
  --session opaque-session-id \
  -- \
  python -m example_mcp_server
```

The `--` separates FVK options from the exact upstream argument vector. FVK starts that executable with `shell=False`; it does not interpolate shell syntax or invoke a shell. The child's environment is inherited as a normal subprocess environment, so an MCP server can read credentials it was configured to receive. FVK does not copy, transform, forward or accept OAuth access tokens, and it does not implement an OAuth proxy.

Configure the MCP client to launch the FVK command above as its stdio server. Do not configure the client to launch the upstream server directly as well, or the guard will be bypassed.

## Boundaries and behavior

- Client-to-server `tools/call`: FVK inspects the complete `params.arguments` together with the tool name before writing the request to upstream stdin. The profile's tool allow/deny rules are also applied. A blocked or denied call is answered locally with a protocol-valid ToolResult carrying `isError: true`; the upstream tool is not invoked.
- Server-to-client response: FVK correlates the response ID to the pending `tools/call`, scans the complete result object and concatenated text content blocks, and only then forwards it. A blocked result is replaced with a payload-free error result. This also catches secrets divided across adjacent text content blocks within one ToolResult.
- Other JSON-RPC methods and notifications are forwarded without being reinterpreted as tool permissions. This release does not provide authorization for resources, prompts, subscriptions or arbitrary methods.
- Upstream stderr is buffered as one bounded UTF-8 `command_output` payload and scanned before any of it is copied to the proxy's stderr. It is suppressed on a finding, invalid UTF-8, scan/audit error or size overflow. Consequently, stderr forwarding occurs after the child process exits; it is not a real-time log stream.
- FVK stdout is reserved for newline-delimited JSON-RPC messages. Diagnostics are written only to stderr. Input and output messages are bounded to 16 MiB per line, must be UTF-8, newline-terminated JSON-RPC 2.0 objects, and duplicate JSON object keys/non-finite numbers are rejected.
- On client EOF, FVK closes upstream stdin to request graceful shutdown, waits for the configured timeout, then terminates/kills a non-responsive child.

At startup, FVK sends `server/discover` to the upstream process before accepting client messages. A valid discovery result selects a supported modern version; a recognized modern unsupported-version response selects only versions explicitly listed by the server; any other discovery error or timeout selects the legacy compatibility path. FVK never sends a modern per-request-metadata message to a legacy-only upstream. Modern clients must provide protocol version, client capabilities and client identity in `_meta`; legacy clients must complete a valid `initialize` handshake before any other request. Mixing modern and legacy client modes within one connection is rejected. Modern ToolResult/CacheableResult discriminators and legacy InitializeResult fields are validated before data is returned.

Current protocol revisions that advertise `io.modelcontextprotocol/protocolVersion` in request `_meta` use the complete ToolResult discriminator. Older clients that use the legacy `initialize` handshake receive the legacy ToolResult shape. FVK does not change successful upstream response bodies.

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
tool_arguments_mode = "block"
tool_result_mode = "block"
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

The selected profile must match the configured agent patterns. Tool matching is case-sensitive glob matching (`*` and `?`); deny patterns always take precedence over allow patterns. An empty `allow_tools` list denies every tool. A tool not matching an allow pattern is denied. Profiles only govern the MCP tool names visible at this stdio boundary; they do not grant OS permissions or replace the upstream server's own authorization.

Profile `mode` overrides the global Agent Guard mode. `tool_arguments_mode` and `tool_result_mode` may override the mode separately for those two stages. Each mode is `block`, `warn` or `audit`. `warn`/`audit` are explicit policy downgrades: findings are recorded but the corresponding payload is allowed through. Use `block` for sensitive workloads. Neither a profile nor a mode can disable argument/result inspection.

A profile may lower `max_payload_bytes`, never raise it above the global Agent Guard limit. The limit applies to a whole scanned payload and to bounded stderr buffering. Profile names and values are validated strictly; unknown keys, duplicate patterns, malformed patterns, invalid modes, empty agent matchers, invalid defaults and excessive limits fail startup before the upstream process is launched.

## Audit, report and export

Agent payload findings continue to use the unchanged `fvk.agent-guard.event.v1` ledger. MCP allow/deny decisions are recorded in a separate HMAC-chained `fvk.agent-mcp-policy.event.v1` JSONL ledger at `.fvk-cache/agent-mcp-policy.jsonl`.

The policy ledger is initialized only after the core Agent Guard audit key and event ledger exist. It records the profile, safe agent/session labels, allow/deny decision, a fixed reason code and a keyed HMAC of the tool name. It does not record tool names, argument keys/values, result content, secret snippets or payloads. The HMAC chain is verified before every append. The active policy ledger is capped at 16 MiB; once full or invalid, FVK fails closed and stops forwarding new tools/call requests until an administrator exports and securely preserves the ledger and performs a controlled maintenance reset. This release has no automated policy-ledger rotation: a manual reset starts a new, separate HMAC chain, so preserve the preceding export as an independent segment. A local HMAC chain detects edits and reordering of the events that remain, but cannot independently prove that a valid tail or the entire local ledger was not deleted. Absence of the local file can mean either that no decision has ever been recorded or that local history was removed. Export verified copies to independently controlled storage regularly; that off-host copy is the retention reference. If an allow decision cannot be durably recorded, FVK does not forward the tool call. A denied call remains denied even if the secondary policy ledger is unavailable.

```bash
# Verify both active HMAC ledgers.
fvk agent-guard verify --json

# Produce payload-free aggregate counts by stage, decision, rule and profile.
fvk agent-guard report --json

# Export the verified active event and policy ledgers outside .fvk-cache.
fvk agent-guard export \
  --out /secure/audit/agent-guard.jsonl \
  --policy-out /secure/audit/mcp-policy.jsonl
```

The export operation verifies both source ledgers before writing either destination. Output paths must be outside `.fvk-cache`; existing files are not overwritten unless `--force` is used. Export is a verified copy, not an automatic rotation: it does not truncate or reset the active ledger. Keep exported files protected as security metadata even though raw payloads are absent. The two event schemas are independent; the MCP policy ledger does not alter the v1 Agent Guard event schema.

## Trust model and limitations

This bridge is a content-inspection and policy gate, not a sandbox, prompt-injection classifier, tool authorization server, user-consent workflow or rollback system. It cannot undo side effects performed by the upstream server before returning a result. It cannot prevent an agent from launching the upstream executable directly unless the surrounding host/client configuration enforces use of the FVK command. Protect the FVK executable, policy file and audit key from the agent's security context, and run hostile tools under a separate OS/container/VM identity with least privilege.

MCP stdio credentials should be supplied to the server through its normal environment/configuration. Do not use a server that requires the FVK bridge to relay an OAuth bearer token. A local HMAC ledger is not remotely immutable: an attacker with the same OS-user privileges may be able to read the key and forge local metadata. Export verified audit ledgers to independently controlled storage as part of the host's retention policy.
