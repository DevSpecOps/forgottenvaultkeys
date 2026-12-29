# Stateless MCP Streamable HTTP (v1.17–v1.18)

## Security model

`fvk mcp-http` exposes one stateless MCP 2026-07-28 endpoint (`POST /mcp`) and starts an isolated upstream stdio gateway for each accepted request. It reuses the same operator-pinned policy, task-scoped capability lease, invocation-bound approval provider, operator-owned tool descriptor pin store and action receipt sink as the stdio gateway. It is not a second policy engine and does not create an MCP session.

The listener verifies all operator-controlled trust anchors before binding its TCP socket: trusted policy/digest, capability store and lease, gateway runtime-state path, descriptor store identity/digests, and the action-receipt peer handshake. A failure prevents the listener from starting. Per-request stdio proxy startup repeats its own trust checks before spawning the upstream process.

The default bind is numeric loopback (`127.0.0.1`). Loopback reduces network exposure but is **not client authentication**: any local process able to reach the socket can use the configured agent principal and lease. Run it only on a trusted single-user host or behind a separately protected local process boundary. A local operator may configure downstream OAuth as an additional identity boundary, and/or an independent upstream credential provider.

Whenever downstream OAuth is enabled, the protected-resource URI must use HTTPS and the listener must terminate TLS itself—even on loopback. Plain HTTP is permitted only for a loopback listener with downstream OAuth disabled. A non-loopback bind additionally requires the explicit `--allow-remote-bind` flag, listener TLS (`--tls-certfile`/`--tls-keyfile`), downstream OAuth resource authentication, an audience-bound upstream credential provider, an explicit Host allowlist and an explicit Origin allowlist. Plaintext remote mode, unauthenticated remote mode and token passthrough are rejected. `Origin` is a browser boundary, not proof of client identity. See [HTTP Security and Credential Providers](http-security-credentials.md) for the full OAuth/TLS/provider configuration and threat boundary.

## Start the gateway

The operator provisions a trusted policy store, capability lease registry/lease, persistent gateway state, descriptor pin store and the independent action receipt socket first. See [Capability Leases](capability-leases.md), [Invocation-bound Operator Approval](capability-leases.md#invocation-bound-operator-approval-v114), [MCP Tool Descriptor Integrity](tool-descriptor-integrity.md) and [Action Receipt Ledger](action-receipt-ledger.md).

```bash
fvk mcp-http \
  --root /workspace/project \
  --agent codex-agent \
  --session project-review-session \
  --trusted-policy-store /srv/fvk/operator/trusted-policy \
  --trusted-policy-sha256 [trusted-policy-sha256] \
  --capability-store /srv/fvk/operator/capabilities \
  --capability-lease [opaque-capability-lease-id] \
  --capability-state-dir /var/lib/fvk/gateway-state \
  --task project-review \
  --server-id workspace-files \
  --agent-uid [agent-uid] \
  --server-uid [upstream-server-uid] \
  --approval-store /srv/fvk/operator/approvals \
  --action-ledger-socket /run/fvk/action-ledger/workspace-files.sock \
  --tool-descriptor-store /srv/fvk/operator/workspace-files/tool-descriptors \
  --bind 127.0.0.1 --port 8765 \
  --allowed-origin https://approved-client.example \
  --allowed-host localhost \
  --allowed-host 127.0.0.1 \
  --request-timeout 300 --max-request-timeout 1800 \
  --socket-timeout 30 --max-body-bytes 16777216 --max-workers 16 \
  -- python -m workspace_mcp_server
```

The upstream command follows `--`. Use one protected launcher configuration per configured server/lease identity. Do not copy the opaque lease handle into client-visible URLs, logs or browser code.

Remote binding (v1.18) requires a complete TLS + downstream OAuth + upstream credential configuration. A full command with protected certificate/key, introspection client secret, allowlists and provider is in [HTTP Security and Credential Providers](http-security-credentials.md#authenticated-remote-listener). Do not use a TLS-terminating reverse proxy to expose a plaintext FVK remote listener; TLS must terminate at FVK itself in this milestone.

## HTTP and JSON-RPC contract

The only message endpoint is `POST /mcp`; `GET`, `HEAD`, `PUT`, `PATCH`, `DELETE` and other methods are rejected. `OPTIONS` only answers a narrow browser preflight for an explicitly allowed Origin requesting POST and an allowlisted header set. Protocol sessions, `Mcp-Session-Id`, GET event streams, `Last-Event-ID`, SSE event IDs/replay and reconnect resume are unsupported.

Each request is one bounded UTF-8 JSON object (batches are rejected) with JSON-RPC 2.0. Duplicate object keys, non-finite numbers, invalid IDs, incomplete or oversized bodies and response-shaped client messages are rejected. `Content-Type` must be `application/json`; `Content-Length` is mandatory and capped (default maximum 16 MiB); `Transfer-Encoding` is rejected. Header/body reads and stream writes are bounded by `--socket-timeout` (default 30 seconds; 1–300). The gateway caps concurrent workers (default 16; 1–128).

Every request has `params._meta.io.modelcontextprotocol/protocolVersion = "2026-07-28"`, an object `clientCapabilities`, and matching HTTP `MCP-Protocol-Version: 2026-07-28` and `Mcp-Method` headers. The gateway rejects unsupported versions with a distinct error carrying the supported version list; it never silently downgrades to legacy 2025-11-25.

For `tools/call`, `resources/read` and `prompts/get`, the `Mcp-Name` header must match the corresponding body `name`/`uri`. Values that cannot be represented safely as printable ASCII use the exact `=?base64?[base64-utf8]?=` sentinel. For a tool descriptor which declares `x-mcp-header` on a supported primitive input property, the corresponding `Mcp-Param-{name}` header must appear exactly once when its body value is present and must match it. Unknown `Mcp-Param-*` extension headers are ignored by this gateway, as required for intermediaries that do not understand a custom parameter; known declared values are still validated exactly. Nested/non-primitive annotations, annotations outside a statically addressable property and duplicate header names fail closed. Tools whose pinned schemas cannot be represented safely by this mapping are omitted from client-facing `tools/list`. The HTTP boundary binds this validation to the descriptor's pinned SHA-256. The shared gateway refreshes the upstream catalogue again after any required operator approval and lease/revocation revalidation, then compares the live digest before capability budget reservation; a descriptor re-pin during that interval blocks the call and does not create an action intent.

`Accept` must include both `application/json` and `text/event-stream` with a positive quality. For a single JSON-RPC response the gateway may return JSON or a request-scoped SSE stream according to the advertised quality. When the request produces multiple messages (for example notifications followed by a response), the gateway uses request-scoped SSE. Every SSE JSON-RPC message is a `data:` event; there are no `id:` fields, replay cursors or cross-request streams. Heartbeats are comments only. The client must treat the stream as belonging to this POST request alone.

A valid allowlisted extension notification POST returns HTTP 202 with an empty body. MCP 2026-07-28 does not define standard client-to-server core notifications; core cancellation/initialization/progress notifications are not accepted as arbitrary notification POSTs. Extension notification method names must be explicitly configured with repeatable `--allow-notification` flags.

## Subscriptions

`subscriptions/listen` is not a generic pass-through. The operator must issue a capability action with target `subscription_capability_target(filter)` and a matching argument constraint for `filter_sha256`. `subscription_filter_digest(filter)` computes the canonical, domain-separated SHA-256. For example:

```python
from fvk import subscription_capability_target, subscription_filter_digest

notification_filter = {
    "toolsListChanged": True,
    "resourceSubscriptions": ["file:///workspace/README.md"],
}
exact_target = subscription_capability_target(notification_filter)
filter_digest = subscription_filter_digest(notification_filter)
# Issue a lease for method="subscriptions/listen", target=exact_target,
# and constrain arguments.filter_sha256 to exactly filter_digest.
```

The active Agent Guard profile must also allow the `subscriptions/listen` tool target, and each resource URI in the filter must satisfy the resource profile. Invocation-bound approval (`approval = "required"`) is enforced normally. A durable action intent is checkpointed before the request is forwarded.

The upstream must acknowledge the subscription with `notifications/subscriptions/acknowledged`, echoing the originating request ID as `io.modelcontextprotocol/subscriptionId` and a filter no broader than the one requested. No subscription event is released until this acknowledgement has been validated. Subsequent list-changed/resource-updated notifications must carry the same `subscriptionId`; uncorrelated, duplicate, pre-acknowledgement, wrong-ID and unrequested event types/URIs are suppressed. Event text and resource URIs still pass the ordinary Agent Guard/resource-policy checks. A successful subscription response must also bind the same subscription ID.

Long-lived SSE subscriptions keep the upstream stdio process alive while the HTTP response is connected. If the client disconnects, FVK sends upstream `notifications/cancelled`, terminates that isolated upstream process within the configured shutdown bound and releases the HTTP worker. A disconnect cannot roll back a remote side effect already performed. If the terminal receipt was not durably recorded, the action remains unresolved for operator reconciliation.

## Audit semantics

Action receipts for HTTP calls carry `transport = "mcp-streamable-http"`; stdio calls retain `mcp-stdio`. The transport value is covered by the immutable receipt HMAC/checkpoint chain and must match between intent and outcome. v1.15 receipts without an explicit transport field remain valid as stdio; no historical record is rewritten or backfilled. A subscription intent remains unresolved until the upstream sends its terminal response and the outcome checkpoint is committed, or the operator reconciles it after a disconnect/crash.

## Authentication and credential handling

v1.18 adds optional RFC 7662 downstream OAuth introspection and an independent command-backed upstream credential provider. Their trust boundaries, operator CLI flags, RFC 9728 metadata/WWW-Authenticate behavior, TLS key rules, JSON provider contract, audience/scope/expiry validation and receipt provenance are documented in [HTTP Security and Credential Providers](http-security-credentials.md). The incoming downstream bearer token is never copied into the provider request or upstream MCP process; the upstream token is supplied through one reserved child-only environment variable. HTTP child processes inherit only a minimal environment allowlist (extra variables require explicit `--upstream-env NAME`) and the token is not persisted.

## Explicit non-goals and limits

- No GET/SSE streaming, server-initiated stream outside a POST, session IDs, session resumption, Last-Event-ID or SSE event replay.
- No legacy 2025-11-25 protocol downgrade.
- No token query parameters, cookies, Proxy-Authorization or arbitrary token passthrough. Authorization is accepted only when the RFC 7662 downstream authenticator is configured.
- No claim that an Origin or Host allowlist authenticates a caller; remote bind requires TLS and downstream OAuth independently.
- No rollback guarantee after an upstream side effect; a lost response leaves an unresolved receipt.
- Per-request isolated upstream process, not a persistent multiplexed upstream connection. This bounds state sharing but adds process startup overhead; benchmark it on the target deployment before sizing concurrency.
