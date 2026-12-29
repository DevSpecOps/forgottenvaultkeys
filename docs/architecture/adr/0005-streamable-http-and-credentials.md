# ADR 0005 — MCP Streamable HTTP and credential audience boundary

- **Status:** Accepted; stateless MCP 2026-07-28 Streamable HTTP ingress implemented in v1.17.0; audience-bound credentials and production remote-auth controls deferred to v1.18.0
- **Date:** 2026-12-29
- **Related:** [RFC 0001](../../rfcs/0001-agent-security-gateway-v2.md)

## Context

FVK has an MCP stdio proxy and, since v1.17.0, a stateless MCP 2026-07-28 Streamable HTTP ingress over the same policy/capability/approval/descriptor/receipt pipeline. MCP's 2026-07-28 specification has a stateless per-request model, POST-based Streamable HTTP with JSON or request-scoped SSE responses, `server/discover`, and `subscriptions/listen` for long-lived notifications. Its authorization guidance distinguishes HTTP and stdio: HTTP uses the MCP OAuth authorization model; stdio obtains credentials from the environment. HTTP access tokens are resource/audience-specific.

## Decision

Implement Streamable HTTP as a transport adapter over the shared enforcement engine. Each JSON-RPC message is carried by POST; support JSON or request-scoped SSE and the `subscriptions/listen` stream. Apply the required version header to POSTs; validate `Mcp-Method`/`Mcp-Name` on requests, and follow the current revision's separate notification-header requirements. Implement the `x-mcp-header` schema restrictions, encoding and header/body equality rules exactly. Do not recreate connection-global MCP sessions or the removed GET-stream endpoint. Validate `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name` and `Mcp-Param-*` values against their body/schema sources; bind derived parameter headers to the effective invocation digest. Validate the current `resultType`, MRTR and `ttlMs`/`cacheScope` result shapes. New HTTP support does not revive deprecated Roots, Sampling, Logging, HTTP+SSE or Dynamic Client Registration. Validate Origin on every incoming connection and return 403 for invalid origins; validate Host, listener binding, framing, sizes, timeouts, cancellation and stream closure. On this transport, closing the request's SSE response is the cancellation signal; do not depend on `Last-Event-ID` resumability. Sanitize `file://` resource paths against traversal. v1.17 defaults to numeric loopback, validates Host and any supplied Origin, requires an explicit allowlisted Host and Origin plus an explicit operator flag for non-loopback binds, and rejects Authorization/Proxy-Authorization/Cookie rather than accepting or forwarding credentials. This is an interim control only: remote binds are not production-safe without the v1.18 audience-bound credential provider and authenticated TLS ingress.

Separate downstream authentication from upstream credential acquisition. Use an operator-supplied credential provider bound to the configured upstream audience. Never blindly pass through an arbitrary downstream bearer token, accept token query parameters, or log credentials. FVK will not implement a general OAuth authorization server in v2.0. Stdio keeps its environment-based credential model.

## Consequences

- v1.17 adds protocol-level integration tests for required header/body consistency, `x-mcp-header` schema behavior, request-scoped SSE/cancellation, `subscriptions/listen`, hostile Origin/Host and no-token-forwarding behavior. Audience-specific credential tests remain a v1.18 gate.
- Streamable HTTP conformance must be pinned to a dated MCP specification snapshot and re-audited before the major release.
- The v1.17 listener fails closed when any operator trust anchor or action-receipt peer check fails. Audience-bound credential-provider failures must also fail closed in v1.18; no silent downgrade or token forwarding is permitted.
- Remote exposure and authentication configuration are release-critical, not optional documentation polish.

## Alternatives rejected

- **Treat HTTP as stdio over a socket:** loses HTTP authorization, origin, SSE and lifecycle requirements.
- **Forward whatever Authorization header arrives:** creates token audience/confused-deputy risks.
- **Build an OAuth server in FVK:** too broad and unnecessary for the gateway's initial value proposition.
