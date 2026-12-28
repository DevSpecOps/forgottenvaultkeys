# ADR 0005 — MCP Streamable HTTP and credential audience boundary

- **Status:** Proposed
- **Date:** 2026-12-29
- **Related:** [RFC 0001](../../rfcs/0001-agent-security-gateway-v2.md)

## Context

FVK currently has an MCP stdio proxy. MCP's 2026-07-28 specification has a stateless per-request model, POST-based Streamable HTTP with JSON or request-scoped SSE responses, `server/discover`, and `subscriptions/listen` for long-lived notifications. Its authorization guidance distinguishes HTTP and stdio: HTTP uses the MCP OAuth authorization model; stdio obtains credentials from the environment. HTTP access tokens are resource/audience-specific.

## Decision

Add Streamable HTTP as a transport adapter over the shared policy engine. Each JSON-RPC message is carried by POST; support JSON or request-scoped SSE and the `subscriptions/listen` stream. Apply the required version header to POSTs; validate `Mcp-Method`/`Mcp-Name` on requests, and follow the current revision's separate notification-header requirements. Implement the `x-mcp-header` schema restrictions, encoding and header/body equality rules exactly. Do not recreate connection-global MCP sessions or the removed GET-stream endpoint. Validate `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name` and `Mcp-Param-*` values against their body/schema sources; bind derived parameter headers to the effective invocation digest. Validate the current `resultType`, MRTR and `ttlMs`/`cacheScope` result shapes. New HTTP support does not revive deprecated Roots, Sampling, Logging, HTTP+SSE or Dynamic Client Registration. Validate Origin on every incoming connection and return 403 for invalid origins; validate Host, listener binding, framing, sizes, timeouts, cancellation and stream closure. On this transport, closing the request's SSE response is the cancellation signal; do not depend on `Last-Event-ID` resumability. Sanitize `file://` resource paths against traversal. Bind local listeners to loopback by default; non-loopback operation requires explicit hardened configuration.

Separate downstream authentication from upstream credential acquisition. Use an operator-supplied credential provider bound to the configured upstream audience. Never blindly pass through an arbitrary downstream bearer token, accept token query parameters, or log credentials. FVK will not implement a general OAuth authorization server in v2.0. Stdio keeps its environment-based credential model.

## Consequences

- HTTP must have protocol-level integration tests for required headers/body consistency, `x-mcp-header` schema behavior, request-scoped SSE/cancellation, `subscriptions/listen`, hostile Origin and audience negative tests.
- Streamable HTTP conformance must be pinned to a dated MCP specification snapshot and re-audited before the major release.
- Credential-provider failures fail closed; no silent downgrade or token forwarding.
- Remote exposure and authentication configuration are release-critical, not optional documentation polish.

## Alternatives rejected

- **Treat HTTP as stdio over a socket:** loses HTTP authorization, origin, SSE and lifecycle requirements.
- **Forward whatever Authorization header arrives:** creates token audience/confused-deputy risks.
- **Build an OAuth server in FVK:** too broad and unnecessary for the gateway's initial value proposition.
