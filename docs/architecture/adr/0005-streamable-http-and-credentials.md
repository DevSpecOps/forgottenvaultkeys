# ADR 0005 — MCP Streamable HTTP and credential audience boundary

- **Status:** Accepted and implemented in v1.17.0–v1.18.0: stateless Streamable HTTP, RFC 7662 downstream resource authentication, RFC 9728 metadata, TLS listener and separate audience-bound upstream provider
- **Date:** 2026-12-29
- **Related:** [RFC 0001](../../rfcs/0001-agent-security-gateway-v2.md)

## Context

FVK has an MCP stdio proxy and, since v1.17.0, a stateless MCP 2026-07-28 Streamable HTTP ingress over the same policy/capability/approval/descriptor/receipt pipeline. MCP's 2026-07-28 specification has a stateless per-request model, POST-based Streamable HTTP with JSON or request-scoped SSE responses, `server/discover`, and `subscriptions/listen` for long-lived notifications. Its authorization guidance distinguishes HTTP and stdio: HTTP uses the MCP OAuth authorization model; stdio obtains credentials from the environment. HTTP access tokens are resource/audience-specific.

## Decision

Implement Streamable HTTP as a transport adapter over the shared enforcement engine. Each JSON-RPC message is carried by POST; support JSON or request-scoped SSE and the `subscriptions/listen` stream. Apply the required version header to POSTs; validate `Mcp-Method`/`Mcp-Name` on requests, and follow the current revision's separate notification-header requirements. Implement the `x-mcp-header` schema restrictions, encoding and header/body equality rules exactly. Do not recreate connection-global MCP sessions or the removed GET-stream endpoint. Validate `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name` and `Mcp-Param-*` values against their body/schema sources; bind derived parameter headers to the effective invocation digest. Validate the current `resultType`, MRTR and `ttlMs`/`cacheScope` result shapes. New HTTP support does not revive deprecated Roots, Sampling, Logging, HTTP+SSE or Dynamic Client Registration. Validate Origin on every incoming connection and return 403 for invalid origins; validate Host, listener binding, framing, sizes, timeouts, cancellation and stream closure. On this transport, closing the request's SSE response is the cancellation signal; do not depend on `Last-Event-ID` resumability. Sanitize `file://` resource paths against traversal. v1.17 defaults to numeric loopback and validates Host/Origin; v1.18 requires TLS at the listener, downstream OAuth resource authentication, an independent audience-bound upstream credential provider and explicit Host/Origin allowlists for non-loopback binds. Authorization is accepted only through the configured RFC 7662 authenticator; Proxy-Authorization and Cookie remain rejected. The downstream bearer is never forwarded to the upstream stdio process.

Separate downstream authentication from upstream credential acquisition. v1.18 uses an external RFC 7662 HTTPS introspection endpoint as OAuth resource-server validation and publishes RFC 9728 path-aware metadata with `WWW-Authenticate` challenges. It validates one exact resource audience, issuer, expiry/not-before, mapped subject, allowlisted client ID and scopes. A distinct operator-supplied command provider obtains a short-lived credential for the configured upstream audience and scopes. Only that credential is injected into the isolated child process using one reserved environment variable; downstream access tokens are never forwarded or persisted. Credential provider ID/audience and keyed caller identity HMACs are bound to action receipts. Remote listeners require listener TLS, downstream OAuth, upstream provider and explicit Host/Origin allowlists. Whenever downstream OAuth is enabled, the RFC 9728 resource identifier is HTTPS and the FVK listener must terminate TLS even on loopback; plain HTTP is available only for unauthenticated loopback mode. The TLS key is an unencrypted PEM protected by gateway ownership, 0600-or-stricter mode and ACL-free storage. FVK does not implement a general OAuth authorization server, issue JWTs or implement JWT signature cryptography. Stdio keeps its environment-based credential model.

## Consequences

- v1.17 adds protocol-level integration tests for required header/body consistency, `x-mcp-header` schema behavior, request-scoped SSE/cancellation, `subscriptions/listen`, hostile Origin/Host and no-token-forwarding behavior. v1.18 adds introspection/provider negative tests, PRM/challenge semantics, TLS config/key checks, bounded provider output/timeout, child-environment isolation, credential echo suppression/redaction and receipt provenance tests.
- Streamable HTTP conformance must be pinned to a dated MCP specification snapshot and re-audited before the major release.
- The listener fails closed when any operator trust anchor, action-receipt peer, OAuth introspection or upstream credential provider check fails; no silent downgrade or token forwarding is permitted.
- Remote exposure and authentication configuration are release-critical, not optional documentation polish.

## Alternatives rejected

- **Treat HTTP as stdio over a socket:** loses HTTP authorization, origin, SSE and lifecycle requirements.
- **Forward whatever Authorization header arrives:** creates token audience/confused-deputy risks.
- **Build an OAuth server in FVK:** too broad and unnecessary for the gateway's initial value proposition.
