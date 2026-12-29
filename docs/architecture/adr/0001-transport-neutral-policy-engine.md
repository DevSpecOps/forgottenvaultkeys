# ADR 0001 — One transport-neutral policy engine

- **Status:** Accepted architecture baseline by ADR 0009; implementation remains pending
- **Date:** 2026-12-29
- **Related:** [RFC 0001](../../rfcs/0001-agent-security-gateway-v2.md)

## Context

FVK currently enforces MCP policy inside a stdio proxy. Adding HTTP-specific authorization logic independently would create two policy implementations with different defaults, matching behavior, audit semantics and failure modes. The security contract requires identical decisions for equivalent actions regardless of transport.

## Decision

Extract a pure, deterministic policy/capability engine behind a transport-neutral action envelope. Stdio and Streamable HTTP adapters are responsible for protocol parsing, framing, lifecycle and transport authentication only. They must call the same interfaces for identity resolution, policy evaluation, lease validation, descriptor pin checks, approval and audit.

The engine returns `DENY`, `REQUIRE_APPROVAL` or `ALLOW` with stable reason/rule identifiers and policy digest. Unknown fields, unsupported argument constraints, invalid identity context and policy errors fail closed. Transport-specific code cannot downgrade a deny or skip a mandatory audit step.

## Consequences

- Equivalent invocation envelopes must produce equivalent decisions in transport conformance tests.
- Existing stdio behavior and legacy MCP support remain covered by regression tests.
- HTTP implementation can evolve independently without duplicating authorization logic.
- Existing MCP proxy code will likely need decomposition; avoid a second large, monolithic transport/policy module.
- Policy engine data structures and public Python API are versioned before downstream integrations are promised.

## Alternatives rejected

- **Copy the current matcher into HTTP code:** duplicates security logic and makes semantic drift likely.
- **Make transports decide authorization:** mixes wire parsing with trust decisions and weakens testability.
