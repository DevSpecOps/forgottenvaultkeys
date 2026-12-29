# RFC 0001 — ForgottenVaultKeys 2.0.0: Agent Security Gateway

- **Status:** Accepted architecture baseline; implementation, deployment proof and RC acceptance remain pending
- **Version target:** `2.0.0` (the next public major checkpoint)
- **Author / product owner:** DevSpecOps
- **Created:** 2026-12-29
- **Implementation baseline:** clean `main` at `2af294ede25d66ed18db9aa3c91f86cc4e4656c2` (`1.19.0`, internal milestone)
- **v2 runtime contract:** Python `>=3.11`; zero mandatory runtime dependencies; standard library only. The current v1.19 line remains unchanged at Python `>=3.9`.
- **Decision scope:** product direction, security invariants, architecture boundaries, migration contract, milestone sequence and release acceptance

This RFC defines the accepted v2 architecture baseline and its release acceptance contract. It does not claim that the proposed capabilities are implemented. ADRs 0008 and 0009 close the prior architecture questions; the roadmap remains an implementation plan, not a claim of completion or an immutable sequence.

## 1. Executive decision

ForgottenVaultKeys 2.0.0 becomes an **Agent Security Gateway**: a local-first, zero-runtime-dependency control point that defines which actions an AI agent may perform, under which task-scoped authority, when an independent human approval is required, and how the decision and outcome can later be verified.

The product promise is:

> **Every agent action routed through the gateway is task-scoped, least-privileged, approval-aware, and independently auditable when strict mode is deployed.**

The major release must bring a coherent, working end-to-end capability, not a collection of unrelated flags. An operator must be able to define a trusted policy outside the agent's writable workspace, issue narrowly scoped and expiring capability leases, require approval for sensitive actions, enforce the same policy through MCP stdio and Streamable HTTP, detect changed tool definitions before use, and verify a payload-free action history.

FVK retains its secret scanner, explainable findings, policy governance, Agent Guard, existing MCP stdio bridge and audit lifecycle. Those remain the foundation and must not regress. The product expands from inspecting agent content and filtering MCP targets to governing the **authority to invoke an action**.

## 2. Why this is a major release

### 2.1 Current product boundary

At the `1.9.0` baseline, FVK already provides:

- secret scanning for working trees, staged changes and Git history, with explainable findings, baselines, SARIF and CI/pre-commit integration;
- an in-process Agent Guard and synchronous/asynchronous adapters that inspect agent input, tool arguments, tool results and command output;
- local HMAC-chained Agent Guard events, external checkpoints, archive/rotation and a separate MCP policy-decision ledger;
- named MCP stdio policy profiles with agent patterns and glob allow/deny rules for tools, resources and prompts;
- request/response content inspection, catalogue filtering, modern MCP message validation, cancellation, progress correlation and bounded request lifetimes.

These are meaningful controls, but the policy model is still chiefly profile selection plus target-name glob matching. It does not yet express a complete, independently authenticated grant over a particular principal, task, action, resource, argument shape, time window, usage budget and approval requirement. At the time this RFC baseline was written, the repository had an MCP stdio bridge but not yet a Streamable HTTP gateway; v1.17 subsequently implemented the stateless HTTP ingress described in Section 9.2. Existing local HMAC evidence is tamper-evident relative to a protected key; it is not, by itself, remote immutability or independent public verification.

### 2.2 The security problem

An agent can use a legitimate tool in an unsafe way without exploiting a software vulnerability. Its authority may also be inherited, delegated or broadened through the agent's runtime context. A tool description or schema can change after it has been reviewed. A human can be asked to approve an action whose exact arguments differ from the action eventually executed. A local policy file may be writable by the same agent whose actions it is meant to constrain. Finally, a successful tool side effect may occur even when the local audit subsystem fails afterwards.

The 2026 OWASP Agentic Applications guidance explicitly identifies tool misuse, identity/privilege abuse, agentic supply-chain risk and human-agent trust exploitation as distinct risk areas. FVK's new controls map to those boundaries rather than claiming to solve prompt injection or arbitrary code execution in general. See [ASI02](https://genai.owasp.org/agentic-applications-2026/asi02-tool-misuse-and-exploitation/), [ASI03](https://genai.owasp.org/agentic-applications-2026/asi03-identity-and-privilege-abuse/), [ASI04](https://genai.owasp.org/agentic-applications-2026/asi04-agentic-supply-chain-vulnerabilities/) and [ASI09](https://genai.owasp.org/agentic-applications-2026/asi09-human-agent-trust-exploitation/).

## 3. Product goals and non-goals

### 3.1 Goals

1. **One policy engine.** One deterministic, transport-neutral evaluator decides whether an action is denied, allowed or requires approval. Stdio and HTTP adapters must not implement separate security semantics.
2. **Least-privilege capabilities.** Authority is scoped to an authenticated/configured agent principal, task/session, server, method, target, validated argument constraints, expiry and use/rate limits.
3. **No self-escalation.** An agent cannot edit the policy that constrains it, mint its own lease, lengthen a lease, change its identity, approve its own action or delegate broader rights.
4. **Exact-action approval.** An approval authorizes one canonical invocation and its policy/tool-definition context, not a general tool or an agent's prose description of an action.
5. **Transport parity.** Existing stdio support remains; a secure MCP Streamable HTTP gateway uses the same decision engine and audit contract.
6. **Tool supply-chain control.** The gateway can pin a tool descriptor and input schema, detect unexpected change and stop the action pending operator review.
7. **Verifiable action history.** A payload-free intent/outcome ledger records policy decisions, action digests, approvals and tool-definition identity. Verification must fail closed on corruption or missing required checkpoints.
8. **Safe policy operations.** Operators can validate, test, explain, compile and explicitly migrate policies. An upgrade must never silently widen permissions.
9. **Useful secret incident response.** FVK continues to explain and detect leaked credentials and adds a safe remediation plan that prioritizes rotation/revocation and evidence preservation.
10. **Operationally dependable.** Preserve the v1 Python `>=3.9` compatibility line; the v2 major line intentionally requires Python `>=3.11`. Both lines retain zero mandatory runtime dependencies, bounded memory, explicit timeouts, reproducible packaging and complete applicable platform/test gates.

### 3.2 Non-goals

FVK 2.0 is not intended to become:

- an operating-system, container, VM, browser or syscall sandbox;
- a universal prompt-injection or model-alignment detector;
- a general-purpose IAM directory, OAuth authorization server, secrets vault or hosted SaaS control plane;
- a replacement for upstream server authorization, OS permissions, network egress controls or human operational review;
- a generic agent framework or model runtime;
- an automatic secret-revocation service or Git-history rewrite tool;
- a system that interprets arbitrary policy code or promises full JSON Schema support without explicitly implementing and testing that subset.

The gateway governs actions routed through it; it cannot prevent bypass by an agent that can directly launch the upstream tool/server or modify the gateway executable. A strict deployment must enforce gateway use with the host's launcher, OS identity, deployment policy and least-privilege execution boundary. Documentation must state this limitation prominently.

## 4. User-visible outcomes

A developer or platform-security operator should be able to:

- define an agent role that can read a bounded repository subtree but cannot write, delete, publish or access unrelated resources;
- issue a short-lived capability for one task and invalidate it on expiry, cancellation, task closure or policy revocation;
- delegate a subset of that capability to a child agent without gaining rights or extending lifetime;
- require a human to approve a specific destructive or externally visible invocation;
- have the approval expire or become invalid if even one security-relevant invocation field changes;
- run the same policy in front of stdio and Streamable HTTP MCP servers;
- be notified when a tool definition, description or input schema changes from its reviewed pin;
- export and verify action receipts without exporting raw prompts, credentials or argument values;
- receive a structured response plan when FVK discovers a secret, including likely exposure context and ordered rotation/revocation steps.

## 5. Architecture overview

The implementation is split into independently testable components. Transport code is an adapter; it must not be the policy authority.

```text
                  Operator-controlled security domain
        +-----------------------------------------------+
        | Trusted policy store / pinned policy digest    |
        | Approval provider / capability issuer         |
        | External checkpoint or archive destination    |
        +-------------------------+---------------------+
                                  |
Agent client ----> FVK Gateway ----+----> MCP upstream/tool
                    |             |
                    |             +--> Tool descriptor pin store
                    |
                    +--> Transport adapters
                    |      - stdio (existing)
                    |      - Streamable HTTP (new)
                    |
                    +--> Shared policy/capability engine
                    +--> Approval broker interface
                    +--> Request/response content inspection
                    +--> Intent/outcome action ledger
                    +--> Payload-free reports and verification
```

### 5.1 Component responsibilities

| Component | Responsibility | Must not do |
|---|---|---|
| Trusted policy loader | Load a versioned operator-owned policy; verify path, ownership/permissions where supported, integrity and digest | Read policy from the agent's writable workspace as a trust root |
| Policy compiler/evaluator | Validate supported policy grammar and return deterministic `ALLOW`, `DENY` or `REQUIRE_APPROVAL` with stable reasons | Execute arbitrary Python, shell, templates or dynamic network lookups |
| Identity context | Bind a configured principal and task/session from the trusted launcher/provider | Trust an agent-supplied `agent_id` string as proof of identity |
| Capability issuer/validator | Issue opaque, expiring, use-limited, attenuable leases over explicit actions | Let the agent generate or broaden grants |
| Approval broker | Obtain a human decision through an operator-controlled channel and bind it to one action digest | Treat a chat message or tool result produced by the agent as human consent |
| Descriptor pin store | Compare a canonical, versioned tool definition to the operator-approved digest | Trust a tool's self-declared safety annotations as authorization |
| Transport adapters | Parse, bound, frame and deliver protocol messages; preserve cancellation/lifecycle semantics | Reimplement policy matching or skip the policy engine for a transport |
| Action ledger | Record intent and outcome receipts; verify chain/checkpoints | Persist raw prompts, arguments, credentials or tool results |
| Secret remediation planner | Produce a safe, evidence-preserving rotation/revocation plan | Revoke credentials or rewrite Git history automatically by default |

## 6. Capability Policy Engine 2.0

### 6.1 Policy model

The v2 policy engine uses exact principal, server, MCP method and target identifiers. Wildcard and glob target patterns are not part of `fvk.policy.v2`; they remain only in the v1 source model and are surfaced by migration review, never expanded into v2 grants.

A capability grant is conceptually bound to:

- **principal:** trusted agent identity and the OS/service principal or authenticated peer from which it is operating;
- **task:** FVK-issued opaque task and session identifiers, issuer and parent/delegation identity. This is FVK's own authorization context; it does not depend on the separate optional MCP Tasks extension;
- **server:** configured upstream identity, transport and audience where applicable;
- **action:** MCP method, tool/resource/prompt identifier and operation class;
- **arguments:** a deliberately limited, documented constraint language over JSON values, including allowed paths/values/ranges and forbidden fields;
- **lifetime:** issued-at, not-before, expiry and task-close/revocation behavior;
- **budget:** maximum calls, optional rate and concurrency bounds;
- **approval:** explicit `never` or `required`, selected by the operator in the matching allow-rule grant;
- **provenance:** policy version/digest, issuer and descriptor digest.

The normative source-policy example and field-level contract live in [Policy v2 contract](../policy-v2-contract.md); the JSON schemas are the machine-validated shape. A task identifier and lease expiry are runtime issuance fields, not source-policy constants.

The source and compiled policy contracts are fixed by [`fvk.policy.v2`](../schemas/fvk.policy.v2.schema.json), [`fvk.compiled-policy.v2`](../schemas/fvk.compiled-policy.v2.schema.json) and the [Policy v2 contract](../policy-v2-contract.md). JSON Schema validation is followed by semantic validation of duplicate IDs, unresolved references, key-set subsets, exact action uniqueness, URI/path normalization and JCS numeric equivalence. The language is intentionally smaller than a general-purpose programming language. It rejects unknown keys/operators, unresolved references, duplicate identifiers, ambiguous grants and type mismatches. The v2 evaluator is deterministic and supported on Python 3.11–3.15. No `eval`, executable hooks, wildcard target patterns or implicit shell interpolation are allowed.

### 6.2 Decision semantics

The engine returns one of:

- `DENY`: do not invoke the upstream action;
- `REQUIRE_APPROVAL`: do not invoke until an approval from the configured provider validates for the exact invocation;
- `ALLOW`: invoke only after the remaining mandatory checks and pre-action audit commit succeed.

Any matching deny rule overrides every allow. No matching allow means deny. More than one matching allow is an ambiguous policy and also means deny; rule order and implicit priority never break ties. Exactly one matching allow may produce a lease bounded by that rule. v2 policies default to deny for every MCP action. Inspection modes such as `warn` and `audit` may remain for content inspection, but they must not silently convert a capability denial, invalid lease or required approval into permission to execute.

The evaluator must produce stable reason codes, matched rule identifiers and a policy digest. Human-readable explanations may add context but must not be treated as an authorization input.

### 6.3 Capability leases and attenuation

A lease is short-lived, opaque to the agent and bound to the policy and task that issued it. A lease is invalid when expired, revoked, used beyond its budget, detached from its principal/task, or inconsistent with the current policy/descriptor requirements.

Delegation may only attenuate authority: child scope is a subset of parent scope; constraints may become stricter but not weaker; expiry cannot be later; budgets cannot increase; approval requirements cannot be removed; a child cannot change the principal, server audience or policy provenance. The gateway verifies the parent/delegation chain, current compiled-policy digest, immutable lease-record digest, revocation generation and all runtime bindings at every use. The v2 design does not add a lease signing key or claim public-key signatures; lease authenticity comes from operator-controlled immutable issuance plus the independently supplied expected store/policy digest and protected OS boundary.

The agent must not be able to write or replace the immutable lease records, registry, revocation generation or policy trust root. Lease issuance/revocation is performed by one operator-owned writer on the supported single host under an OS lock. Gateway processes validate records as readers; multi-host or uncoordinated shared-store mutation is unsupported in v2.0. Strict mode also requires independently administered external checkpoints. Without the complete process, store, network-egress and audit boundaries, FVK labels the deployment local/degraded and does not claim independent audit assurance.

### 6.4 Argument constraints

Tool-name matching is not enough. The v2 grammar is deliberately scalar-only and closed: exact `allowed_keys`, `required_keys` and per-property `properties`, with the operators `equals`, `one_of`, `string_prefix`, `path_prefix`, `int_range`, `number_range` and `max_length` only. Argument objects allow at most 64 keys and 32 constrained properties; `one_of` contains 1–32 unique typed scalar values. Strings are bounded; booleans are not integers; numeric comparisons do not coerce types. Integers used in interoperable canonical JSON are limited to the IEEE-754 safe-integer range; numbers must be finite binary64 values. No nested object/array constraints, arbitrary JSON Schema, regular expressions, URI host rules, shell fragments or user-provided predicates are supported. The exact bounds and path semantics are frozen in [Policy v2 contract](../policy-v2-contract.md).

A `path_prefix` must be an absolute normalized POSIX path without backslashes, controls or dot segments, and matching uses path-segment boundaries. The opened/resolved resource must also remain beneath the configured trusted root without symlink escape; a string-prefix test alone is not a filesystem security boundary. Constraints are evaluated on the exact decoded scalar arguments that will be forwarded. Unknown or unsupported constructs fail closed. If an upstream argument changes after the decision, the invocation digest no longer matches and the request must be denied.

## 7. Human approval: exact-action authorization

### 7.1 Approval object

An approval is bound to the canonical invocation envelope, including at minimum:

- authenticated/configured principal and task/session;
- upstream/server identity and transport;
- MCP method and tool/resource target;
- canonical argument digest;
- pinned tool descriptor digest;
- active policy digest and matched rule;
- single-use nonce, creation time and expiry;
- approver identity and approval-provider identity.

Changing any security-relevant field invalidates the approval. Approvals are one-use, short-lived, replay-protected and consumed atomically before forwarding. A denial, timeout, invalid response, unavailable provider or uncertain state fails closed.

The first implementation stage (v1.14.0) is intentionally limited to MCP stdio and the fixed operator-owned file provider `fvk.file-approval-store.v1`. The canonical invocation envelope binds the configured principal/task/session/server, operator/gateway/agent/upstream-server UIDs, exact method/target and scalar arguments, pinned policy and lease digests, explicit transport/provider identifiers, lease expiry, and a digest of all semantic MCP request parameters except the progress-correlation token. The immutable approval request adds its own bounded expiry and random nonce; the separately stored operator decision binds the request bytes, invocation digest, nonce, approver UID and decision time. The store binds one persistent gateway runtime-state path, which holds the durable one-use consumption markers and capability budgets.

v1.15 adds a versioned intent/outcome action receipt and keyed matched-rule digest, as well as policy, leaf/parent lease, approval, request and response provenance. v1.16 populates the descriptor digest for calls guarded by operator pins; historical v1.15 receipts retain a null value and are not backfilled. The v1.15 receipt/checkpoint store is operator-owned and inaccessible to gateway/agent identities, but remains in one local operator trust domain; deployments requiring protection against operator/root/host compromise must replicate verified checkpoints to independently administered off-host append-only storage. Do not treat v1.15 as completion of every future v2 receipt/RFC criterion; external archival assurance, audience-bound HTTP credentials and production remote-auth controls remain before 2.0.0.

### 7.2 Approval channel

Approval must arrive through a provider configured by the operator and outside the agent's conversational context. The first implementation must define a small provider interface. Strict mode requires an approval provider running in an operator-controlled trust domain that the agent cannot read from, write to or impersonate. A local controlling-TTY provider may be offered for single-user development workflows only; it must be explicitly enabled and must not be described as a strong security boundary when the agent shares the same OS identity or terminal. It fails closed when no suitable trusted channel exists. External approval integrations can be added without changing the core evaluator.

The agent may request an action, but it cannot approve it, fabricate an approval response, alter the human-facing risk summary or reuse a previous approval. The reviewer must see a plain-language summary derived from the validated invocation and policy, not persuasive reasoning supplied by the model. Sensitive argument values must be redacted in approval displays unless the provider's protected review policy explicitly permits them.

### 7.3 Approval classes

v2.0 does not infer approval from a built-in risk taxonomy. An operator must explicitly set `approval = "required"` on the matching allow-rule grant whenever an action needs human authorization; `never` is an explicit operator decision, not a heuristic. Operators should conservatively require approval for destructive writes, deletion, external publication, credential rotation, financial actions and cross-boundary data transfer. A future deterministic policy-owned risk taxonomy requires a separately versioned schema and tests; an agent-generated risk label is never an authorization input.

## 8. Trusted policy distribution and operations

### 8.1 Trust root

The enforcement policy must be stored outside the agent's writable project/workspace and protected by OS access control that excludes the untrusted agent principal. The v2 implementation now provides a separate Linux strict-mode compiled-policy trust store. Its immutable `fvk.policy-trust-manifest.v2` binds the compiled-envelope byte length/SHA-256 and semantic policy digest; the exact canonical manifest bytes are pinned separately. Runtime verification requires independently supplied `policy_sha256` and `store_sha256`, trusted launcher-supplied operator/gateway/agent UIDs with three-way separation, an agent account excluded from the operator group and every store path owner, operator-group read access, exact read-only modes, no extended POSIX ACLs, protected parent directories, and directory-relative `O_NOFOLLOW` opens with inode/link-count checks. Unsupported platforms or any inability to establish the boundary fail closed. This does not reuse the existing v1 TOML trust store.

A digest identifies the exact policy bytes/canonical content used for a decision. The v2 store is create-only and immutable. A policy update is installed at a new path and requires deliberate replacement of both independent pins in the protected launcher configuration followed by a gateway restart. This trust-root slice does not hot-reload or terminate already running gateways; the operator must stop processes using a retired store before removing its pins. Active lease revocation/generation enforcement remains part of the not-yet-implemented v2 lease subsystem. An install report or manifest is not itself an external trust anchor or digital signature.

The v2 lease model uses immutable operator-issued records, a digest-pinned registry and independently supplied expected policy/store digests; it does not add a lease signing key or claim public-key signatures. Standard-library HMAC-SHA256 is reserved for the operator-owned action-receipt chain and explicitly keyed local metadata. Receipt-key provisioning, rotation, verify-only retention and compromise recovery follow ADR 0008. HMAC does not provide public non-repudiation. External signature-provider support may be considered in a later, separately versioned design; adding a mandatory runtime crypto dependency is not part of this RFC.

### 8.2 Operator commands

The v2 operator interface is:

```text
fvk policy v2 validate <policy.json>
fvk policy v2 test <policy.json> <fixture-set.json>
fvk policy v2 compile <policy.json> --out <compiled-policy.json>
fvk policy v2 verify <compiled-policy.json> --expected-digest <digest>
fvk policy v2 explain <policy.json> --principal <id> --server <id> --method <method> --target <target>
fvk policy v2 trust install --compiled <compiled.json> --store <new-store> --root <project-root> --expected-policy-digest <digest> --agent-uid <uid> [--owner-uid <uid>] [--operator-gid <gid>]
fvk policy v2 trust verify --store <store> --root <project-root> --expected-policy-digest <digest> --expected-store-digest <digest> --agent-uid <uid>
fvk policy migrate --from-v1 <config> --dry-run
```

The policy/compiled-policy schema names and decision semantics are architecture-frozen by ADR 0009. Exact command flags remain implementation details, but commands must be deterministic where applicable, machine-readable with `--json`, safe to run in CI and must not print secret values. `trust install` creates a new immutable Linux store and reports two pins: the semantic policy digest and SHA-256 of exact canonical manifest bytes. Both pins must be transferred out-of-band to the trusted launcher. `trust verify` requires both values and refuses root runtime, path/ACL/permission/ownership uncertainty, manifest drift, compiled-byte drift or semantic digest drift. Root bootstrap must provide dedicated non-root operator and agent UIDs; install/verify reject agent membership in the operator group and reject any store path component owned by the agent. The gateway group is explicit or inherited from the store parent. Immutable updates require a new path and pin switch; in-place mutation is prohibited. Migration remains review-only; a later operator-assisted workflow may create a v2 draft but cannot issue leases automatically.

The policy test command needs positive, negative, deny-precedence, ambiguous-allow, malformed-schema and boundary fixtures. The explain command shows stable reason/rule IDs and why grants did not apply, without echoing secret argument values. The existing v1 policy CLI remains backwards compatible; the initial v2 implementation exposes the versioned suite as `fvk policy v2 test <policy.json> <fixture-set.json>`. Its `fvk.policy-tests.v2` suite pins the semantic `policy_sha256`, and every fixture asserts decision, stable reason and sorted matched rule IDs. It is local and deterministic, rejects nested arguments and unknown fields, never invokes upstream actions or prints target/argument values, returns exit 1 for an expected-result mismatch and exit 2 for invalid input or digest mismatch. The current trust-root module returns the verified normalized policy but is not yet wired into MCP forwarding; it does not authenticate caller/server identities, issue/revoke leases or terminate existing gateway processes.

## 9. Unified MCP gateway: stdio and Streamable HTTP

### 9.1 Shared enforcement

All supported transports call the same policy, approval, descriptor-pin and audit interfaces. Parsing/transport validation happens before policy evaluation; authorization happens before forwarding; response inspection and completion receipts happen before a successful result is released to the agent.

The existing stdio bridge remains supported. Its current request validation, content inspection, MCP 2026-07-28 metadata/cancellation/progress behavior and legacy compatibility remain regression-protected.

### 9.2 Streamable HTTP

The v1.17 HTTP mode implements MCP Streamable HTTP against the dated 2026-07-28 specification, not an earlier connection/session model. That specification defines one POST per message, JSON or request-scoped SSE responses, `server/discover`, per-request protocol/capability metadata, standard `Mcp-Method`/`Mcp-Name` headers, and `x-mcp-header` parameter mirroring. The 2026-07-28 changelog removes protocol-level sessions and the HTTP GET stream; closing an SSE response cancels its request; long-lived notifications use `subscriptions/listen`. Results use the `resultType` discriminator and MRTR input requests; selected catalogue/read results carry `ttlMs` and `cacheScope`. The same dated changelog also deprecates Roots, Sampling, Logging, HTTP+SSE and OAuth Dynamic Client Registration, and moves Tasks out of the core protocol. New HTTP support must implement the active core revision, not revive deprecated features.

v1.17 implementation and remaining acceptance requirements:

- send each JSON-RPC message as its own POST; include the required `MCP-Protocol-Version` header and, for request bodies, validate it against `params._meta.io.modelcontextprotocol/protocolVersion`; for request POSTs validate required `Mcp-Method`, `Mcp-Name` and any `Mcp-Param-*` headers against the body and pinned tool schema; follow the current revision's distinct notification-header rules rather than inventing request-only requirements; include all derived custom header values in the effective invocation/approval digest;
- support both JSON and request-scoped SSE responses; do not implement the removed GET stream or connection-global MCP sessions; carry server-to-client interactions through the versioned MRTR result shape; validate `resultType` (with the specified legacy interpretation only for negotiated older peers), required `ttlMs`/`cacheScope` on `server/discover`, `tools/list`, `prompts/list`, `resources/list`, `resources/read` and `resources/templates/list`, and current HTTP/JSON-RPC error semantics;
- treat closure of a request-scoped SSE response as HTTP cancellation (do not expect stdio `notifications/cancelled` semantics on this transport); implement `subscriptions/listen` as its own long-lived request-scoped stream; do not rely on SSE resumability or `Last-Event-ID`;
- validate HTTP framing, method, content type, required accept headers, request sizes, timeouts and response stream behavior; implement the versioned `x-mcp-header` rules exactly, including supported schema placement/types, unique safe field names, value encoding and header/body consistency; reject invalid tool annotations before exposing that tool;
- validate `Origin` on every incoming connection and reject an invalid Origin with HTTP 403; validate `Host` against explicit policy, protect local deployments from DNS-rebinding/browser-origin abuse and bind to loopback by default;
- v1.17 required an explicit non-loopback opt-in and Host/Origin allowlists but did not provide remote caller authentication or TLS. v1.18 supersedes that interim mode and rejects remote bind unless TLS, downstream OAuth resource authentication, audience-bound upstream credentials and the explicit allowlists are configured;
- never place access tokens in URLs or logs; v1.17 rejects incoming `Authorization`, `Proxy-Authorization` and `Cookie` rather than accepting or forwarding unvalidated credentials; sanitize `file://` resource paths against traversal before authorizing or reading them;
- v1.18 binds upstream credentials to the exact configured HTTPS resource audience through a command-backed provider; reject audience confusion and unknown credential sources;
- maintain separate downstream authentication and upstream credential acquisition. FVK 2.0 does not implement a general OAuth authorization server;
- v1.17 verifies the trusted policy, capability lease/runtime state, descriptor pin store and action-receipt peer before binding the listener; v1.18 validates and loads the protected TLS identity before serving. Any trust failure blocks startup. Per-request policy, OAuth, credential, approval, descriptor or receipt errors fail closed before forwarding.

### 9.3 MCP authorization boundary

The MCP authorization specification distinguishes transports: HTTP-based implementations follow the MCP OAuth resource-server model; stdio implementations obtain credentials from the environment rather than applying the HTTP flow. v1.18 implements downstream HTTP validation via RFC 7662 HTTPS introspection, RFC 9728 path-aware protected-resource metadata and `WWW-Authenticate` challenges. It requires the exact issuer, exactly one audience equal to the FVK resource URI, active/future token lifetime, mapped subject, explicitly allowlisted OAuth client ID and required scopes. The OAuth `sub` must map to the configured FVK agent principal. The upstream MCP server is a different resource: an operator provider obtains a distinct credential for its exact HTTPS audience and scopes. Only this upstream credential is injected into the isolated stdio process; incoming tokens are never passed through. Action receipts contain provider/audience provenance and keyed HMACs of caller subject/client ID, never raw credentials or caller claims. FVK does not issue tokens, run an authorization server or implement JWT signature crypto. Remote listeners require listener TLS plus both auth/credential boundaries. Any deployment enabling downstream OAuth—including loopback—must use an HTTPS protected-resource URI and terminate TLS at FVK; plain HTTP is limited to loopback with OAuth disabled. The listener key is an unencrypted, gateway-owned, ACL-free PEM protected by mode 0600 or stricter.

Primary references: [MCP transport overview](https://modelcontextprotocol.org/specification/2026-07-28/basic/transports), [MCP 2026-07-28 changelog](https://modelcontextprotocol.org/specification/2026-07-28/changelog), [MCP authorization](https://modelcontextprotocol.org/specification/2026-07-28/basic/authorization), [RFC 9728 Protected Resource Metadata](https://www.rfc-editor.org/rfc/rfc9728), [RFC 7662 Token Introspection](https://www.rfc-editor.org/rfc/rfc7662), [RFC 8707 Resource Indicators](https://www.rfc-editor.org/rfc/rfc8707), [RFC 9700 OAuth Security BCP](https://www.rfc-editor.org/rfc/rfc9700).

## 10. Tool descriptor pinning and agentic supply chain

For each configured MCP server and tool, FVK records an operator-approved digest over the complete security-relevant descriptor: stable server identity, MCP protocol version, tool name, description, input/output schema and every extension field. New v2 pins use RFC 8785 JSON Canonicalization Scheme (JCS) and domain-separated SHA-256 as specified in [ADR 0008](../architecture/adr/0008-v2-pre-rc-security-closure.md). Duplicate keys, invalid Unicode, non-finite/out-of-domain numbers and unsupported JSON values are rejected. RFC 8785 and FVK-specific cross-language test vectors are release-blocking. The existing v1 digest format remains available only to verify historical v1 pins; it is never silently reinterpreted as JCS.

At discovery/catalogue refresh and immediately before invocation, the gateway compares the descriptor with its pin. A changed or missing descriptor is `DENY` pending operator review/re-pin; it must not silently accept the new tool definition. Re-pin operations produce an auditable policy event with old/new digests and an operator identity. Emergency revocation must be possible for a server or individual tool without deleting historical evidence.

MCP tool annotations such as read-only or destructive hints may inform the review display, but they are not proof of actual behavior and never override explicit policy. The upstream server remains responsible for enforcing its own authorization.

## 11. Verifiable Agent Action Ledger

### 11.1 Receipt model

Introduce a new, versioned action-receipt schema rather than rewriting the existing `fvk.agent-guard.event.v1` or `fvk.agent-mcp-policy.event.v1` formats. Each action has a pre-execution intent and a post-execution outcome linked by a stable action ID. A receipt records, as applicable:

- sequence, timestamp, action ID and receipt schema version;
- principal, opaque task/session labels and delegation parent;
- transport, configured upstream identity, MCP method and tool target digest;
- `ALLOW`/`DENY`/`REQUIRE_APPROVAL`, stable reason and matched rule ID;
- policy digest, capability lease ID/digest and expiry metadata;
- approval-provider/approver reference and one-time approval ID when used;
- pinned descriptor digest;
- canonical request and response HMAC/digest, never raw request/response content;
- upstream outcome class, latency and error category;
- previous-record integrity link and external checkpoint reference where configured.

Raw prompts, credentials, argument values, result content, approval secrets and bearer tokens must never be written to the ledger. Digest values are still security metadata and need access control; keyed HMAC is preferred for low-entropy or guessable payloads.

### 11.2 Two-phase audit semantics

1. Validate policy, capability, descriptor and approval.
2. Append and durably verify an **intent** receipt. If this fails, do not invoke the upstream action.
3. Invoke the upstream action.
4. Inspect the response and append an **outcome** receipt before releasing a successful response to the agent.
5. If the upstream side effect occurred but the outcome receipt cannot be committed, suppress the success response, report an audit-integrity failure and leave an explicitly unresolved intent for reconciliation. FVK must not claim that the external side effect was rolled back.

The audit writer must serialize concurrent appends, verify the existing chain before append, use atomic writes/locks with bounded recovery, and preserve explicit checkpoint/rotation semantics. Strict mode requires the external checkpoint sink and operator-side verifier defined in [ADR 0008](../architecture/adr/0008-v2-pre-rc-security-closure.md). The initial reference profile is a separately administered Amazon S3 bucket with Versioning and Object Lock Compliance retention. Verification enumerates object versions and reports failure for malformed, missing, duplicate/forked, reordered, truncated-below-checkpoint or cryptographically inconsistent history. A valid local chain without a separately stored external checkpoint cannot prove that a valid tail was not removed. Local-only audit mode is explicitly degraded and cannot claim independent verification.

### 11.3 Independence and integrity claims

The words **tamper-evident**, **checkpointed** and **independently verifiable** must be used precisely. A local HMAC proves consistency relative to a key; it is not immutable storage. An external checkpoint helps detect truncation only when the checkpoint is stored outside the agent's security domain. A shared-secret HMAC does not provide public non-repudiation. Strict deployment guidance must place keys and checkpoints under a separately controlled OS/service identity or external append-only store.

## 12. Secret incident response planner

FVK keeps scanning, explainable evidence and Git-history scanning as core capabilities. The v2 planner adds a safe next step after a finding:

```text
fvk remediate plan <finding-id> --json
```

The plan should provide a secret-free finding summary, likely source/commit exposure context when available, provider/category guidance where identifiable, ordered containment and rotation/revocation actions, downstream verification reminders, and an explicit note about Git-history cleanup only after revocation/rotation and forensic preservation.

The planner does not claim to know that a credential is active unless it has authoritative provider verification. It does not automatically call provider APIs, revoke secrets, delete evidence or rewrite Git history by default. Secret discovery and remediation are related but distinct workflows; FVK must not compete on detector-count claims alone. v1.19 implements `fvk remediate plan` as a secret-free, manual-only report. It may attach provider category and current-file commit IDs/dates when safe; the current history scanner does not preserve original paths per finding, so the plan states that limitation instead of guessing.

## 13. Migration and compatibility contract

### 13.1 v1 configuration

The v1 policy model includes agent patterns and `allow_*`/`deny_*` glob lists. In particular, historical defaults may include wildcard allowances. A v2 upgrade must never translate absence of a v2 rule into a broader grant.

The migration tool must:

1. parse and validate the original v1 configuration without modifying it;
2. show an exact, payload-free mapping from every v1 profile to the v2 capability model;
3. preserve existing decisions only when the operator explicitly chooses the legacy-semantics migration mode;
4. surface every wildcard, broad target, implicit default, missing argument constraint and approval gap as a review warning;
5. generate a new policy to a separate destination, never overwrite the source by default;
6. require explicit operator acceptance before enabling compatibility mode;
7. default new v2 policies to deny when there is no matching capability.

The v2 migration must not pretend that translating a v1 glob into a capability proves least privilege. Legacy compatibility is a temporary, visible migration state with a deprecation path, not the recommended production posture. v1.19 implements a dry-run review contract, `fvk.policy-migration-plan.v1`: inherited defaults and wildcard grants are explicit, wildcard expansion is prohibited, exact targets remain candidates pending identity/server/argument/approval/budget review, and no capability lease or deployable v2 policy is generated. Writing a review artifact requires an explicit offline `--accept-legacy-semantics` acknowledgement; this does not enable runtime compatibility.

### 13.2 Persisted events and APIs

Existing v1 event schemas and archived ledgers remain readable and verifiable. New action receipts use a new schema/version and are not retroactively synthesized from incomplete historical fields. Existing public Python APIs and CLI behavior are retained where safe; breaking changes must be documented in the v2 migration guide with exact before/after examples.

### 13.3 Transport compatibility

Keep MCP stdio behavior and legacy-peer handling covered by the existing suite. HTTP support is additive. Unsupported or malformed protocol revisions must fail closed or follow an explicitly tested compatibility negotiation path; do not silently downgrade an HTTP request to a weaker authorization mode.

## 14. Security requirements and threat model

### Threats in scope

- malicious or prompt-injected agent attempting to invoke a tool beyond its task scope;
- confused-deputy and inherited-credential abuse across tools or delegated agents;
- agent attempting to alter policy, lease issuer state or audit keys;
- forged, replayed, expired or invocation-mismatched approval;
- changed/malicious tool definition or input schema;
- malformed, stale, oversized or out-of-order MCP/HTTP messages;
- DNS rebinding, untrusted browser Origin, wrong Host and bearer-token audience confusion;
- ledger modification, event deletion, reorder, partial write, checkpoint loss or truncation;
- secret exposure in policy diagnostics, approval displays, event logs or remediation output.

### Trust assumptions and out-of-scope threats

A hostile process with unrestricted root/administrator access can generally modify or terminate local software and is outside the gateway's local protection guarantee. An agent process with the same OS identity and write access to the gateway, policy, keys or upstream executable may bypass or undermine enforcement. Strong mode therefore requires an operator-controlled trust domain the agent cannot modify, and host-level controls that force traffic through the gateway. FVK is not a sandbox and cannot reverse an upstream side effect.

### Mandatory invariants

- invalid policy, unknown key, invalid signature/MAC, unsupported constraint, expired/revoked lease, descriptor drift, invalid approval and audit failure all fail closed;
- agent-controlled content never becomes policy, identity, approval or trusted metadata;
- no secret-bearing payload is persisted or placed in exception messages;
- policy decisions are deterministic and explainable;
- no action is forwarded before its intent receipt is committed;
- no successful response is released before response inspection and outcome receipt commit;
- no token is sent to an unintended audience or written to logs;
- no transport bypasses the common enforcement engine;
- no compatibility path widens permissions silently.

## 15. Acceptance criteria for `2.0.0`

The major release is **NO-GO** until all applicable criteria below pass with committed automated tests and documented evidence. The support baseline is defined in [platform-support-v2.md](../platform-support-v2.md).

### Policy and capabilities

- The source policy validates against `fvk.policy.v2` and compiled output against `fvk.compiled-policy.v2` (Draft 2020-12); unknown fields, operators, IDs/references and unsupported constructs fail closed.
- The compiler is deterministic; its semantic digest matches the domain-separated RFC 8785 JCS test vectors across independent implementations.
- A v2 policy with no matching grant denies the action; deny-overrides-allow is deterministic; more than one matching allow is an ambiguity denial.
- A grant is bound to the configured principal, task, server, action and argument constraints.
- Expired, revoked, exhausted, wrong-task and wrong-principal leases cannot be used.
- Child delegation cannot increase scope, lifetime, budget or authority and cannot remove approval requirements.
- The agent cannot alter the trusted policy or mint/modify a valid lease in strict deployment mode.
- Unsupported constraints and malformed policy fail closed on every supported v2 Python runtime (3.11–3.15).

### Approval

- Strict mode uses the operator-owned file approval provider with operator UID and TTY separated from gateway, agent and upstream identities.
- Approval is bound to the exact invocation, policy digest and tool descriptor digest.
- A changed argument, derived HTTP header, target, principal, task, policy or descriptor invalidates the approval.
- Approval is one-use, expiry-bound and replay-resistant under concurrent requests.
- Agent-produced text, tool output, MCP Elicitation and conversation content cannot satisfy the approval provider.
- Missing, unavailable, malformed, denied or ambiguous approval fails closed.

### Transport and descriptors

- stdio and Streamable HTTP produce equivalent policy decisions for equivalent invocations.
- HTTP Origin/Host, binding, size, timeout, auth audience and credential-source checks are covered by negative tests. Invalid Origin is rejected with 403; request header/body mismatches use HTTP 400 and `HeaderMismatch` (`-32020`); unsupported protocol versions use the specified 400 response; unknown methods use 404; notification handling follows the versioned notification rules.
- Streamable HTTP POST/header/body conformance (including `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name` and `x-mcp-header` parameter mirroring), effective-header approval binding, JSON/SSE response behavior, `resultType`/MRTR and `ttlMs`/`cacheScope`, request-scoped cancellation, `subscriptions/listen` and termination have lifecycle tests.
- Invalid HTTP `Origin` receives 403; disallowed Host, oversized/malformed requests and invalid auth audience fail closed.
- Changed tool descriptors are detected before invocation and require operator re-pin; v2 pins use JCS and preserve the legacy v1 verification path.
- Deprecated/removed MCP features are not introduced into the new HTTP mode; legacy compatibility is explicit and audited.
- `file://` resource paths are normalized and checked against traversal and the configured resource policy.
- No HTTP bearer token is forwarded to an unconfigured audience or placed in a URL/log.

### Audit and secrets

- No action is forwarded if the local intent receipt or external checkpoint acknowledgement cannot be committed.
- A missing/corrupt outcome receipt or outcome checkpoint prevents a success result from being released and leaves a reconcilable unresolved intent.
- The external verifier detects missing object versions, duplicate/forked sequence numbers, altered checkpoints, broken hash links and local-tail truncation.
- Strict deployment uses a separately administered S3 Object Lock Compliance bucket, separate writer/verifier identities and retention at least as long as the declared ledger-retention period; the gateway/agent cannot read, delete or alter retention of external objects.
- Event tampering, reordering, truncation below a retained checkpoint, missing key and invalid archive chain all fail verification.
- Tests prove raw prompts, credentials, arguments and results are absent from ledgers, CLI output and exceptions.
- Linux strict-mode evidence proves three distinct local non-root UIDs (operator/gateway/agent), plus a fourth UID for local stdio upstream children; remote HTTP upstreams are audience-bound rather than assigned a local UID. Tests also prove protected stores/keys, operator TTY isolation, a root-owned deployment attestation bound to live process/cgroup/network-namespace identities, gateway-only upstream egress and denial of direct-connect/bypass attempts. If host controls cannot enforce gateway routing, strict startup fails.
- Secret remediation output is useful, machine-readable and contains no secret value; no automatic revoke or history rewrite occurs by default.

### Migration and operations

- v1-to-v2 migration is dry-run-first, non-destructive and shows wildcard/default broad grants.
- No migration case silently widens effective permissions; a generated draft requires operator completion, schema validation, tests, digest pinning and installation.
- Existing v1 Agent Guard, MCP policy event, capability and descriptor-pin artifacts remain verifiable under their original schemas/algorithms.
- Policy commands support stable JSON output and deterministic fixture evaluation.
- Docs include deployment trust-boundary diagrams, operator workflow, threat model, examples, migration guide and failure/recovery procedures.

### Quality and release engineering

- Python `>=3.11`; supported endpoints are 3.11, 3.12, 3.13, 3.14 and 3.15. Zero mandatory runtime dependencies remain true in built wheel metadata and installed environments.
- The complete test suite passes on all five supported Python versions.
- The complete hosted matrix covers all five OS/architecture lanes (Linux x86_64, Linux ARM64, Windows x86_64, macOS Intel x86_64, macOS Apple Silicon ARM64) across all five Python versions: 25 runtime cells, plus quality/security/wheel/schema/workflow checks. Windows/macOS remain functional-support lanes even though strict mode is unsupported there in v2.0.
- Ruff, mypy, Bandit, compileall, actionlint, Trivy/self-scan, packaging, Twine, wheel-content, clean wheel installs, pip check and installed-wheel smoke tests pass.
- Publish reproducible policy/ledger/HTTP performance measurements, including p50/p95 latency and bounded-memory behavior; set any hard budgets from measured baselines before RC freeze rather than inventing a target now.
- Complete the dedicated pre-major forward-compatibility audit in `docs/release-audits/v2.0.0-compatibility.md`; unresolved critical/high findings are NO-GO.
- No CI test, OS/CPU/Python gate, security control or validation threshold is removed or weakened to obtain a green result.

## 16. Proposed implementation sequence

The staged sequence is in [the v2 roadmap](../roadmap-v2.md). The separately approved Pre-RC Architecture & Security Closure (ADRs 0008/0009) is a design gate, not a versioned product milestone. It precedes implementation-scope freeze. The `1.10.0`–`1.19.0` milestones remain internal, fully locally validated and unpublished; any additional `1.X.0` is created only for an independently valuable increment or required engineering work. Only validated `X.0.0` checkpoints are public releases.

## 17. Release process and governance

1. Keep this accepted RFC/ADR baseline authoritative; implement the versioned policy contract and all architecture decisions before freezing feature scope.
2. Implement the staged milestones on separate branches/PRs; maintain `.workstate` checkpoints and append-only work logs. Preserve v1 schemas and verification paths.
3. Run proportionate protocol/API compatibility checks on every intermediate change that touches a versioned boundary.
4. Complete all feature work and the full internal gate before major-candidate freeze.
5. Run the required dated forward-compatibility and protocol audit after scope stabilizes and before adding `major-release`.
6. Fix applicable findings and add regression tests; an accepted deferral must include a bounded impact statement and explicit release-owner acceptance.
7. Set all package/runtime version declarations to `2.0.0`, label the PR `major-release` and run the complete hosted platform/security matrix.
8. Merge only with every required job green. Infrastructure allocation failure is not a product test failure and never justifies removing the affected matrix lane.
9. Only after merge and final validation, create/push `v2.0.0`, publish GitHub Release/PyPI, and verify fresh official PyPI installs on the supported Python endpoints plus installed-wheel smoke tests.
10. Keep public action/pre-commit references at the currently released version until `2.0.0` is published.

## 18. Architecture decisions closed before implementation freeze

The seven questions below are closed by [ADR 0008](../architecture/adr/0008-v2-pre-rc-security-closure.md) and [ADR 0009](../architecture/adr/0009-versioned-v2-policy-contract.md). This closes the architecture choices, **not** the implementation acceptance gates or feature freeze.

1. **Trusted process identity — closed:** v2.0 strict mode is Linux x86_64/ARM64 only, with three distinct local non-root UIDs (operator/gateway/agent), plus a fourth UID for local stdio upstream children; remote HTTP upstreams use exact HTTPS audience/provider binding. Enforced agent egress isolation, a root-owned launcher attestation and direct-connect/bypass proof are mandatory. Windows x86_64 and macOS Intel/ARM64 remain functional/degraded lanes and fail closed for strict mode.
2. **Approval provider — closed:** strict mode uses the operator-owned file provider and independent operator UID/TTY; agent/chat/Elicitation approval is never accepted.
3. **Lease key and revocation storage — closed:** no public-signature or agent-visible lease key is introduced; immutable operator-issued leases are digest-pinned; single-host operator writer serializes issue/revoke and advances a fail-closed revocation generation. Receipt HMAC keys have an explicit operator-only rotation/retention/recovery lifecycle. Multi-host strict mode is not supported in v2.0.
4. **HTTP topology — closed:** unauthenticated plain HTTP is numeric-loopback-only; OAuth requires TLS even on loopback; non-loopback requires TLS, downstream OAuth, audience-bound upstream credential provider and explicit Host/Origin allowlists.
5. **Canonical descriptor digest — closed:** v2 pins use RFC 8785 JCS and domain-separated SHA-256 with cross-language test vectors; legacy v1 digests remain historically verifiable and are never reinterpreted.
6. **External checkpoint sink — closed:** v2 strict audit uses a separately administered S3 Object Lock Compliance profile with Versioning, append-only writer permissions, explicit retention and a separate read-only verifier; local-only mode is degraded and not independently auditable.
7. **Argument constraint grammar — closed:** exact MCP method/target matching and the bounded scalar-only operators/normalization defined in [Policy v2 contract](../policy-v2-contract.md); unknown fields/operators and unsafe paths fail closed.

The **additional policy schema decision** is closed by ADR 0009: `fvk.policy.v2` plus `fvk.compiled-policy.v2`, Draft 2020-12, deny-by-default, no glob grants, deny precedence, ambiguous allow denial, deterministic JCS compilation and independently supplied digest pinning.

The **platform support contract** is closed in [platform-support-v2.md](../platform-support-v2.md): Python `>=3.11` (3.11–3.15 matrix), functional support across five OS/architecture lanes and strict mode only on Linux x86_64/ARM64. This is a documented major-version support change; it does not alter current v1.19 metadata.

Remaining NO-GO evidence before scope freeze/RC: complete implementation of these contracts, adversarial bypass and concurrency tests, JCS interoperability vectors, external sink/verifier integration, real Linux separated-UID deployment proof, stable performance baselines, final dated forward-compatibility audit, full internal gate and 25-cell hosted matrix. No architecture decision authorizes weakening tests or silently downgrading strict mode.

## 19. Related decisions and references

### Architecture decision records

- [ADR 0001 — One transport-neutral policy engine](../architecture/adr/0001-transport-neutral-policy-engine.md)
- [ADR 0002 — Capability leases and deny-by-default authorization](../architecture/adr/0002-capability-leases-and-default-deny.md)
- [ADR 0003 — Operator-controlled policy trust root and migration](../architecture/adr/0003-policy-trust-root-and-migration.md)
- [ADR 0004 — Exact-action human approval](../architecture/adr/0004-exact-action-approval.md)
- [ADR 0005 — Streamable HTTP and credential audience boundary](../architecture/adr/0005-streamable-http-and-credentials.md)
- [ADR 0006 — Tool descriptor pins and two-phase action receipts](../architecture/adr/0006-descriptor-pins-and-action-ledger.md)
- [ADR 0007 — Non-destructive v1 migration and secret incident plans](../architecture/adr/0007-migration-and-incident-planning.md)
- [ADR 0008 — v2 Pre-RC security architecture closure](../architecture/adr/0008-v2-pre-rc-security-closure.md)
- [ADR 0009 — Versioned v2 policy source and deterministic compiler](../architecture/adr/0009-versioned-v2-policy-contract.md)
- [Policy v2 contract and schemas](../policy-v2-contract.md)
- [v2 platform support contract](../platform-support-v2.md)

### Primary external references reviewed for this proposal

- [OWASP GenAI Agentic Applications 2026 — ASI02: Tool Misuse and Exploitation](https://genai.owasp.org/agentic-applications-2026/asi02-tool-misuse-and-exploitation/)
- [OWASP GenAI Agentic Applications 2026 — ASI03: Identity and Privilege Abuse](https://genai.owasp.org/agentic-applications-2026/asi03-identity-and-privilege-abuse/)
- [OWASP GenAI Agentic Applications 2026 — ASI04: Agentic Supply Chain Vulnerabilities](https://genai.owasp.org/agentic-applications-2026/asi04-agentic-supply-chain-vulnerabilities/)
- [OWASP GenAI Agentic Applications 2026 — ASI09: Human-Agent Trust Exploitation](https://genai.owasp.org/agentic-applications-2026/asi09-human-agent-trust-exploitation/)
- [MCP Specification 2026-07-28 — Transport overview](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports)
- [MCP Specification 2026-07-28 — Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http)
- [MCP Specification 2026-07-28 — Key changes](https://modelcontextprotocol.io/specification/2026-07-28/changelog)
- [MCP Specification 2026-07-28 — Authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
- [RFC 8785 — JSON Canonicalization Scheme (informational, not IETF Standards Track)](https://www.rfc-editor.org/rfc/rfc8785)
- [Python Developer's Guide — Status of Python versions](https://devguide.python.org/versions/)
- [Amazon S3 Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html)
- [Amazon S3 conditional writes](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html)

The 2026-07-28 MCP specification snapshot and 2026 OWASP guidance were reviewed on 2026-12-29 for RFC design. RFC 8785 JCS and the Python runtime lifecycle were additionally checked for ADR 0008 on 2026-12-29. This is not the final v2.0.0 forward-compatibility audit: that audit must be repeated near release-candidate freeze, use the then-current primary specifications/advisories/platform support data, record publication and effective dates, and include regression evidence.
