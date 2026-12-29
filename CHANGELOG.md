# Changelog

All notable changes to ForgottenVaultKeys are documented here.

## [1.19.0] — 2026-12-29

### Added

- Dry-run-first `fvk policy migrate --from-v1` producing versioned `fvk.policy-migration-plan.v1` review artifacts. It distinguishes explicit from inherited v1 defaults, surfaces wildcard/broad grants and non-blocking inspection modes, lists only exact targets as review candidates, and never generates a deployable capability lease.
- Explicit `--accept-legacy-semantics` requirement to write a new mode-0600 migration review artifact. Acceptance is offline review metadata only; runtime legacy compatibility remains disabled and the source `.fvk.toml` is never modified.
- `fvk remediate plan` with versioned `fvk.remediation-plan.v1` output: secret-free finding metadata, safe provider-prefix category hints, bounded current-file Git exposure context and ordered manual-only containment/rotation/downstream/history-cleanup guidance.
- Deterministic operator migration and incident-recovery guides, including trust-boundary workflow, receipt reconciliation, TLS/OAuth/provider rotation, backup/restore and failure matrix.
- `scripts/benchmark_v2.py` microbenchmarks for policy evaluation, local action receipt/checkpoint operations and the real loopback HTTP framing/validation/serialization boundary, with p50/p95/max latency and Python allocation peaks.

### Safety and compatibility notes

- Migration plans are explicitly non-executable. v1 glob patterns are never expanded into guessed v2 target grants; exact target candidates still require identity, server, argument, approval, expiry and budget review. No runtime compatibility mode is enabled.
- Remediation plans do not invoke provider APIs, revoke or rotate credentials, delete evidence or rewrite Git history. Git-history findings explicitly disclose that the current scanner does not retain original per-finding source path/commit metadata.
- A recognized public provider prefix may be recorded as detector metadata; the detected candidate value remains excluded from remediation output.
- Performance results are local synthetic microbenchmarks, not production SLAs. The HTTP transport lane stubs upstream process/provider work and reports its measurement boundary in the JSON output.
- Python >=3.9 and zero runtime dependencies remain unchanged. Version 1.19.0 is an internal milestone and is not individually tagged or published.

## [1.18.0] — 2026-12-29

### Added

- Separate `OAuthIntrospectionAuthenticator` for downstream HTTP resource authentication using RFC 7662 over verified HTTPS, operator-owned private client-secret files, exact issuer/single audience/expiry/not-before/subject/client-ID allowlist and required-scope checks.
- RFC 9728 path-aware Protected Resource Metadata endpoint and Bearer `WWW-Authenticate` challenges; generic 401/403/503 semantics, bounded introspection I/O, narrow CORS Authorization allowance and early auth before reading a POST body.
- Independent `CommandCredentialProvider` invoked per HTTP request with a bounded JSON identity/audience/scope request and strict JSON credential grant response. Provider identity, exact HTTPS audience, Bearer token syntax, expiry and scope coverage are validated.
- Listener TLS 1.2+ with protected private-key file checks. Non-loopback bind now requires TLS, downstream OAuth, upstream credential provider, explicit Host/Origin allowlists and explicit operator opt-in.
- Child-only upstream token injection via one reserved `FVK_UPSTREAM_*` variable. The incoming HTTP bearer is never forwarded; inherited reserved variables are scrubbed, provider stdout is capped while read, provider stderr is discarded, upstream credential echoes are suppressed and matching stderr text is redacted.
- Action receipts preserve credential provider ID and exact audience; downstream subject/client ID are recorded as purpose-separated keyed HMACs only. Raw OAuth identities and access tokens are not persisted. Historical receipt records without these optional fields remain verifiable.
- Public credential/authentication API exports, CLI options and installed-wheel smoke coverage. Runtime dependencies remain empty.

### Security and compatibility notes

- FVK is an OAuth resource server, not an authorization server or token issuer. An external authorization server must issue the downstream token for exactly the configured FVK resource URI. A separate operator provider must obtain a distinct credential for the exact upstream audience; FVK does not assume one token is valid for both resources.
- Tokens with multiple audiences, wrong issuer/subject/client ID, expired/not-yet-valid timestamps or insufficient scopes are rejected. Provider failures, wrong audience, expired/overlong grants, wrong scopes, malformed output and timeout fail closed before an upstream process is started.
- Downstream bearer tokens are accepted only in the Authorization header when OAuth is explicitly configured. FVK does not accept credentials in URLs, cookies or Proxy-Authorization; no token passthrough, refresh-token storage, caching, JWT signing or JWT signature implementation is introduced.
- Loopback remains available without OAuth for a trusted local single-user process boundary; it is not caller authentication. Non-loopback listener requires TLS at FVK itself, downstream OAuth resource authentication and an audience-bound upstream provider.
- Python >=3.9, zero runtime dependencies. Version 1.18.0 is an internal milestone and is not individually tagged or published.

## [1.17.0] — 2026-12-29

### Added

- Stateless MCP 2026-07-28 Streamable HTTP ingress (`fvk mcp-http`) reusing the strict stdio gateway, trusted policy, capability lease, invocation-bound approval, operator descriptor pins and action receipt sink. Each request gets an isolated upstream stdio process; no MCP session state is created.
- POST-only `/mcp` endpoint with bounded JSON request bodies, duplicate-key/non-finite JSON rejection, `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name` and pinned-schema `Mcp-Param-*` validation, mandatory JSON/SSE Accept negotiation, per-request `params._meta`, JSON or request-scoped SSE responses and HTTP 202 for explicitly allowlisted extension notifications.
- Origin and Host validation on every method, explicit browser Origin allowlist/CORS preflight, numeric loopback bind by default, bounded workers/body/timeouts, no `GET` stream, session ID, SSE event ID or `Last-Event-ID` replay. Arbitrary Authorization/Cookie headers are rejected until audience-bound credentials arrive in v1.18.
- Disconnect cancellation for request-scoped SSE and long-lived `subscriptions/listen`. Subscriptions require an exact canonical filter hash in the capability lease; operator approval and action receipts apply as normal. Acknowledgements and all events are correlated by the subscription request ID; events before acknowledgement, for another subscription or outside the acknowledged filter are suppressed.
- Action receipts now distinguish `mcp-stdio` and `mcp-streamable-http`. Existing v1.15 receipts without transport metadata remain valid and default to stdio; HTTP intent/outcome/reconciliation records preserve the HTTP transport discriminator.

### Security and compatibility notes

- Only MCP `2026-07-28` Streamable HTTP is implemented. Unsupported revisions return a specific protocol-version error; no silent downgrade to legacy 2025-11-25 behavior.
- Non-loopback bind requires `--allow-remote-bind` and emits a warning; this is not remote production authentication. Only deploy remotely behind authenticated TLS ingress with the v1.18 audience-bound credential-provider controls. Origin is a browser security boundary, not a substitute for client authentication.
- Opening a subscription consumes its bounded capability use and durably checkpoints an action intent. The intent remains unresolved until upstream completion is checkpointed or the operator reconciles a disconnect/crash. The HTTP adapter signals cancellation upstream on disconnect and terminates that isolated process; it cannot roll back a remote side effect already performed.
- Python >=3.9, zero runtime dependencies. Version 1.17.0 is an internal milestone and is not individually tagged or published.

## [1.16.0] — 2026-12-29

### Added

- Operator-owned, server/policy/capability/OS-identity-bound canonical MCP tool descriptor pin store with versioned Draft 2020-12 manifest/registry schemas, strict POSIX ownership/group/mode/ACL/symlink/parent-chain checks and a shared/exclusive coordination lock.
- Canonical domain-separated descriptor SHA-256 covering server identity, MCP 2026-07-28 and the complete tool definition (input/output schemas, annotations, icons, `_meta` and extension fields).
- `fvk tool-descriptor store-init|pin|review|revoke|list|verify` operator CLI; atomic pin/revoke registry replacement and sequence-validated review history.
- Strict MCP stdio flags `--tool-descriptor-store --require-tool-descriptors`: startup trust verification, live paginated `tools/list` refresh immediately before each allowed `tools/call`, fail-closed drift/revocation block, and client-facing catalogue filtering to active matching pins.
- v1.15 action intent/outcome receipts now bind the active descriptor digest when v1.16 descriptor enforcement is enabled. Historical receipts with a null descriptor digest remain compatible and are never backfilled.
- Adversarial unit, schema, live-upstream integration, list-filter, drift-block, revocation, tamper and receipt-binding regression tests.

### Security and compatibility notes

- Tool annotations are fingerprinted but remain untrusted hints; they do not grant capabilities or supersede policy. Pinning confirms a descriptor returned at refresh time, not the upstream binary or actual implementation. A malicious server can lie about its descriptor, and a server can change behavior after refresh; capability limits, operator approval and response inspection remain independent controls.
- Descriptor changes block calls until an operator reviews the captured descriptor and explicitly re-pins or revokes it. The operator store is protected from gateway/agent writes but remains in the operator/root/host trust domain; it is not remote WORM or public-key non-repudiation.
- Python >=3.9, zero runtime dependencies. Version 1.16.0 is an internal milestone and is not individually tagged or published.

## [1.15.0] — 2026-12-29

### Added

- Separate versioned `fvk.action-receipt.v1` intent/outcome records and `fvk.action-checkpoint.v1` checkpoints; legacy Agent Guard and MCP policy event schemas remain unchanged.
- Operator-owned `fvk.action-ledger-socket.v1` service over a peer-credential-authenticated Unix socket. The gateway receives no receipt HMAC key and cannot write receipt/checkpoint files; the sink authenticates the gateway UID but trusts the gateway process to submit truthful events. Store, manifest, key, immutable records and checkpoints use strict POSIX owner/group/mode/ACL/symlink and protected-parent checks.
- Receipt metadata binds trusted policy SHA-256, leaf capability lease ID/digest/expiry, every delegation parent lease ID/digest, approval provider/request/approver provenance, principal/task/session/server, policy reason and matched-rule HMAC. Request and response content, targets and matched rules are retained only as purpose-separated keyed HMAC digests; raw prompts, arguments, credentials and results are not persisted.
- Two-phase enforcement for strict MCP stdio `tools/call`, `resources/read` and `prompts/get`: intent+checkpoint before upstream forwarding; inspected outcome+checkpoint before downstream response release. Intent persistence failure prevents forwarding. Outcome persistence failure withholds the upstream result and leaves an explicitly unresolved action.
- `fvk action-ledger store-init|serve|verify|reconcile` commands, exclusive operator-service lock, idempotent ACK retry, bounded recovery of missing checkpoint suffixes after a crash, chain verification, unresolved-intent reporting and TTY-only operator reconciliation with full action-ID confirmation.
- Three Draft 2020-12 schemas for the action-ledger store manifest, action receipt and checkpoint, with positive/negative, tamper, replay, identity, socket lifecycle and end-to-end failure tests.

### Security and compatibility notes

- The local checkpoint directory is separately permissioned from gateway/agent identities but shares the same operator-owned store and key; it is not remote WORM storage and does not withstand operator/root/host compromise. Deployments requiring protection from that threat must export verified checkpoints to independently administered off-host append-only storage. HMAC is not public non-repudiation.
- Reconciliation records an operator assertion, not proof of rollback or non-execution. `unknown` is the correct choice when upstream state cannot be established. No automatic archival/deletion is performed; the store refuses writes at 100,000 receipts.
- Descriptor digest is currently null until v1.16 canonical tool integrity; Streamable HTTP remains later work. The action ledger requires strict capability-enabled MCP stdio and an operator-owned sink.
- Python >=3.9, zero runtime dependencies. Version 1.15.0 is an internal milestone and is not individually tagged or published.

## [1.14.0] — 2026-12-29

### Added

- Independent invocation-bound operator approval for capability leases marked `approval = "required"`, through an `ApprovalProvider` interface and the strict POSIX `FileApprovalProvider` used by the MCP stdio gateway.
- Separate operator-owned approval store bound to the trusted policy digest, capability-store manifest digest, gateway UID and one persistent gateway runtime-state path and device/inode identity. The store uses a sticky gateway-writable request inbox, operator-only decision writes, strict POSIX ownership/group/mode/ACL/symlink checks and immutable request/decision records.
- Operator CLI commands `fvk approval store-init|list|approve|deny|prune`. Approve/deny requires an interactive operator TTY and explicit typing of the complete invocation SHA-256; no `--yes` flag or agent-facing approval endpoint exists.
- Invocation challenges bind the lease ID/digest, policy digest, principal, all four OS identities, task/session/server, `mcp-stdio` transport, the `fvk.file-approval-store.v1` provider identity, exact MCP method/target/scalar arguments, lease expiry and a digest of the semantic MCP request context (excluding only the progress-correlation token). Three Draft 2020-12 schemas define the store, request and decision records.
- Bounded approval wait (`--approval-timeout`, 1–600 seconds; default 120), immutable decisions tied to exact request bytes, nonce, invocation digest and operator UID, and a durable one-use consumption marker in gateway-private runtime state.
- Two-phase authorization: the gateway releases the capability-registry shared lock while waiting for the operator, reacquires it after approval, revalidates the full policy/lease ancestry/revocation/time/action boundary, and only then consumes the grant and reserves budgets before holding the lock through upstream forwarding.
- Operator-facing argument redaction for common credential fields, bearer tokens and credential-bearing URLs.

### Security and compatibility notes

- Agent-originated `inputResponses`, Elicitation responses, chat text and `requestState` are never approval signals. `inputResponses`, `requestState` and other semantic MCP parameters are bound through a context digest but their raw values are not printed in the operator summary; the summary shows their parameter keys and digest. Operators must decline when that hidden context prevents an adequately informed decision.
- Denial, timeout, malformed/mismatched/replayed/expired approval and lease revocation during the human wait fail closed without reserving use/rate budgets. A successful approval is one-use and is not reusable for a retry or a changed invocation.
- Strict approval requires distinct operator, gateway, agent and upstream-server UIDs and a protected operator-controlled process/TTY boundary. The TTY is the operator's separate CLI terminal, not the agent's MCP stdio. Unsupported platforms fail closed.
- The approval store and runtime one-use markers are local POSIX trust records, not public-key signatures or the future independently checkpointed action-receipt ledger. v1.14 approval is limited to MCP stdio and the file-backed operator provider. Keep gateway runtime state persistent; one marker is retained per successful approval.
- Python >=3.9, zero runtime dependencies. Version 1.14.0 is an internal milestone and is not individually tagged or published.

## [1.13.0] — 2026-12-29

### Added

- Operator-issued task-scoped MCP capability leases bound to principal, agent UID, upstream server UID/identity, task, session, v1.12 trusted policy digest, exact method/target actions, issue/not-before/expiry, use/rate budgets and approval requirement.
- Separate operator-owned capability registry and immutable lease records with SHA-256 digest index, bounded versioned JSON schemas, OS UID/GID/mode/ACL/symlink checks and parent-chain validation; the gateway group receives read-only access to the coordination lock (0640). Operator-only store initialization, issue, attenuation and revocation CLI: `fvk capability store-init|issue|attenuate|verify|revoke`.
- Bounded scalar argument constraints (`equals`, `one_of`, `string_prefix`, `path_prefix`, `int_range`, `number_range`, `max_length`), exact MCP action grants, expiry and rate/use budgets enforced before forwarding.
- Atomic gateway-owned mode-0700 runtime budget state with cross-process file locking, fsync, parent/child budget reservation and wall-clock rollback fail-closed behavior.
- Shared gateway / exclusive operator registry coordination lock: revocation serializes with the pre-forward authorization boundary, while already forwarded requests cannot be recalled.
- Attenuation-only child leases: exact identity/task/server/policy bindings remain unchanged; expiry, actions, argument scope and budgets can only narrow; parent revocation invalidates descendants.
- Strict MCP stdio enforcement for `tools/call`, `resources/read` and `prompts/get`, with denied actions returned locally and recorded as `capability_lease_deny`; denied calls do not consume lease budgets.

### Security and compatibility notes

- Four OS identities are distinct: operator owns policy/lease stores, gateway owns runtime state, agent is the downstream client and MCP server is a separate upstream process. Agent/server accounts must resolve locally and must not belong to operator store groups. `--agent-uid` and `--server-uid` are protected supervisor assertions, not authentication provided by stdio.
- `run_stdio_proxy` does not itself switch the upstream child UID. The protected launcher must use a privilege-dropping wrapper (such as a narrowly scoped `sudo -n -u fvk-mcp`) so the upstream does not inherit the gateway identity and cannot access runtime counters. Do not use strict mode without this process boundary.
- The operator registry is protected by OS ownership and permissions, not public-key signatures. Runtime use counters are mutable gateway state and reset if deleted; keep the directory persistent. A compromised gateway/root is outside this local boundary.
- `approval = "required"` is retained as an attenuation-only restriction, but v1.13 has no approval provider; those invocations fail closed until v1.14. Windows and unsupported POSIX platforms fail closed.
- Python >=3.9, zero runtime dependencies. Version 1.13.0 is an internal milestone and is not individually tagged or published.

## [1.12.0] — 2026-12-29

### Added

- Operator-controlled immutable policy bundles through `fvk policy trust install` and `fvk policy trust verify`, with a strict versioned manifest, bounded policy input and SHA-256 content digest.
- Independently pinned strict MCP stdio startup via `--trusted-policy-store`, `--trusted-policy-sha256` and `--require-trusted-policy`; startup validates the complete trust boundary before spawning the upstream process.
- Read-only store installation (setgid directory `2550`, policy/manifest `0440`, shared operator GID), no-symlink path traversal checks, same-owner/group consistency, separate operator/runtime identity checks, non-root runtime requirement, protected ancestor checks and Linux/macOS extended-ACL detection. Unsupported platforms and unverifiable ACL metadata fail closed.
- Strict bundles require explicit agent-guard mode/profile selection and explicit agent/tool/resource/prompt allow-lists, preventing legacy wildcard defaults from being inherited silently. Explicit wildcard entries remain an operator-selected v1 behavior.
- Trust-store install accepts the full project root and refuses stores inside it; strict CLI verification requires the project root instead of silently omitting the workspace-boundary check.
- A packaged `fvk.policy-trust-manifest.v1` JSON Schema and adversarial tests for digest/manifest tampering, writable paths, symlinks, in-workspace stores, identity separation and strict startup refusal.

### Security and compatibility notes

- Strict trusted-policy mode loads the entire `.fvk.toml` policy from the external bundle, including the archive setting used during MCP policy-ledger rotation. It does not consult the agent-writable workspace config for authorization or that rotation setting.
- The installer creates a new immutable store and refuses to overwrite an existing one. Policy updates use a new store path and a new independently provisioned SHA-256 pin.
- The manifest is not a signature. Strict mode trusts the digest only because the operator supplies it independently through a protected launcher. HMAC/public-signature/non-repudiation claims are not made.
- Strict mode requires Linux or macOS with no extended ACL on the store/ancestor paths, a read-only bundle owned by an identity different from the non-root agent runtime, and a protected parent chain outside the project root. Windows is explicitly unsupported until native ACL verification is implemented. Legacy workspace policy mode remains available for compatibility but is not strict mode.
- Python >=3.9, zero runtime dependencies. Version 1.12.0 is an internal milestone and is not individually tagged or published.

## [1.11.0] — 2026-12-29

### Added

- Operator commands `fvk policy validate`, `fvk policy test` and `fvk policy explain`, all backed by the shared `ProfilePolicyEngine` and the existing `.fvk.toml` source of truth.
- Versioned JSON Schema contracts for the normalized v1 profile projection (`fvk.agent-guard.profiles.v1`) and bounded test suites (`fvk.policy-tests.v1`).
- Deterministic JSON validation, policy-test, explanation and error reports suitable for CI; normalized policy output can be validated against the shipped profile schema.
- Declarative fixtures for agent, tool, resource and prompt decisions, including exact expected decision, reason code and matched pattern. Test targets are never executed or sent to MCP servers, and raw target identifiers are omitted from test reports.
- Policy-as-Code operator guide and runnable sample project/test suite.

### Security and compatibility notes

- `.fvk.toml` remains the only active runtime policy source. The versioned profile schema describes its normalized projection; this milestone does not introduce a competing runtime policy format.
- Test suites reject unknown fields, duplicate JSON keys/IDs, unsupported schema versions, non-finite numbers, invalid reason/decision combinations, unknown profiles, symlink files, files over 1 MiB and suites over 1,000 cases.
- v1 case-sensitive glob matching, deny precedence, empty-allowlist denial, MCP wire behavior and persisted audit schemas are unchanged. `agent_id` remains a v1 profile-selection label, not a trusted identity assertion.
- Python >=3.9, zero runtime dependencies. Version 1.11.0 is an internal milestone and is not individually tagged or published.

## [1.10.0] — 2026-12-29

### Added

- A pure, transport-neutral `ProfilePolicyEngine` API for evaluating the existing agent identity and MCP tool/resource/prompt profile rules. Decisions include the allow/deny state, the established reason code and the first matched pattern for safe, deterministic explanation.
- Focused unit coverage for case-sensitive glob matching, deny precedence, empty allowlists, profile-agent matching, immutable rule snapshots, invalid inputs and stable decision reasons.
- Policy Engine Core documentation describing the separation between policy decisions and transport/audit responsibilities.

### Changed

- The MCP stdio proxy now delegates tool, resource, prompt, catalogue and embedded-resource target decisions to the shared policy engine instead of maintaining duplicate inline glob matchers.
- Profile-agent selection uses the same engine before an upstream process is launched.

### Security and compatibility notes

- This is an extraction of v1 profile semantics, not the v2 capability engine. Case-sensitive `fnmatchcase` behavior, deny-overrides-allow, empty-allowlist denial, legacy `profile_allow` / `profile_denylist` / `profile_not_allowlisted` reason codes, and existing profile configuration remain unchanged.
- The engine performs no configuration I/O, MCP parsing, payload scanning, audit writes or network operations. Detailed `.fvk.toml` syntax validation remains in `fvk.config`; transport validation and fail-closed ledger writes remain in their existing layers.
- Python >=3.9, zero runtime dependencies, existing MCP wire behavior and persisted audit schemas are preserved. Version 1.10.0 is an internal milestone and is not individually tagged or published.

## [1.9.0] — 2026-12-29

### Added

- MCP 2026-07-28 request-lifecycle handling: client `notifications/cancelled` is correlated to active request IDs, safely forwards optional cancellation reasons, and suppresses late server progress/results after cancellation.
- Configurable MCP idle and hard request deadlines (`--request-timeout`, default 300 seconds; `--max-request-timeout`, default 1,800 seconds). Accepted progress resets the idle deadline, while the hard deadline remains absolute; timeouts send upstream cancellation and return a local protocol error. Modern server cancellation is accepted only for active `subscriptions/listen` streams; legacy server-originated cancellation remains transparent.
- Modern progress-token validation and correlation: progress tokens must be string/integer and unique while active; notifications must reference active requests and contain finite, non-negative, strictly increasing progress values. Tokens are opaque: only a one-way digest is retained in memory and raw values are excluded from content inspection and ledgers. Human-readable progress messages are inspected by Agent Guard before release.
- Per-token progress rate limiting (10 forwarded notifications/second), bounded cancelled-request tombstones, and explicit exemption for long-lived `subscriptions/listen` streams.
- Legacy 2025-11-25 progress remains transparent in both directions, and unknown cancellation notifications continue to be forwarded for compatibility with legacy server-originated requests.
- End-to-end fake-server regression tests for cancellation, secret-safe cancellation reasons, late message suppression, idle/hard deadlines, progress reset/correlation/rate limiting, and long-lived subscriptions.

### Security and compatibility notes

- Cancellation is cooperative: FVK suppresses data arriving after cancellation/timeout but cannot undo side effects already performed by an upstream server. A timed-out `tools/call` returns a local ToolResult error; other requests return a JSON-RPC timeout error.
- `subscriptions/listen` is a persistent stream and is not subject to ordinary request deadlines. Modern progress is direction-checked, correlated, inspected and rate-limited; legacy progress forwarding remains unchanged. Cancelled-ID tombstones are retained for 30 seconds; unknown late responses are suppressed.
- Python >=3.9, zero runtime dependencies, legacy MCP `2025-11-25` handshake/result compatibility and the existing detector policy are preserved. Version 1.9.0 is an intermediate milestone and is not individually tagged or published.

## [1.8.0] — 2026-12-28

### Added

- MCP 2026-07-28 per-request metadata handling uses the standard `params._meta` location, including the startup `server/discover` capability probe; modern notifications use their separate optional `NotificationMetaObject` rather than request metadata.
- Multi-round-trip request/response support for `prompts/get`, `resources/read` and `tools/call`, including structural validation of `InputRequiredResult`, supported `inputRequests` and capability-gated elicitation, sampling and roots requests. Elicitation messages, sampling system prompts, sampling content blocks and elicitation response content values are scanned as well.
- Complete scanning of all string values in `inputResponses` at the corresponding request boundary for all three MRTR-capable methods, including form values and roots URIs; malformed response maps fail closed before upstream forwarding. Only the top-level transport `requestState` is opaque; nested user data with the same property name is scanned.
- Opaque `requestState` handling: its string type is checked, but its contents are neither inspected nor modified; it is forwarded unchanged on retries and preserved unchanged in `InputRequiredResult` responses. Standalone server-initiated JSON-RPC requests are suppressed for modern peers; legacy forwarding remains for compatibility.
- Regression coverage for metadata placement, discovery metadata, request/response state opacity, input-response secret blocking, capability mismatches and legacy compatibility.

### Security and compatibility notes

- Legacy MCP `2025-11-25` initialize sessions retain their legacy message and result shapes. MRTR-only parameters/results are rejected for legacy peers rather than being silently reinterpreted. Modern `CallToolResult.isError` remains optional as defined by the schema.
- `InputRequiredResult` is accepted only for `prompts/get`, `resources/read` and `tools/call`. `inputRequests` are restricted to `elicitation/create`, `sampling/createMessage` and `roots/list`, and require the matching capability in that request's `params._meta`.
- `requestState` is server-owned opaque state, not content for secret detection. It is structurally checked as a string and passed through byte-for-byte at the JSON value level; it is intentionally excluded from Agent Guard payload inspection.
- Python >=3.9, zero runtime dependencies, existing detector behavior and all platform/test gates are preserved. Version 1.8.0 remains an intermediate milestone and is not individually tagged or published.

## [1.7.0] — 2026-12-28

### Added

- MCP policy profile allow/deny globs for resource URIs and prompt names, with deny precedence and compatibility defaults that preserve access for existing v1.5/v1.6 profiles.
- `mcp_request` and `mcp_response` Agent Guard stages, including per-profile `mcp_request_mode` and `mcp_response_mode` overrides. The existing Agent Guard event fields remain unchanged; the stage enum is extended additively.
- Inspection of `resources/read` and `prompts/get` parameters before forwarding, plus recursive scanning of resource/prompt responses, embedded resources and nested `InputRequiredResult` content.
- Content inspection of tool/resource/template/prompt catalogues and completion results; tool/resource/prompt catalogue entries denied by the selected profile are filtered before release.
- Scanning and suppression of unsafe upstream `notifications/message` logging notifications.
- Modern/legacy content-result shape validation, request/response audit-failure logging, multi-block secret detection, embedded-resource URI enforcement and installed-wheel MCP resource/prompt smoke coverage.

### Security and compatibility notes

- Raw resource URIs, prompt names, prompt arguments and response payloads are never stored in the MCP policy ledger. Resource/prompt target identifiers are hashed before the existing policy-ledger HMAC is applied.
- Existing profiles that omit resource/prompt keys default to allow-all; operators can opt into restrictions with `allow_resources`, `deny_resources`, `allow_prompts` and `deny_prompts`. An empty allow list denies every corresponding target.
- `mcp_request_mode` and `mcp_response_mode` default to the profile/global mode. `warn` and `audit` are explicit inspection downgrades; resource/prompt profile allow/deny decisions remain enforced.
- v1.6 policy archive/checkpoint lifecycle and `fvk.agent-mcp-policy.event.v1` record shape remain compatible. Python >=3.9 and zero runtime dependencies are preserved. Version 1.7.0 remains an intermediate milestone and is not individually tagged or published.

## [1.6.0] — 2026-12-28

### Added

- Signed MCP policy segment anchors, external checkpoints and write-ahead rotation transactions; the v1.5 `fvk.agent-mcp-policy.event.v1` event schema remains unchanged.
- Verified MCP policy archive/rotation with a retained recovery copy and crash recovery that completes a valid external archive pair or restores the authenticated active source; unexpected states fail closed.
- Optional automatic policy-ledger archival via an operator-provisioned absolute `agent_guard.policy_archive_dir`; no archive is automatically deleted, and unavailable/unsafe storage blocks the pending tool call.
- Public Python APIs and CLI commands for MCP policy checkpoint, archive, checkpoint verification and complete chronological archive-chain verification.
- Policy export now writes a signed companion checkpoint, and reports distinguish active-segment counts from the global total.
- JSON Schemas for MCP policy anchors, checkpoints and rotation transactions, plus legacy v1.5 zero-anchor compatibility and concurrent append/recovery tests.

### Security and compatibility notes

- A legacy v1.5 policy ledger is read and appended as the original zero-based HMAC chain; no event records are rewritten. The first v1.6 rotation establishes a signed segment anchor. Earlier v1.5 manual resets remain separate chains.
- Each active/archive segment is capped at 16 MiB. Automatic rotation requires an existing absolute external archive directory; without it the policy append continues to fail closed. FVK never prunes retained archives.
- Archive sets must be retained in chronological order with their matching checkpoints and key backup. A local HMAC is not remote immutability, and the verifier cannot discover an archive omitted by the operator.
- Runtime dependencies remain empty, Python >=3.9, and v1.6.0 is an internal milestone with no individual tag or publication.

## [1.5.0] — 2026-12-28

### Added

- Zero-dependency MCP stdio proxy (`fvk mcp-proxy`) that launches upstream servers with an explicit argv and `shell=False`, preserves newline-delimited JSON-RPC, keeps stdout protocol-only, and guards `tools/call` arguments/results before crossing the boundary.
- Backward-compatible legacy/current ToolResult error handling, strict UTF-8/JSONL framing, duplicate-key and non-finite value rejection, bounded message/stderr handling, child shutdown and transparent forwarding of other JSON-RPC methods.
- Strict `.fvk.toml` Agent Guard policy profiles with agent matchers, tool allow/deny globs, deny precedence, stage-specific block/warn/audit modes and profile-specific payload ceilings that cannot exceed the global limit.
- Separate HMAC-chained `fvk.agent-mcp-policy.event.v1` decision ledger. It records only safe agent/session/profile labels, fixed decisions/reasons and a keyed tool-name digest; it never stores tool names, arguments, results or raw payloads.
- Payload-free `fvk agent-guard report` and verified JSONL `export` commands, plus a published JSON Schema for the MCP policy event.
- End-to-end fake-server tests for allow/block behavior, profile rules, MCP protocol compatibility, result/stderr redaction, policy decisions, invalid framing and export/report.

### Security and compatibility notes

- MCP policy modes `warn` and `audit` intentionally allow content findings to pass; use `block` for sensitive tool boundaries. Profile tool allow/deny is independent and remains enforced.
- The bridge only governs traffic routed through the configured stdio command. It is not a sandbox, tool authorization service, consent flow or mechanism to undo upstream side effects. Keep host-level permissions and isolation in place.
- StdIO server credentials are inherited from the normal process environment; FVK does not relay OAuth tokens. Child stderr is checked as one bounded payload before being forwarded, so it is delayed until upstream process exit.
- Runtime dependencies remain empty; minimum supported Python remains 3.9. Version 1.5.0 is an internal milestone and is not individually tagged or published.
- The active MCP policy ledger is capped at 16 MiB and has no built-in rotation command in this milestone. Operators must retain verified off-host exports; an administrator reset begins a separate HMAC segment rather than an automatically linked rotation. A local chain alone cannot prove that a valid tail or the whole file was not deleted.

## [1.4.0] — 2026-12-28

### Added

- Bounded synchronous and asynchronous generator protection in `AgentGuardAdapter`; complete UTF-8 text/byte streams are buffered and inspected before the first chunk is released, including detection across chunk boundaries.
- Fail-closed stream limits using `agent_guard.max_payload_bytes` and a 100,000-chunk ceiling; mixed chunk types, invalid UTF-8, unsupported objects and inspection/audit errors release no chunks.
- Signed external Agent Guard audit checkpoints that preserve event counts, segment boundaries and terminal HMACs without storing payload content; checkpoint verification detects valid-tail truncation below the saved checkpoint.
- Signed segment anchors and crash-recoverable audit archive/rotation; the existing `fvk.agent-guard.event.v1` JSONL event schema remains unchanged.
- CLI commands `fvk agent-guard checkpoint`, `archive` and `verify-checkpoint`, plus public Python APIs for checkpoint creation, verification and archive rotation.
- A reproducible synthetic append/verify benchmark at multiple ledger sizes and detailed streaming/audit-integrity documentation.

### Security and compatibility notes

- Stream handling is intentionally buffer-before-release, not low-latency token streaming. A complete stream must fit within configured byte and chunk limits; tool side effects that occurred while producing it cannot be rolled back.
- Checkpoints must be stored independently of `.fvk-cache`, ideally off-host or immutable. Checkpoints are authenticated by the local Agent Guard key; preserve the key securely with the archive set. Same-OS-user compromise can still expose or forge local state.
- Archive rotation verifies its archive/checkpoint pair and retains a private recovery copy until the next rotation. If an interrupted transaction cannot authenticate the external pair, it restores the prior active log from the recovery copy or fails closed.
- Runtime dependencies remain empty; minimum supported Python remains 3.9. Intermediate version 1.4.0 is not individually tagged or published under the major-checkpoint release policy.

## [1.3.0] — 2026-12-28

### Added

- Framework-neutral `AgentGuardAdapter` Python API for enforcing the four v1.2 trust-boundary stages without importing or depending on an agent framework.
- `guard_tool()` wrappers for synchronous and asynchronous Python functions; tool arguments are inspected before invocation and results before they are returned to the agent caller.
- `AgentGuardBlockedError` with stage and safe finding metadata only; blocked content is never included in exception text.
- Deterministic structured-payload flattening that preserves original string contents verbatim, retains object keys/list indexes as context, and rejects unsupported, circular, oversized or excessively nested payloads fail-closed.
- Adapter lifecycle guide, serialization contract, integration placement guidance and sync/async usage examples.

### Security and compatibility notes

- The adapter reuses the v1.2 scanner, policy and HMAC audit implementation; the `fvk.agent-guard.event.v1` schema is unchanged.
- Default block policy prevents a guarded tool from being invoked when its arguments contain findings, and prevents blocked results or secret-bearing tool exceptions from propagating to the caller. Safe tool exceptions are inspected and then re-raised unchanged. Blocked/error exceptions are raised outside the original exception handler so their `__context__` and `__cause__` do not retain the original sensitive exception object. Tool side effects that occur before a blocked result is produced cannot be rolled back by the adapter.
- Streaming generators, opaque SDK objects and non-JSON-compatible payloads are rejected by the wrapper. Convert framework objects explicitly to complete UTF-8/JSON-compatible content before inspection; never omit potentially sensitive fields.
- Runtime dependencies remain empty; minimum supported Python remains 3.9.

## [1.2.0] — 2026-12-28

### Fixed

- Retry transient Windows sharing violations while releasing Agent Guard lock-owner metadata during concurrent audit writes.

### Added

- Local AI-agent security gate with a versioned JSONL event schema for incoming context, tool arguments, tool results and command output.
- `scan_content()` to inspect UTF-8 strings entirely in memory without temporary files; Agent Guard ignores untrusted inline suppression directives.
- `fvk agent-guard inspect` with default block, optional warn/audit policy, strict payload-size limits and secret-safe JSON output.
- Local HMAC-SHA256 payload correlation and tamper-evident chained event records; `fvk agent-guard verify` validates event order, schema and authentication. The guard disables user-trained adaptive profiles and ignores untrusted inline suppression comments.
- Local 32-byte audit key under `.fvk-cache/`, restrictive POSIX permissions, cross-process file locking and no raw agent payload in the JSONL log.
- Agent Guard API, threat model, adapter examples and cross-platform tests.
- Release workflow now validates that the pushed tag matches package metadata and checks wheel contents before publishing.

### Validation

- CI tests macOS Intel (`x86_64`) and Apple Silicon (`arm64`) on Python 3.9 and 3.13 with explicit native-architecture assertions; both Apple Silicon Python suites run sequentially on one native M1 runner, requiring only one hosted ARM runner allocation per workflow run.

### Security notes

- Agent Guard is a local secret-leak gate, not a prompt-injection classifier, sandbox or comprehensive secret detector.
- The audit HMAC key is local to the OS user; an attacker with equivalent user privileges may bypass or forge the local guard. OS isolation remains necessary for hostile agents.
- Payload content is not persisted, but in-memory strings cannot be guaranteed to be securely erased by Python.

## [1.1.0] — 2026-12-28

### Added

- Explainable finding records with stable short IDs, secret-safe detector evidence, statistical metrics and remediation guidance.
- `fvk explain <finding-id>` for detailed detection rationale without exposing candidate values.
- `fvk explain --why-not <file>` for scan coverage, binary/size/encoding exclusions, inline-ignore, baseline and policy suppression explanations.
- Owner-attributed, reasoned and expiring `[[suppressions]]` policy entries in `.fvk.toml`.
- `fvk policy audit` to report active, expiring, expired and stale policy exceptions; expired exceptions no longer suppress findings.
- Python 3.9–3.10 fallback parser support for the documented suppression array-table syntax.

### Changed

- Human-readable finding output includes a short finding ID, and SARIF reports the current package version.
- FVK-generated pre-commit configuration pins the current release version.
- Runtime dependencies remain empty; the new governance and explanation modules use only the Python standard library.

### Security notes

- Finding evidence does not include candidate payloads. Full SHA-256 fingerprints remain security metadata and can be subject to offline guessing when derived from weak values.
- `explain --why-not` reports detector coverage and exclusions; a clean scan is not proof that a file is secret-free.
- Policy suppressions expire inclusively on their configured date; they stop suppressing findings on the following day. Baselines are independent and can still suppress fingerprints separately.

## [1.0.0] — 2026-12-28

### Added

- Deterministic pre-filtering for UUIDv4 identifiers, Git/SHA digests, lockfile integrity metadata, and SVG path geometry.
- Provider-token prefix normalization before payload entropy and Markov bigram scoring.
- Length-normalized Shannon entropy and Python AST / assignment-context scoring.
- Dependency-free `.fvk.toml` configuration with native `tomllib` and a Python 3.9–3.10 fallback parser.
- `fvk init`, `fvk baseline`, inline `# fvk:ignore`, `--staged`, and `--diff` workflows.
- SHA-256-only, atomically written finding baselines.
- Bounded `ProcessPoolExecutor` scanning and binary / oversized file filtering.
- Stable CLI exit codes, JSON output, redacted SARIF 2.1.0, and a composite GitHub Action.
- Reproducible synthetic Precision / Recall / latency benchmark reports.
- Python 3.9, 3.11, and 3.13 local validation, multi-platform CI matrix, and release build workflow.

### Changed

- Package version is now `1.0.0`; runtime dependencies remain empty.
- Python 3.9+ compatibility is explicitly tested.
- SARIF uses repository-relative paths and does not include matched secret values.
- Repository-tracked Python bytecode artifacts are removed.

### Security and compatibility notes

- Baselines contain hashes only, but SHA-256 is not encryption and weak values may be guessable offline.
- Synthetic benchmark results are not a production-corpus accuracy guarantee.
- The Python 3.9–3.10 TOML fallback supports the documented FVK configuration subset, not the full TOML specification.
- The `v1.0.0` tag was published to PyPI after all release validation jobs passed; see the GitHub v1.0.0 release page.
