# MCP Tool Descriptor Integrity (v1.16)

## Purpose and enforcement boundary

A capability lease grants a named MCP action; by itself it does not prove that the upstream server still advertises the same tool definition that an operator reviewed. v1.16 adds a separate operator-owned descriptor pin. In strict stdio mode, the gateway requires the active pin store and, before each `tools/call`, fetches the current upstream `tools/list` catalogue (including pagination), inspects it, and compares the requested tool descriptor with the active pin. A missing, revoked, malformed or changed descriptor blocks the call before capability authorization, budget reservation, action intent and upstream `tools/call`. The gateway also filters client-facing `tools/list` results to active matching pins.

The descriptor pin is an additional allow condition, not a replacement for Agent Guard, profile policy, trusted policy, capability leases or invocation-bound human approval. Tool annotations such as `readOnlyHint`, `destructiveHint` and `openWorldHint` are server-supplied hints. They are included in the fingerprint but never grant permission or override FVK policy.

## Canonical fingerprint

The SHA-256 digest uses a domain-separated canonical UTF-8 JSON object containing the configured `server_id`, MCP protocol version (`2026-07-28`) and the complete tool descriptor. Canonical serialization sorts object keys, removes insignificant separators, preserves array order and rejects non-finite numbers. The complete descriptor includes `name`, `title`, `description`, `inputSchema`, `outputSchema`, `annotations`, `icons`, `_meta` and every vendor/future extension field. A change to any field, extension, server binding or protocol version changes the digest. Descriptors are bounded to 1 MiB; catalogues to 10,000 tools and 100 pages, with 8 KiB maximum pagination cursors.

`inputSchema` must be a JSON object with `type: object`; a present `outputSchema` must also be an object. FVK pins the exact schema bytes/semantics represented by canonical JSON rather than attempting to execute or normalize arbitrary JSON Schema dialects. Existing MCP descriptor extension keys are preserved and fingerprinted.

## Operator-owned store

Create one store for one configured MCP server, outside the project, trusted policy store and capability store. Its manifest binds:

- operator UID/GID and the four-identity deployment tuple (operator, gateway, agent, upstream server);
- exact `server_id`;
- trusted policy SHA-256 and capability-store manifest SHA-256;
- the SHA-256 of the current canonical pins/history registry.

The directory is operator-owned setgid mode `02750`; manifest and pin registry are operator-owned mode `0440`; the coordination lock is mode `0640`. The gateway's operator-group membership is verified; the agent and upstream-server accounts must not belong to that group. ACLs, symlinks, owner/group/mode changes and unprotected parent chains fail closed. Gateway reads use a shared lock; pin/revoke mutations use an exclusive lock and atomic file replacement. A crash between registry and manifest replacement leaves a digest mismatch and fails closed rather than silently accepting a partial update.

Initialize with the trusted operator account (all IDs are OS UIDs):

```bash
fvk tool-descriptor store-init \
  --store /srv/fvk/operator/workspace-files/tool-descriptors \
  --root /workspace/project \
  --trusted-policy-store /srv/fvk/operator/trusted-policy \
  --trusted-policy-sha256 [trusted-policy-sha256] \
  --capability-store /srv/fvk/operator/capabilities \
  --gateway-uid [gateway-uid] \
  --agent-uid [agent-uid] \
  --server-uid [upstream-server-uid] \
  --server-id workspace-files
```

Capture a full descriptor object from a trusted upstream `tools/list` response into a bounded JSON file, inspect it as untrusted data, then pin it:

```bash
fvk tool-descriptor pin --store /srv/fvk/operator/workspace-files/tool-descriptors \
  --root /workspace/project --server-id workspace-files \
  --descriptor ./reviewed-read-file.json \
  --reason "Reviewed read_file input/output schema and behavior for release X"

fvk tool-descriptor review --store /srv/fvk/operator/workspace-files/tool-descriptors \
  --root /workspace/project --server-id workspace-files \
  --descriptor ./new-read-file.json

fvk tool-descriptor list --store /srv/fvk/operator/workspace-files/tool-descriptors \
  --root /workspace/project --server-id workspace-files
fvk tool-descriptor verify --store /srv/fvk/operator/workspace-files/tool-descriptors \
  --root /workspace/project --server-id workspace-files
```

`review` is read-only and returns both expected and observed fingerprints. When a change is understood and approved, use `pin` again with a new rationale; the previous fingerprint and reviewer event remain in history. An emergency revoke is immediate for subsequent gateway reads:

```bash
fvk tool-descriptor revoke --store /srv/fvk/operator/workspace-files/tool-descriptors \
  --root /workspace/project --server-id workspace-files \
  --tool-name read_file --reason "Emergency revocation pending incident review"
```

The history is sequence-checked and bound to the registry; the store's trust relies on OS ownership and permissions. It is not a remote WORM service and is not tamper-proof against the operator/root/host. The gateway re-reads the registry for each request so it does not rely on an agent-writable cache. Do not copy a descriptor from an untrusted catalogue into the pin store without independent operator review.

## Strict gateway configuration

Both flags are required together and only in strict capability mode. Descriptor enforcement requires an MCP 2026-07-28 per-request metadata client; legacy 2025-11-25 `initialize` clients are explicitly rejected while this control is enabled:

```bash
fvk mcp-proxy --root /workspace/project --agent codex --session review-session \
  --trusted-policy-store /srv/fvk/operator/trusted-policy \
  --trusted-policy-sha256 [trusted-policy-sha256] --require-trusted-policy \
  --capability-store /srv/fvk/operator/capabilities --capability-lease [opaque-lease-id] \
  --capability-state-dir /var/lib/fvk/gateway-state --task review-task \
  --server-id workspace-files --agent-uid [agent-uid] --server-uid [upstream-server-uid] \
  --tool-descriptor-store /srv/fvk/operator/workspace-files/tool-descriptors \
  --require-tool-descriptors --action-ledger-socket /run/fvk/action-ledger/workspace-files.sock \
  -- python -m workspace_mcp_server
```

The gateway verifies store bindings before spawning the upstream process. Every `tools/call` receives a fresh descriptor refresh from the same upstream stdio process immediately before capability reservation and forwarding. For `approval = "required"`, the refresh is deliberately repeated after the operator wait and full lease/revocation revalidation, immediately before budget reservation. The Streamable HTTP ingress also binds `Mcp-Param-*` validation to the descriptor digest it read at the HTTP boundary; the post-approval live refresh must still match that digest. A re-pin between HTTP header validation and invocation, or during an operator approval wait, therefore fails closed without consuming capability use/rate budget or creating an action intent. Catalogue pagination is bounded; malformed pagination, duplicate names, unsupported protocol versions, descriptor inspection failures and pin mismatches all fail closed. Client-facing `tools/list` is filtered to the currently pinned descriptor set. A changed descriptor produces a tool error and is not sent to upstream.

When the v1.15 Action Receipt Ledger is enabled, its intent receipt records this descriptor digest. The outcome receipt copies the same value. Historical v1.15 records remain valid with `descriptor_sha256: null`; verification does not reconstruct a descriptor which was never captured.

## Limits and threat model

A descriptor pin proves that the descriptor returned by the configured upstream at refresh time matches the operator-approved snapshot. It does **not** attest to the server binary, source code, runtime integrity or actual behavior. A malicious or compromised server can advertise a pinned descriptor and still perform a different operation. A server may also change behavior after `tools/list` and before `tools/call`; the gateway makes the refresh immediately before forwarding but MCP does not provide an atomic descriptor+call transaction. Capability constraints, operator approval, argument inspection and result inspection therefore remain mandatory independent layers.

The store protects descriptor policy from the gateway and agent filesystem identities, but it trusts the operator account and host kernel. It is local POSIX storage, not remote non-repudiation. v1.17 adds a separate stateless Streamable HTTP ingress; v1.18 adds listener TLS, downstream OAuth resource authentication and a separate audience-bound upstream credential provider. Remote HTTP exposure is permitted only with all three controls and explicit Host/Origin allowlists.
