# Operator Action Receipt Ledger (v1.15)

The v1.15 receipt ledger adds a separate, versioned audit contract for strict MCP stdio capability deployments. It does not rewrite the historical Agent Guard or MCP policy-decision event formats.

## Security model and boundaries

The gateway sends receipt requests to an operator-owned local Unix-socket service. The operator service checks the kernel-authenticated peer UID, holds the HMAC key, serializes writes, persists an immutable receipt and a matching checkpoint, fsyncs both files and their containing directories, and only then acknowledges the gateway. The gateway never receives the receipt key and never opens the receipt or checkpoint directories.

The store contains three operator-only components:

- `records/`: immutable mode-0400 intent/outcome receipts forming a keyed HMAC chain;
- `checkpoints/`: one immutable mode-0400 checkpoint per receipt, binding an incremental SHA-256 hash chain over the exact serialized receipt bytes and the previous checkpoint;
- `receipt.key` and `manifest.json`: operator-only mode-0400 key and trust/identity manifest.

The store root and its two subdirectories are mode 0700. Provision the store outside the agent project, trusted policy store and capability registry. Its existing parent must be an operator-owned, setgid directory with the trusted operator group and no extended ACLs. The agent and upstream MCP server accounts must not belong to that group; only the gateway account may be a member. Operator, gateway, agent and server UIDs must be four distinct local identities. The supported strict filesystem model is Linux/macOS POSIX with peer-credential support; unsupported platforms fail closed.

The checkpoint directory is separately permissioned from the gateway and agent and is written only by the operator service. The service validates the full history once at startup and maintains an in-memory append index; each append advances the prefix hash and writes one receipt plus one checkpoint. A changed record/checkpoint directory snapshot or an interrupted write causes a full verification/recovery scan before further appends. Offline verification always scans the complete history. It is not a remote WORM service: receipts and checkpoints share the same operator-owned store and key. This detects post-commit alteration, missing records/checkpoints and chain discontinuity. The sink authenticates the gateway UID and records events submitted by that gateway; it trusts the gateway process to report truthful invocations and outcomes. A compromised gateway can fabricate submissions even though it cannot edit the resulting files. The store does not defend against compromise of the operator account, root, the host or both the store and key. For stronger retention assurance, preserve verified checkpoints and the receipt store in an independently administered/off-host append-only system. HMAC does not provide public non-repudiation.

Raw MCP arguments, prompts, tool results, resource contents, credentials and bearer tokens are not stored. The service receives the bounded request/response transiently and records only purpose-separated keyed HMAC digests, safe identifiers and authorization metadata. Target names and matched policy rules are keyed too. Digests and opaque identifiers remain security metadata and should be access-controlled. v1.15 records the descriptor digest field as `null`. When v1.16 canonical tool descriptor enforcement is enabled, new v1.16 receipts contain the exact active descriptor digest; historic null values remain valid and are never reconstructed.

## Provisioning

Run the following as the trusted policy operator. Replace the illustrative paths and UIDs with the actual accounts established by the supervisor. The gateway needs membership in the trusted operator group; the agent and upstream server must not have it.

```bash
# The parent already exists, is owned by the operator, and has setgid + operator-group.
install -d -o fvk-policy -g fvk-policy -m 2750 /var/lib/fvk/action-ledger

fvk action-ledger store-init \
  --store /var/lib/fvk/action-ledger/workspace-files \
  --root /srv/agent-project \
  --trusted-policy-store /etc/fvk/policies/workspace-files \
  --trusted-policy-sha256 <64-lowercase-hex-policy-digest> \
  --capability-store /etc/fvk/capabilities/workspace-files \
  --gateway-uid 2100 \
  --agent-uid 2101 \
  --server-uid 2102 \
  --json
```

Store initialization refuses existing paths, symlink/ACL or unsafe parent paths, mismatched trusted policy/capability ownership, a capability manifest bound to another policy, invalid account-group membership or overlapping trust stores. It does not make the gateway a writer to the receipt directory. As with other immutable-store provisioning, a failure after directory creation can leave a partial store for operator inspection; do not reuse it, and remove it only after confirming that it is the incomplete path created by that failed initialization.

The operator-owned socket parent is separate from the private receipt store. Create it with mode 02750 and operator ownership/group, with no ACLs; its ancestors must remain protected from agent/server identities. Keep the socket path short enough for the platform Unix-domain socket limit.

```bash
install -d -o fvk-policy -g fvk-policy -m 2750 /run/fvk/action-ledger
fvk action-ledger serve \
  --store /var/lib/fvk/action-ledger/workspace-files \
  --root /srv/agent-project \
  --socket /run/fvk/action-ledger/workspace-files.sock
```

Run this service under the operator UID, supervised independently of the gateway. One process may own a socket at a time; an exclusive service lock prevents a second daemon from replacing a live endpoint. After a crash, startup checks whether a same-owner socket is stale before removing it, validates the receipt chain, and repairs only a missing suffix of checkpoints whose corresponding receipts remain valid. It does not synthesize missing receipts or guess whether an upstream action happened.

## Gateway configuration

For deployments that enable this audit layer, add `--action-ledger-socket` to the strict MCP stdio gateway invocation. Receipt capture is opt-in in v1.15: without this flag, the existing capability-lease flow remains compatible and no action-receipt records are emitted. When configured, the option requires capability-lease mode and a trusted policy. The gateway performs a peer-credential and trust-binding handshake at startup; an unavailable or mismatched service prevents startup.

```bash
fvk mcp-proxy \
  --root /srv/agent-project \
  --agent codex --session task-123 \
  --trusted-policy-store /etc/fvk/policies/workspace-files \
  --trusted-policy-sha256 <64-lowercase-hex-policy-digest> \
  --require-trusted-policy \
  --capability-store /etc/fvk/capabilities/workspace-files \
  --capability-lease <opaque-lease-id> \
  --capability-state-dir /var/lib/fvk/gateway-state/task-123 \
  --task review-task --server-id workspace-files \
  --agent-uid 2101 --server-uid 2102 \
  --action-ledger-socket /run/fvk/action-ledger/workspace-files.sock \
  -- sudo -n -u fvk-mcp -- python -m example_mcp_server
```

For `tools/call`, `resources/read` and `prompts/get`, the gateway commits an intent and checkpoint before writing to upstream stdin. Capability authorization reserves/consumes its lease budget before this receipt step; when the sink is unavailable, the request is not forwarded, but the conservative budget reservation is not refunded. This avoids turning a logging outage into an opportunity to replay or exceed a lease budget. If the receipt commit fails, the gateway releases the registry lock and returns a local error without forwarding. Once an upstream response arrives, the gateway inspects it, commits an outcome and checkpoint, and only then releases the response downstream. A failed outcome commit suppresses the upstream result and returns a safe audit error that explicitly says the action may already have executed. It does not claim rollback.

The outcome distinguishes completed results, upstream RPC/tool errors and response suppression. If a response arrives after cancellation or timeout, it is still recorded as a late outcome when possible; if persistence fails, the intent remains unresolved. A gateway crash or loss of the upstream response can likewise leave an unresolved intent. This is the honest representation of an unknown external side effect.

## Verification and recovery

Run verification as the operator who owns the store:

```bash
fvk action-ledger verify \
  --store /var/lib/fvk/action-ledger/workspace-files \
  --root /srv/agent-project \
  --json
```

The command verifies store/trust bindings, exact receipt schemas and field sets, sequence continuity, receipt HMAC chain, each checkpoint HMAC and incremental receipt-prefix hash chain, action intent/outcome pairing and identity bindings. Exit `0` means valid with no unresolved intents; exit `1` means the history is structurally valid but one or more actions remain unresolved; exit `2` means verification failed. Missing or corrupt checkpoints are a verification failure until the operator service can perform bounded startup recovery from a valid receipt tail. Do not manually edit or replace records, checkpoints or the HMAC key.

An unresolved intent is not proof of failure or success. Inspect upstream application logs and state, correlate the action ID and task/session metadata, and decide what can be established. Then run the TTY-only reconciliation command; it prompts for the complete action ID, so the confirmation is not placed in process arguments or shell history:

```bash
fvk action-ledger reconcile \
  --store /var/lib/fvk/action-ledger/workspace-files \
  --root /srv/agent-project \
  --action-id <32-lowercase-hex-action-id> \
  --outcome unknown
```

`completed`, `not-executed` and `unknown` are explicit operator assertions. The resulting receipt records that it was reconciled by an operator and does not prove a remote side effect was reversed. Use `unknown` when evidence cannot establish the outcome; never choose `not-executed` merely because no response was received.

## Retention and limitations

Retain the manifest, key, all receipts and their checkpoints together. Back them up under operator-controlled access; do not copy the key into the agent/gateway domain. There is no automatic archive deletion/rotation in this milestone; the store is bounded at 100,000 receipts and refuses further writes at that limit. Plan an operator-controlled archival/migration before approaching it. A missing key makes the HMAC chain unverifiable; do not generate a replacement key and treat it as the original.

v1.15 applies to strict capability-enabled MCP stdio requests. It does not itself enforce canonical tool descriptor pins (added by v1.16), does not implement Streamable HTTP, does not stop upstream side effects after the pipe write, and does not provide remote WORM/non-repudiation. Root/operator/host compromise and a bypass path that launches the MCP server outside the gateway remain outside the protection boundary. See [the v2 gateway RFC](rfcs/0001-agent-security-gateway-v2.md) and [the v2 roadmap](roadmap-v2.md) for subsequent descriptor and transport work.
