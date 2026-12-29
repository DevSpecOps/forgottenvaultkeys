# FVK Policy v2 contract (architecture baseline)

- **Contract:** `fvk.policy.v2` source document and `fvk.compiled-policy.v2` compilation envelope.
- **Decision:** accepted architecture baseline on 2026-12-29; implementation and wire compatibility are not yet complete.
- **Schemas:** [source policy](schemas/fvk.policy.v2.schema.json), [compiled policy](schemas/fvk.compiled-policy.v2.schema.json), [digest-bound test suite](schemas/fvk.policy-tests.v2.schema.json), and [immutable trust-store manifest](schemas/fvk.policy-trust-manifest.v2.schema.json), all JSON Schema Draft 2020-12.
- **Related:** [RFC 0001](rfcs/0001-agent-security-gateway-v2.md), [ADR 0009](architecture/adr/0009-versioned-v2-policy-contract.md), [Pre-RC closure ADR](architecture/adr/0008-v2-pre-rc-security-closure.md).

## Separation of concerns

The policy is the operator's durable statement of maximum authority. A capability lease is a short-lived, task-specific grant issued from one matching policy rule. A lease is not a policy, and a policy is not proof of an agent identity. The runtime binds the policy's declared principal and upstream server to authenticated OS or HTTP identity evidence supplied by the trusted launcher/transport. URI identity is exact and case-sensitive as stored after schema/semantic validation; HTTPS audience values must be absolute ASCII HTTPS URIs with a host and without userinfo, query or fragment. The compiler does not silently rewrite URI identity values. The configured URI is passed to the OAuth/resource provider as that exact validated string.

The `fvk.policy.v2` source contains:

- an immutable `policy_id` and monotonically increasing operator-controlled `revision`;
- an explicit `defaults.effect = deny`;
- a closed principal registry, mapping a principal ID to either a POSIX UID or an exact OAuth issuer/subject/client-ID tuple;
- a closed server registry, mapping a server ID to either a POSIX UID (`stdio`) or an exact HTTPS resource audience (`streamable-http`);
- exact allow/deny rules that name principals, one server, and exact MCP method/target pairs;
- per-allow-rule lease ceilings for lifetime, uses, concurrency, rate and delegation, plus an explicit approval setting.

Unknown members, unknown schema versions, unknown methods/operators, duplicate IDs, unresolved principal/server references, duplicate action grants and non-normalized constraints are rejected by the semantic validator in addition to JSON Schema validation. The semantic validator also enforces that `required_keys` is a subset of `allowed_keys`, every constrained property key is allowed, rule principal/server references resolve, and all unordered arrays have no duplicate entries. URI checks validate the absolute HTTPS resource form (host required; no userinfo, query or fragment) without silently rewriting the exact configured audience string. There are no wildcard target patterns, glob expansion, executable hooks, embedded Python, shell interpolation or dynamic network lookups in v2 policy.

## Evaluation and lease issuance

1. Load a policy only from the operator-controlled trust root. Verify schema, ownership/permissions/ACL evidence, symlink/path safety and the independently supplied expected policy digest.
2. Bind the caller to a configured principal using POSIX peer credentials or the exact configured OAuth mapping. Never accept an agent-supplied `agent_id` as proof.
3. Resolve the configured server identity and transport; bind the MCP method, exact target and decoded arguments.
4. Evaluate every exact rule. **Any matching `deny` wins.** No matching `allow` means `DENY`. More than one matching `allow` is an ambiguous policy and also means `DENY`; the operator must consolidate the grants rather than rely on rule order or an accidental precedence rule.
5. For exactly one matching allow rule, issue a lease no broader than its grant ceilings. Bind principal, task/session, server/audience, method/target, argument constraints, policy digest, descriptor digest, not-before/expiry, use/rate/concurrency budgets, approval mode and delegation parent.
6. Every invocation revalidates the current policy revision/digest, lease ancestry, revocation generation, task binding, expiry, budgets, descriptor pin and exact invocation. Policy or store uncertainty fails closed.

Delegation is attenuation-only: child action set and constraints must be subsets, expiry and budgets may only decrease, approval cannot be relaxed, principal/server/provenance cannot change, and delegation depth cannot exceed the parent rule's `delegation_max_depth`.

## Compilation and verification

The initial source-tree implementation is available under the separate v2 command namespace. This preserves the existing v1 `fvk policy validate`, `test` and `explain` contracts:

- `fvk policy v2 validate <policy.json>` validates the closed source schema and semantic references/constraints without writing or executing it.
- `fvk policy v2 compile <policy.json> --out <compiled.json>` writes a deterministic compilation envelope. It refuses overwrite, creates a POSIX output with mode `0600`, and never modifies the source.
- `fvk policy v2 verify <compiled.json> --expected-digest <digest>` independently validates the compiled policy, recomputes its semantic digest and compares it with the operator-supplied pin.
- `fvk policy v2 explain <policy.json> --principal <id> --server <id> --method <method> --target <exact-target> [--arguments-file <json>]` evaluates one local fixture and returns stable reason/rule IDs without echoing argument values or executing an action.
- `fvk policy v2 test <policy.json> <fixture-set.json>` runs a versioned, digest-bound set of offline decision fixtures. It does not execute or contact any action target.
- `fvk policy v2 trust install --compiled <compiled.json> --store <new-store> --root <project-root> --expected-policy-digest <digest> --agent-uid <uid> [--owner-uid <uid>] [--operator-gid <gid>]` verifies a compiled envelope and installs it at a new immutable Linux trust-root path.
- `fvk policy v2 trust verify --store <store> --root <project-root> --expected-policy-digest <digest> --expected-store-digest <digest> --agent-uid <uid>` strictly verifies and loads the trust root under the current non-root Linux runtime identity.

### Operator-owned v2 policy trust root

The operator procedures and recovery workflow are also documented in the [v2 trust-root runbook](policy-trust-root-v2.md).

The v2 trust store is separate from the existing v1 TOML `fvk.policy_store`. It contains exactly two files: `compiled-policy.json` (the complete `fvk.compiled-policy.v2` envelope) and `manifest.json` (the closed `fvk.policy-trust-manifest.v2` document). The manifest binds the compiled file's byte length and SHA-256, the semantic policy SHA-256, `policy_id`, revision, the operator owner UID, operator group GID, trusted agent UID, canonicalization and compiler version. The manifest is serialized as canonical RFC 8785 JCS followed by one LF.

Two values must be provisioned independently by the trusted launcher/deployment configuration:

1. `policy_sha256` is the domain-separated semantic digest recomputed from the normalized policy inside the compiled envelope.
2. `store_sha256` is SHA-256 over the exact canonical manifest bytes, including the final LF. That manifest in turn binds the exact compiled-envelope bytes.

The `trust install` command prints both pins; its output is not itself a trust anchor. The operator must transfer them through a separately protected deployment/launcher channel, not read them dynamically from the agent workspace or from the store being verified. Strict verification requires both pins and never infers or repairs either value. This is digest pinning, not a digital signature or public non-repudiation.

Strict v2 trust-root support is Linux-only. Installation creates a new directory exclusively and refuses overwrite. A root bootstrap must specify a dedicated non-root `--owner-uid`; a non-root installer can only create a store it owns. The operator group is selected with `--operator-gid` or inherited from the protected parent directory. The trusted launcher must also supply `--agent-uid`: it must identify an existing non-root local account and be distinct from both the operator and gateway runtime. The agent must not be a member of the operator group, and no store/parent path component may be owned by the agent. The store directory is owner/operator-group `2550` (setgid, group read/traverse); the manifest and compiled policy are `0440`. The gateway runtime must be a different non-root UID able to read through the configured operator group; the manifest pins the operator UID, operator GID and agent UID tuple. All parent directories must be real, ACL-free, not group/world writable and owned only by root or the designated operator; none may be owned by the runtime or agent identity. The trust store must be outside the agent-writable project root.

Verification walks every directory component using directory file descriptors and `O_NOFOLLOW`, compares pre-open and opened inode identities, and opens bundle members relative to the verified store descriptor. It rejects symlinks, hard-linked files, unexpected directory entries, writable or incorrectly owned files, extended POSIX ACLs, noncanonical/unknown manifest fields, changed file metadata during reads, malformed pins and any mismatch between the external pins, manifest and compiled envelope. The runtime must be non-root. Filesystems/hosts where ACL evidence or safe no-follow operations cannot be established fail closed.

Trust stores are immutable. A policy update is installed at a **new path**, producing new `policy_sha256` and `store_sha256` values; the operator deliberately updates both independent launcher pins and restarts the gateway. Do not edit the manifest or replace files in place. This slice does not implement live hot reload or process termination of already-running gateways. To retire a policy, stop all gateway processes using its pins, remove those pins from the active trusted launcher configuration, and deploy a replacement store; subsequent lease revocation/generation enforcement is part of the future v2 lease subsystem. Merely changing a file or pin does not claim to revoke an already-issued lease or terminate a running process.

The `principal` value used by `explain` or a fixture is only a registry lookup key, not proof of identity. An `allow` result from these offline commands or a verified trust store is not an execution authorization. The fixture runner checks deterministic decision semantics only; it does not simulate a lease, approval provider, authenticated identity, filesystem/network boundary or upstream server. The trust-store module currently loads a verified normalized policy for future runtime wiring; it is not yet connected to MCP stdio/HTTP forwarding.

The compiled envelope records `source_sha256`, but trust-store verification does not independently verify original source bytes because they are not supplied to the verification operation. The semantic digest and exact compiled-envelope byte digest are verified; source provenance is not represented as a signature.


### Versioned policy test fixtures

A suite uses the closed `fvk.policy-tests.v2` contract. Its top-level members are `schema`, `schema_version`, `policy_sha256` and `tests`. The digest must equal the semantic digest of the policy being tested; the runner never updates or guesses the pin. A source formatting-only change keeps the semantic pin, while any policy-semantic change requires the operator to deliberately review and update the fixture-set pin.

Each test case contains a unique `test_id`, principal and server registry IDs, one supported MCP `method`, an exact `target`, a scalar-only `arguments` object and an `expect` object. `expect` must contain all three stable fields: `decision`, `reason` and sorted/unique `matched_rule_ids`. The reason-to-decision pair and matched-rule cardinality are validated before execution. The suite supports at most 2,048 cases; each argument object has at most 64 properties and nested arrays/objects are rejected. Test order is preserved and test IDs are unique.

The runner reports each fixture ID, expected/actual decision, stable reason and matched rule IDs, plus aggregate pass/fail counts. It never echoes the target or argument values, including on mismatch. Exit code `0` means all valid fixtures match; `1` means the suite is valid but at least one expected outcome differs; `2` means invalid input, unsafe file, schema/semantic error or policy-digest mismatch. The report explicitly states `execution_performed: false`. A fixture mismatch is a regression signal, not a runtime authorization failure or proof of enforcement.

Source, fixture-set and optional argument JSON files are bounded to 4 MiB, must be regular files and cannot be symlinks. Parsing rejects duplicate object members, invalid UTF-8 and non-finite numeric constants. The semantic validator also rejects duplicate principal/server identities (one configured OS/OAuth identity cannot ambiguously map to multiple IDs), duplicate rule IDs/action pairs, unresolved references, transport/identity mismatches, malformed HTTPS audiences, non-normalized POSIX path prefixes, inverted ranges and out-of-contract numbers. These semantic rules supplement—not replace—the packaged JSON Schema validation.

Verification recalculates `policy_sha256` from the normalized policy inside the compiled envelope and checks the independent expected digest. It validates the shape of `source_sha256`, but cannot prove that value corresponds to a source file unless the original source bytes are independently supplied and compared; the current CLI therefore reports `source_bytes_verified: false`. This is intentionally not presented as source-file verification or a digital signature.

Before canonicalization, the compiler applies only explicitly defined semantic normalization. It sorts OAuth `client_ids`, `principals` and `servers` by ID, `rules` by `rule_id`, each rule's `principal_ids` by ID, each rule's `actions` by `(method, target)`, `allowed_keys` and `required_keys` lexicographically, `properties` by member name, and `one_of` values by their JCS-encoded scalar bytes. Duplicate entries are rejected before sorting. Object members are then serialized according to RFC 8785; descriptor arrays whose order is semantically meaningful remain in their original order.

The compiler canonicalizes the normalized source with RFC 8785 JCS. The semantic policy digest is:

`SHA-256(b"fvk.policy.v2\\0" || JCS(normalized_policy))`.

The compiled envelope carries the exact source-byte SHA-256 separately from the semantic `policy_sha256`; timestamps and random values are excluded so recompilation is byte-for-byte reproducible for the same normalized source and compiler contract. The operator launcher supplies the expected digest independently. This is digest pinning, not a public-key signature. A policy revision/digest change invalidates every lease issued against the previous revision; the operator must explicitly revoke or let those leases fail current-policy validation, then re-issue only after revalidation.

## Example source policy

```json
{
  "schema": "fvk.policy.v2",
  "schema_version": 2,
  "policy_id": "workspace-review",
  "revision": 1,
  "defaults": {"effect": "deny"},
  "principals": [
    {"principal_id": "agent:review", "identity": {"kind": "posix_uid", "uid": 2102}}
  ],
  "servers": [
    {"server_id": "mcp:workspace-files", "transport": "stdio", "identity": {"kind": "posix_uid", "uid": 2104}}
  ],
  "rules": [
    {
      "rule_id": "read-documents",
      "effect": "allow",
      "principal_ids": ["agent:review"],
      "server_id": "mcp:workspace-files",
      "actions": [
        {
          "method": "tools/call",
          "target": "read_file",
          "constraints": {
            "allowed_keys": ["path"],
            "required_keys": ["path"],
            "properties": {"path": {"op": "path_prefix", "value": "/workspace/docs"}}
          }
        }
      ],
      "grant": {
        "max_lease_ttl_seconds": 900,
        "max_uses": 100,
        "max_concurrency": 1,
        "rate_limit": null,
        "approval": "never",
        "delegation_max_depth": 0
      }
    }
  ]
}
```

This is a schema-valid design example, not a deployable policy or an authorization grant. The referenced UIDs and server identity must be replaced with actual operator-controlled deployment values.

## Migration boundary

The v1 glob/profile model does not contain enough information to synthesize v2 principal identity, server identity, exact action targets, task boundaries, lease ceilings or argument constraints. The v1.19 migration plan therefore remains non-executable. A later migration tool may emit a `fvk.policy.v2` *draft* only when an operator supplies missing identity/target/constraint decisions; the draft remains deny-by-default and must pass validation, tests, independent digest pinning and explicit operator installation before use. No wildcard is expanded and no lease is minted by migration.

## Versioning

`fvk.policy.v2` is a major, closed contract. Any change to required members, field meaning, canonicalization, matching or decision semantics requires a new policy schema version and compatibility review. Unknown future fields are not ignored. The v1 lease and policy schemas remain independently verifiable and are not rewritten.
