# ADR 0008 — v2 Pre-RC security architecture closure

- **Status:** Accepted architecture baseline; implementation and deployment proof remain required.
- **Date:** 2026-12-29
- **Related:** [RFC 0001](../../rfcs/0001-agent-security-gateway-v2.md), [ADR 0003](0003-policy-trust-root-and-migration.md), [ADR 0004](0004-exact-action-approval.md), [ADR 0005](0005-streamable-http-and-credentials.md), [ADR 0006](0006-descriptor-pins-and-action-ledger.md), [ADR 0009](0009-versioned-v2-policy-contract.md), [platform support contract](../../platform-support-v2.md).

## Context

RFC 0001 §18 intentionally left seven security decisions open. The v1.19.0 implementation provides useful building blocks but not the complete v2 assurance model: current strict filesystem checks are POSIX-oriented, the file approval provider is local/operator-owned, leases are immutable operator store records, descriptor hashes use a Python-specific JSON encoder, and action checkpoints remain in one local operator trust domain. These v1 properties must not be overstated as v2 guarantees.

## Decisions

### 1. Trusted process identity and platform boundary

For v2.0.0, **strict security mode is supported only on Linux x86_64 and Linux aarch64/ARM64** under an operator-controlled launcher/service profile. Operator, gateway and agent use three distinct non-root UIDs. For a local stdio upstream child, use a fourth distinct non-root UID. A remote Streamable HTTP upstream is not assigned a fictitious local UID: bind it to its exact HTTPS resource audience and independent upstream credential provider. In either topology, protected stores and the operator group are inaccessible to the agent, and mandatory host egress policy prevents the agent from reaching upstream targets except through the gateway path. The gateway validates local peer identities and remote audience/credential evidence, failing closed when any evidence is incomplete. A Unix socket or distinct UIDs without enforced direct-egress isolation is insufficient.

macOS Intel/ARM64 and Windows x86_64 remain functional/degraded platforms and remain mandatory in the full test matrix, but strict mode must reject them in v2.0. macOS POSIX ACL checks alone do not prove execution/network isolation. Windows needs native ACL, peer-identity, process-launch and egress controls; POSIX mode bits are not an equivalent. Any expansion of strict-mode support requires a new ADR and native adversarial bypass tests.

### 2. Production approval provider

The first and only v2.0 strict approval provider is the existing `fvk.file-approval-store.v1` / `FileApprovalProvider` contract. The operator CLI uses a separate operator UID and an operator-owned interactive TTY. Operator, gateway and agent local identities remain distinct; a stdio upstream child uses a fourth distinct UID, while a remote HTTP upstream is bound to an exact HTTPS audience and provider. The gateway creates immutable exact-action challenges but cannot issue decisions. The agent cannot read/write/impersonate the decision store or share/control the operator terminal. Approval is single-use, short-lived, digest-bound and revalidated against live policy/lease state immediately before forwarding. No chat, agent input, MCP Elicitation or unauthenticated HTTP approval endpoint can satisfy an approval requirement. If the independent operator channel is unavailable, the action is denied.

### 3. Lease integrity, key lifecycle, revocation and concurrency

v2 does **not** introduce a public-signature claim or an agent-visible lease signing secret. The operator-controlled issuance path writes immutable lease records into the protected capability store; the registry binds their exact SHA-256 digests and policy revision/digest. The trusted launcher supplies the expected store/policy digest independently. The gateway receives only the read access needed to validate leases; the agent receives neither lease-store write access nor integrity material. This is digest-pinned operator issuance, not a digital signature.

The v2.0 deployment contract is single-host. One operator-owned writer serializes lease issue/attenuate/revoke mutations under an OS lock and atomically advances a monotonically increasing revocation generation. Gateway processes are readers; runtime budget/approval consumption goes through the designated single-host state owner and cannot be updated through independent, uncoordinated copies. Multi-host/shared-filesystem consistency is unsupported in v2.0 and must fail closed when it cannot be established.

Action-receipt HMAC uses a separate 32-byte CSPRNG key per ledger/store, stored only in the operator trust domain, never in argv, environment variables, agent workspace or gateway-readable files. Records include a non-secret key ID/generation and purpose separation is mandatory. Rotation creates a new key generation and an externally checkpointed transition; old keys become verify-only and are retained for as long as records signed by them must remain verifiable. A recovery copy is kept only in a separately access-controlled, encrypted offline escrow under operator dual-control; recovery drills verify that historical records remain verifiable without placing key material on the gateway or agent host. Key loss blocks strict append/verification for the affected chain; FVK must mark the history unverifiable and start a separately anchored ledger only after operator incident review, never fabricate continuity with a replacement key. Emergency suspected compromise quarantines the ledger, advances the trust/revocation generation to invalidate active leases, provisions a fresh key/store, and records the incident externally. Missing, stale, rolled-back or ambiguous revocation state blocks strict startup. No HMAC is described as public non-repudiation.

### 4. HTTP topology

Ratify ADR 0005 for v2.0:

- unauthenticated plain HTTP is permitted only on numeric loopback with downstream OAuth disabled;
- enabling downstream OAuth requires listener TLS and an HTTPS RFC 9728 resource identifier even on loopback;
- every non-loopback listener requires TLS, downstream OAuth resource authentication (RFC 7662 introspection/RFC 9728 metadata), an independent audience-bound upstream credential provider, and explicit Host/Origin allowlists;
- downstream bearer tokens are never forwarded or persisted; upstream credentials are distinct and audience-specific;
- stdio keeps its environment-based credential flow and does not inherit HTTP OAuth semantics;
- no remote unauthenticated mode, wildcard Host/Origin allowance, protocol session, GET stream or deprecated HTTP+SSE compatibility mode is included.

The v2 protocol baseline is MCP `2026-07-28`; protocol conformance is re-audited before the major RC freeze.

### 5. Canonical descriptor digest

New v2 descriptor pins use **RFC 8785 JSON Canonicalization Scheme (JCS)**, not the current v1 Python `json.dumps` canonicalizer. The full descriptor including extensions is included with server ID and protocol version in a domain-separated digest:

`SHA-256(b"fvk.mcp.tool-descriptor.jcs.v1\\0" || JCS({schema, protocol_version, server_id, tool}))`.

JCS input must satisfy I-JSON: reject duplicate object names, invalid Unicode/lone surrogates, NaN/Infinity and numbers not representable as IEEE-754 binary64. Large exact integers that exceed interoperable numeric precision must be represented as strings by the producer. Preserve string code points without Unicode normalization; sort object property names by UTF-16 code units; preserve array order; emit UTF-8 with no insignificant whitespace. v1 persisted pin digests remain verifiable under their old algorithm and are never silently reinterpreted as JCS pins. Cross-language test vectors from RFC 8785 plus FVK domain-binding vectors are release-blocking.

### 6. Independent external checkpoint sink

Strict audit claims require an external checkpoint sink outside the gateway/agent host trust domain and an operator-side verifier. The first supported v2.0 reference profile is **Amazon S3 general-purpose storage with Versioning and Object Lock enabled, Compliance retention mode, a bucket in a separately administered security account, and a dedicated append-only writer principal**. The bucket must set a default Compliance retention at least as long as the operator's declared ledger-retention period. The writer may create checkpoint objects only; it cannot list/read, delete, change retention, bypass governance, alter bucket policy or manage the account. The separate verifier identity may list object versions and read checkpoint objects but cannot modify them.

The FVK gateway does not hold cloud credentials. The operator-owned receipt writer uses a configured, pinned, no-shell sink adapter/helper with bounded request/response framing to submit checkpoint payloads. Object keys include store ID, sequence and checkpoint digest. Every create uses the S3 conditional-write precondition `If-None-Match: *`, and the bucket policy enforces conditional writes; the writer has no delete permission, so it cannot make a delete marker to reopen the current key. On an ambiguous timeout or `412 Precondition Failed`, the write is acknowledged only after the separate verifier identity reads the current object version and confirms the exact expected bytes/digest. If it cannot prove that the expected checkpoint already exists, the action remains blocked. The verifier enumerates all object versions. An unexpected extra version, fork, duplicate sequence, missing sequence, malformed record, broken previous-checkpoint link, missing local tail or insufficient retention is an integrity incident, not a “best effort” warning. S3 Object Lock protects an object version; it does not prevent a new version being created under the same key, so the verifier inspects versions rather than assuming the key is immutable.

Intent checkpoint acknowledgement is required before upstream forwarding. An unavailable sink blocks a new action. If an upstream effect may have happened but outcome checkpointing fails, success is withheld and the intent remains unresolved; FVK does not claim rollback. Local-only ledger mode may be offered for development, clearly marked degraded, but it is never described as strict or independently verified. An external checkpoint proves retention/chain continuity relative to the stored digest; it does not prove that a compromised trusted writer submitted truthful events and does not create public non-repudiation.

Official storage references: [S3 Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html), [S3 Object Lock configuration](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-configure.html), and [S3 conditional writes](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html). Compliance-locked object versions cannot be overwritten/deleted during retention, including by the account root; Object Lock requires Versioning and does not stop a new version being created for the same key. `If-None-Match: *` conditional writes reject creation when a current version exists, but this applies only to the current version; the no-delete writer policy and separate version-enumerating verifier are therefore both required.

### 7. Argument constraint grammar and normalization

The v2 policy and lease contract adopts the deliberately scalar-only subset in [Policy v2 contract](../../policy-v2-contract.md): exact `allowed_keys`, `required_keys` and `properties`; exact MCP methods `tools/call`, `resources/read`, `prompts/get` and `subscriptions/listen`; exact target names/URIs; scalar JSON arguments only; and these operators only:

- `equals` and `one_of` (1–32 unique typed scalar values);
- `string_prefix` (1–512 exact Unicode code points; no implicit normalization);
- `path_prefix` (absolute normalized POSIX path, no backslash/control/dot segments, with segment-boundary matching and post-resolution containment checks);
- `int_range` (inclusive bounds within the JCS interoperable safe-integer range);
- `number_range` (inclusive finite binary64 bounds);
- `max_length` (string length 0–1024).

Argument objects may contain at most 64 keys, at most 32 per-key property constraints, and no unknown key/operator; required keys must be a subset of allowed keys. Strings are at most 1024 code points unless a more restrictive operator applies. Boolean is not an integer. Numeric comparisons do not coerce strings, booleans or null. No nested object/array constraints, arbitrary JSON Schema, regular expressions, URI host rules, shell fragments or user-provided predicates are supported in v2. A path constraint is not proof of filesystem containment by itself: the final resolved/opened resource must remain beneath the trusted root without symlink escape.

## Consequences

- RFC 0001 §18 is closed as an architecture decision list, but implementation proofs remain explicit NO-GO criteria.
- The current v1 action ledger, descriptor digest, policy glob matching and Windows/macOS strict trust-store slice remain unchanged in the v1 line.
- v2 policy/schema, compiled artifacts, JCS canonicalizer, external sink adapter/verifier, launcher/egress validation, receipt-key rotation and cross-process concurrency require independent tests and documentation before feature scope freeze.
- Local-only audit mode is not strict. A strict deployment cannot silently downgrade when a remote checkpoint, approval provider, trust store, launcher identity or egress control is unavailable.
- Final forward-compatibility audit remains mandatory after v2 scope stabilizes and before RC freeze.

## Alternatives rejected

- **Treat separate UIDs or a Unix socket as sufficient isolation:** the agent may still connect directly to an upstream target unless host egress is enforced.
- **Use a shared controlling TTY/chat response for approval:** the agent can control or forge that channel.
- **Add a new lease signing key to the gateway:** unnecessary for the initial immutable operator-issued lease/store model and increases key exposure; revisit only with a separately accepted signature architecture.
- **Call a local HMAC chain WORM/independently immutable:** it is not outside the local operator/host trust domain.
- **Treat an S3 key as a unique immutable object:** S3 versioning can create a new version under the same key; the verifier must enumerate versions and detect forks.
- **Use Python's `sort_keys=True` as a cross-language canonicalization standard:** it does not implement RFC 8785 number serialization and UTF-16 key ordering.


## External references

- [RFC 8785 — JSON Canonicalization Scheme](https://www.rfc-editor.org/rfc/rfc8785) (published 2020-06; informational, not IETF Standards Track).
- [Python Developer's Guide — Status of Python versions](https://devguide.python.org/versions/) (checked 2026-12-29).
