# MCP policy ledger lifecycle (v1.6)

This document describes the separate audit lifecycle for `fvk.agent-mcp-policy.event.v1`. It complements [MCP stdio Proxy and Policy Profiles](mcp-proxy.md), which documents the protocol boundary and enforcement policy.

## Invariants

1. The v1.5 policy event JSON Schema remains unchanged. Segment boundaries live in separate signed metadata records.
2. Each decision event is HMAC-linked to the previous event. A segment begins at the terminal HMAC recorded by its signed anchor (the initial legacy anchor is 64 zeroes).
3. A checkpoint binds the exact exported JSONL bytes, event count, start boundary, end boundary, and local key verifier.
4. Rotation is serialized by the same cross-process lock used by Agent Guard. A transaction journal is written before the active ledger is modified.
5. The previous segment is never discarded by FVK. Archives are created with no-clobber semantics and are never automatically pruned.
6. An allow decision is not forwarded until it is durably appended. Any unsafe, invalid, unavailable or full audit path fails closed.
7. FVK does not claim that a local HMAC key or local cache is remotely immutable.

## Legacy v1.5 compatibility

A policy ledger created by v1.5 has no segment anchor. v1.6 treats that ledger as a zero-based initial segment, verifies the same event records and continues the existing HMAC chain. It does not rewrite, migrate or change the event schema. The first v1.6 archive creates a signed anchor at the terminal event. If a v1.5 administrator previously exported and reset the ledger, that reset began an independent chain; v1.6 cannot reconstruct a cryptographic link to the missing pre-reset history.

## Rotation transaction

A rotation is performed while holding the FVK process lock and cross-process filesystem lock:

1. Verify the Agent Guard core ledger, signed policy anchor (if present), and complete active policy segment.
2. Create the external JSONL archive and signed checkpoint using no-clobber writes. The checkpoint includes the exact byte size and SHA-256 digest and binds the segment's HMAC start/end values.
3. Write a signed rotation journal containing the previous/new anchors, archive/checkpoint paths and digest. The journal is durable before active state changes.
4. Write a private recovery copy of the complete old active segment.
5. Atomically replace the active JSONL file with an empty file and write the new signed anchor.
6. Re-read and independently verify the external archive/checkpoint pair against the journal and new anchor.
7. Remove the journal only after verification. Retain the last recovery copy until a later rotation safely replaces it.

The next verify/append operation first resolves any pending journal. If the active source still matches the authenticated old digest and the external pair is intact, it completes the rotation. If the active source is intact but the external pair is incomplete, it preserves the source and abandons the incomplete transaction. If the active source is empty, the recovery copy must match the journal digest; an intact external pair completes rotation, otherwise the authenticated backup is restored. Any unexpected state, invalid signature, missing/changed recovery copy or unsafe path fails closed and leaves the journal for operator-led recovery. FVK does not guess which history is authoritative.

## Automatic archival

Set `agent_guard.policy_archive_dir` in `.fvk.toml` to an existing absolute directory outside the project. The operator must provision the directory and control its permissions, capacity, backup and retention. When the next decision would exceed the per-segment 16 MiB cap, FVK creates a uniquely named archive/checkpoint pair, performs the rotation, verifies it, and then appends the pending decision. If no directory is configured or a write/verification fails, the decision is denied and the upstream MCP call is not forwarded. No archived file is automatically deleted.

If the archive directory fills up, FVK does not delete old evidence to make space. Provision more storage or move verified archives under an operator-controlled retention procedure, then retry. Do not copy or move files while a rotation transaction is pending.

## Verification

Verify one archive pair with `fvk agent-guard policy-verify-checkpoint`. Verify a complete chronological archive set and its active continuation with `fvk agent-guard policy-verify-chain`, repeating `--segment ARCHIVE CHECKPOINT` from oldest to newest. A complete chain must begin at event count zero and the all-zero HMAC. The verifier checks each archive digest, event HMAC chain, checkpoint signature, cross-segment event count/ID/HMAC continuity and the active local anchor/segment. A missing, reordered, duplicated, tampered or unrelated segment fails.

A checkpoint created with `policy-checkpoint` or by `agent-guard export --policy-out` is a signed snapshot, not an archive; it does not truncate the active ledger. Keep a companion checkpoint with every archive file. Store all segment pairs in chronological order. Retain the matching key securely: without it, FVK cannot verify the signed metadata or event HMACs.

Also create periodic signed checkpoints for the active segment and store them independently of the project. Verify the newest one without `--ledger` to confirm that the live active file still contains the complete saved prefix. This detects valid-tail truncation below that saved checkpoint. Without an independently retained active checkpoint, a local HMAC chain cannot distinguish a valid surviving prefix from a complete active history if the final events were removed.

The `events`, `allow`, `deny`, profile and reason counters in the policy verifier/report describe the active segment; `total_events` is the global decision count from the signed anchor plus active segment. The full archive chain verifier returns archived count, active count and total count. It does not reconstruct historical aggregate counts by reading all profiles/reasons into the live report.

## Trust and limits

The local HMAC chain detects changes relative to the protected local key and signed checkpoint. Without a periodic externally retained checkpoint, it cannot detect removal of valid trailing events from the active segment. It cannot provide remote immutability when the same principal can modify both state and key. External storage should be controlled by a different security principal or host, with an independently protected key backup. FVK cannot prove that all archive files were retained unless the verifier is given the entire set; `policy-verify-chain` rejects a set that does not begin at the zero anchor, but cannot discover a file an operator has omitted from the command.

The active segment and each archive are capped at 16 MiB. There is no automatic archive deletion, remote upload, storage quota management, encryption-at-rest layer or key-rotation workflow in v1.6. Raw MCP arguments/results are not written to the policy ledger, but safe labels, timestamps, profile names, fixed reason codes and keyed tool-name/resource-URI/prompt-name digests are retained as security metadata. The event schema's historical `tool_hmac` property name is retained for compatibility; v1.7 may place a method-scoped resource or prompt target digest in that field after HMAC protection.
