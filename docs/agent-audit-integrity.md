# Agent Guard streaming and audit integrity (v1.4)

FVK v1.4 extends the existing framework-neutral adapter without changing the `fvk.agent-guard.event.v1` JSONL event schema or adding runtime dependencies.

## Safe stream handling

`AgentGuardAdapter.guard_tool()` now supports synchronous generator functions, asynchronous generator functions, and sync/async callables that return generator objects. The adapter also exposes `guard_stream()` and `aguard_stream()` for explicit boundary handling.

The stream contract is deliberately **buffer, inspect, then release**:

1. Consume the complete stream before yielding any chunk to the caller.
2. Accept homogeneous `str` chunks or homogeneous `bytes` chunks. Mixed chunk types, structured objects, invalid UTF-8, and unsupported chunk types and malformed byte streams are rejected fail-closed.
3. Join the complete text/byte sequence before inspection. This catches credentials split across adjacent chunks and UTF-8 code points split across byte chunks.
4. Enforce the configured `agent_guard.max_payload_bytes` limit (default 1 MiB, maximum 10 MiB) and a hard limit of 100,000 chunks.
5. Audit the complete concatenated text as one `tool_result` event. Only after an allow/warn/audit decision does the adapter return a replayable iterator.

No partial or uninspected stream data is yielded. This is not low-latency token streaming: the entire bounded result is buffered in memory. An oversized or malformed stream, scanner/audit failure, or block decision exposes no chunk. Tool side effects that occurred while producing the stream cannot be rolled back.

A streaming tool exception is inspected as a tool-result exception before propagation. Secret-bearing exceptions are replaced with a payload-free `AgentGuardBlockedError`; audit/inspection failures suppress the original exception and fail closed. Safe exceptions are re-raised unchanged after inspection.

Examples:

```python
from fvk import AgentGuardAdapter


guard = AgentGuardAdapter(agent_id="codex", session_id="opaque-run")

@guard.guard_tool
def read_records(query: str):
    yield "record header"
    yield "record body"

# The wrapper consumes and checks both chunks before returning an iterator.
records = list(read_records("safe query"))

@guard.guard_tool
async def stream_events():
    yield "event one"
    yield "event two"

# Async generator output is also fully checked before its first yielded item.
async for event in stream_events():
    print(event)
```

## Signed external checkpoints

The event ledger remains in `.fvk-cache/agent-guard.jsonl`; the local HMAC key remains in `.fvk-cache/agent-guard.key`. A portable checkpoint is a separate, signed JSON file. It contains event counts, the segment boundary and terminal event IDs/HMACs, a SHA-256 digest and size of the snapshot, a key verifier, and an HMAC signature. It contains no prompt, tool payload, secret, finding snippet or source path.

Create and verify a checkpoint:

```bash
fvk agent-guard checkpoint --out /secure/off-host/fvk-checkpoint.json
fvk agent-guard verify-checkpoint --checkpoint /secure/off-host/fvk-checkpoint.json
```

A checkpoint is a durable assertion about the ledger prefix that existed when it was created. It detects valid-tail truncation below that checkpoint. Newer events can be appended and the earlier checkpoint still verifies. Therefore export checkpoints regularly, and store them in independent/immutable or off-host storage that the agent process and the local account cannot silently rewrite. A checkpoint does not protect events created after its timestamp until a newer checkpoint is exported.

Keep the local audit key protected and backed up according to the host's recovery policy. Checkpoints are authenticated by that key; without the corresponding key, archives and checkpoints cannot be verified. An attacker with the same OS-user privileges may be able to read the key and forge local metadata, so this is not a substitute for OS isolation or remote immutable logging.

## Archive and rotation

The active JSONL file is capped at 16 MiB. Archive and rotate it with both output paths outside `.fvk-cache`:

```bash
fvk agent-guard archive \
  --out /secure/off-host/fvk-segment-0001.jsonl \
  --checkpoint /secure/off-host/fvk-segment-0001.checkpoint.json

fvk agent-guard verify-checkpoint \
  --checkpoint /secure/off-host/fvk-segment-0001.checkpoint.json \
  --ledger /secure/off-host/fvk-segment-0001.jsonl

fvk agent-guard verify
```

The operation verifies the active chain, writes the archive and signed checkpoint without overwriting existing destinations by default, retains a private recovery copy at `.fvk-cache/agent-guard.rotation.jsonl`, prepares a signed rotation journal, atomically replaces the active log with an empty segment, and writes a signed segment anchor. It verifies the external archive/checkpoint pair before completing the transaction. New events chain from the prior segment's terminal HMAC; the event schema itself remains unchanged. The local recovery copy is kept until the next rotation replaces it. Use `--force` only when intentionally replacing an existing archive/checkpoint pair.

Rotation is recoverable after process interruption. If the old ledger is still intact, the pending transaction is rolled back. If the active log has been atomically replaced with an empty file, recovery first authenticates both the external archive and checkpoint; only then does it install the signed new anchor and complete rotation. If the external pair is missing or invalid, FVK restores the previous active log and anchor from the private recovery copy. An unexpected state without a verifiable recovery copy fails closed and requires manual recovery. Never delete the archive, checkpoint, local key or anchor as part of routine cleanup.

After rotation, `fvk agent-guard verify` validates the active segment and its signed continuity anchor. Verify every archived segment separately with its matching checkpoint and `--ledger` path. Retain all segment archives and checkpoints in order if you need to reconstruct and prove the full historical chain.

## Performance and limits

Every append re-verifies the current active segment before writing. This preserves the integrity-first behavior and avoids trusting a mutable local offset/cache that could conceal edits. Rotation bounds the size and cost of the active segment. Reproduce local measurements with:

```bash
python scripts/benchmark_agent_guard_ledger.py --sizes 10,25,50,100
```

The benchmark is synthetic and machine/filesystem dependent. Its purpose is to show the append/verification curve and quantify the effect of segment size; it is not a throughput SLA. In the recorded Python 3.11.18 Linux container run, mean append time ranged from 7.99 ms at 10 events to 9.91 ms at 100 events; verifying 100 events took 8.48 ms. These are local microbenchmark observations, not production guarantees. See [`docs/benchmarks/fvk-agent-guard-ledger.json`](benchmarks/fvk-agent-guard-ledger.json) for the full data.

## Trust boundary

The adapter, FVK package, local key, anchor and rotation journal must remain outside agent-controlled state. Agent Guard is a secret-leak inspection and audit mechanism, not a sandbox, tool authorization engine, prompt-injection classifier or rollback mechanism for already executed side effects. Run hostile tools under a separate OS/container/VM identity with least privilege.
