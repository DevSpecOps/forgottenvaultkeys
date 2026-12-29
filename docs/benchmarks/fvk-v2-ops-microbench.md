# v1.19 policy / receipt / HTTP microbenchmark baseline

**Report:** [`fvk-v2-ops-microbench.json`](fvk-v2-ops-microbench.json)

**Harness:** [`scripts/benchmark_v2.py`](../../scripts/benchmark_v2.py)

**Measured:** 2026-12-29, one local run on Python 3.11.18, Linux container (`Linux-7.0.14-linuxkit-x86_64-with-glibc2.41`), `x86_64`.

## Results

| Path | Samples | p50 | p95 | Max | Python traced peak |
|---|---:|---:|---:|---:|---:|
| `ProfilePolicyEngine.evaluate_tool` | 20,000 | 0.0016 ms | 0.0017 ms | 0.0748 ms | 896,648 B |
| Operator Action Receipt Ledger: intent + outcome + checkpoints | 15 actions | 9.662 ms | 13.8137 ms | 13.8137 ms | 601,978 B |
| Loopback HTTP framing/validation/serialization | 50 requests | 1.0511 ms | 1.3266 ms | 1.668 ms | 346,065 B |

Additional measurements: policy evaluator ~591,553 decisions/s; action ledger 30 receipts and 30 checkpoints occupying 52,236 receipt bytes, full verify 37.0352 ms; HTTP mean request+response payload 358 bytes, ~946.73 requests/s.

Latency and memory are measured in separate repeated passes: `tracemalloc` is not active during the latency samples. The recorded values are the actual outputs in the JSON file, not target budgets.

## What the paths include

- **Policy:** 100 warm-up calls followed by 20,000 in-process v1 `ProfilePolicyEngine.evaluate_tool` decisions against a fixed synthetic profile. It includes the deterministic evaluator but excludes configuration loading, capability lease validation, I/O, transport and upstream work.
- **Action receipts:** real `ActionLedgerClient` and `ActionLedgerServer` code over a local Unix socket, with real intent/outcome append, HMAC, fsync/checkpoints and complete chain verification. The local benchmark simulates peer UID values in-process because it runs under one OS identity; it does not prove cross-identity OS isolation. Every action generates two receipts and two checkpoints.
- **HTTP:** real FVK loopback HTTP/1.1 listener, request framing/validation, worker dispatch and response serialization. The upstream `_run_proxy` path is replaced by a deterministic `tools/list` stub; the benchmark does not include TLS, OAuth introspection, command credential-provider startup, upstream child-process startup, remote network latency or realistic concurrency distributions.

`tracemalloc_peak_bytes` captures Python allocations in a separate untimed repeat. It is not process RSS and excludes kernel socket buffers, external processes, allocator fragmentation and deployment-wide memory.

## Interpretation and limitations

This is one synthetic local baseline, not a statistically characterized fleet result or a production SLA. The sample counts differ because the measured unit differs: policy evaluations, end-to-end local receipt actions, and HTTP requests. Do not compare these three rows as equivalent operations. The 15-action receipt sample is particularly small for a stable high-percentile estimate. Repeat the harness several times on target hardware and filesystem, then benchmark actual TLS/OAuth/provider and upstream server behavior under the intended load before choosing concurrency, timeout or latency budgets. No hard threshold is set by v1.19.
