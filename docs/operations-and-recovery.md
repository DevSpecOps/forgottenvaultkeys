# Operator operations and recovery runbook (v1.19)

This runbook covers the strict FVK gateway assembled through v1.12–v1.19. Commands below are operator actions. Run them under the identity that owns the corresponding stores; do not run operator maintenance commands from an agent-controlled workspace or process.

## Trust domains and data flow

```text
                  operator / security team
          ┌─────────────────────────────────────────┐
          │ policy pin + policy store               │
          │ lease registry + signing key            │
          │ approval inbox + decisions              │
          │ descriptor pins + review history       │
          │ action receipt sink + checkpoint key   │
          │ TLS server identity + backup custody   │
          └────────────────────┬────────────────────┘
                               │ read/verify / local IPC
client ── TLS + downstream OAuth ──> FVK gateway ── isolated stdio ──> MCP server
                                      │                                  ▲
                                      └── command credential provider ──┘
                                          obtains a distinct upstream token
```

The agent must not be able to modify operator trust stores, signing/HMAC keys, approval decisions, descriptor pins or receipt/checkpoint storage. The upstream server must not share the agent's unrestricted OS identity. If the host cannot enforce routing through FVK, or operator and agent identities are not separated, label the deployment local/degraded rather than claiming strong isolation or independent audit assurance.

For HTTP, listener TLS is mandatory whenever downstream OAuth is configured, including loopback. Non-loopback HTTP also requires downstream OAuth, a separate audience-bound upstream credential provider, explicit Host/Origin allowlists and `--allow-remote-bind`. The incoming bearer is not the upstream credential. The provider is invoked per request; its token is child-only and not cached or persisted.

## Routine preflight

Before starting a gateway or changing operator trust state:

```bash
fvk policy validate /srv/project --json
fvk policy trust verify \
  --store /srv/fvk/trusted-policy \
  --root /srv/project \
  --sha256 [independently-pinned-policy-sha256] \
  --strict --json

fvk capability verify \
  --store /srv/fvk/capabilities \
  --root /srv/project \
  --lease [opaque-lease-id] \
  --policy-sha256 [independently-pinned-policy-sha256] \
  --principal codex-agent --task project-review \
  --session project-review-session --server-id workspace-files --json

fvk action-ledger verify --store /srv/fvk/action-ledger --root /srv/project --json
fvk tool-descriptor verify \
  --store /srv/fvk/descriptors --root /srv/project \
  --server-id workspace-files --json
fvk approval list --store /srv/fvk/approvals --root /srv/project --json
```

Use the exact flags and identity tuple provisioned for the deployment. Do not copy opaque lease IDs, OAuth tokens, provider output or key material into tickets or CI logs. Verify that the approval inbox is available when a lease requires approval. Review expiring/stale suppressions with `fvk policy audit --strict --json`.

## Failure and recovery matrix

| Symptom | Fail-closed effect | Operator response |
|---|---|---|
| Trusted policy digest, schema or file permissions invalid | Gateway startup or request denied | Restore the independently pinned policy bundle from the trusted backup; recompute/confirm its digest out of band. Do not edit the manifest to bless an unknown file. Reissue leases only after the policy digest and review are settled. |
| Lease expired, revoked, exhausted or bound to another identity | Action denied before upstream invocation | Verify the principal/task/session/server/OS identity tuple. Have the operator issue a new least-privilege lease. Never change a lease record or reset counters by hand. |
| Approval inbox unavailable, expired, replayed or mismatched | Sensitive action denied; budgets are not consumed before valid approval | Restore the operator-owned approval service/store, inspect the exact invocation digest and current lease/revocation state, then request a new decision. Never approve from agent chat or tool output. |
| Descriptor pin missing or drifted | Tool omitted or invocation denied before intent/upstream execution | Fetch and compare the current complete descriptor, inspect the change with the operator, then explicitly re-pin or revoke. A changed description/schema is not an automatic update. |
| Action receipt sink unavailable or intent cannot be checkpointed | Action is not forwarded | Restore the operator-owned receipt service and its protected socket parent. Verify the chain before resuming; never bypass the receipt requirement. |
| Outcome receipt missing after an upstream side effect | Success response is withheld; intent remains unresolved | Inspect the upstream system independently. Use `fvk action-ledger verify` to identify the unresolved action, then have an operator reconcile it interactively. Do not claim that FVK rolled back the side effect. |
| Receipt/checkpoint chain invalid, key missing or history truncated | Ledger verification fails; strict operations stop | Preserve the damaged store read-only, collect independent/off-host checkpoints and backups, and perform forensic recovery. Do not generate a replacement key over the old store or delete malformed records. If no verifiable checkpoint exists, record the assurance gap explicitly. |
| TLS key/certificate fails validation or handshake | Listener does not start / clients fail TLS | Confirm certificate/key pairing, ownership, ACLs and POSIX mode; provision a new unencrypted PEM key/certificate through the operator process and restart. FVK does not hot-reload the identity. Never copy a private key into the project tree. |
| OAuth introspection unavailable | HTTP returns generic 503 with `Retry-After`; no upstream request starts | Check authorization-server availability, HTTPS/TLS trust, network policy and secret-file permissions. Do not turn off OAuth on a remote listener to restore service. |
| Invalid/expired downstream bearer or insufficient scopes | 401/403; no provider/upstream call | Obtain a new token from the configured authorization server for the exact FVK resource URI with required scopes. Never place tokens in URLs or logs. |
| Upstream credential provider fails, times out or returns wrong audience/scope/expiry | HTTP returns generic 503; no upstream child starts | Check executable ownership/mode/ACL, provider identity, its own upstream authorization and the exact HTTPS audience/scopes. Inspect provider health without logging stdin/stdout or tokens. Do not pass the downstream bearer through as a workaround. |
| Upstream token echoed in response/event or stderr | Echo is withheld/redacted | Treat as an upstream security incident; inspect the server's logging/result behavior and rotate the upstream credential if exposure cannot be excluded. Do not disable the echo guard. |
| HTTP worker/request timeout, client disconnect or credential expiry | Request/stream is cancelled or bounded; no success is claimed beyond the audit outcome | Check server health and target capacity; retry only idempotent operations or after checking the upstream outcome. Long-lived work cannot exceed the remaining token/credential lifetime. |

## Receipt recovery and unresolved actions

The receipt sink is operator-owned and independent of the gateway's writable project. Preserve both the record store and its checkpoint chain, plus the key and any independently retained checkpoint copies. A valid local HMAC chain alone cannot prove that a valid tail was not truncated if the external checkpoint was lost.

1. Stop new gateway traffic and preserve the receipt store, checkpoints, logs and relevant upstream state.
2. Run `fvk action-ledger verify --store ... --root ... --json` from the operator identity. Save the complete report in the incident record without copying action payloads.
3. For each unresolved intent, inspect the upstream system using its own authoritative audit trail. Determine whether the side effect completed, did not execute, or remains unknown.
4. Only an operator on a controlling TTY may run `fvk action-ledger reconcile --store ... --root ... --action-id [full-action-id] --outcome completed|not-executed|unknown`. Confirm the full action ID interactively. The assertion is recorded as operator reconciliation, not as a gateway-observed fact.
5. Re-verify the receipt/checkpoint chain. Restore normal traffic only after trust boundaries and upstream state are understood.

Never delete an unresolved intent, fabricate a response digest, label an unknown outcome as a rollback, or recreate a missing ledger key in place.

## TLS, OAuth and provider rotation

- **TLS identity:** provision a new unencrypted PEM private key and certificate through the operator's secret/key-management process. Protect the private key with gateway ownership, mode `0600` or stricter and no extended ACL. Stop the listener, install the new pair atomically, verify the resource URI and restart. Confirm TLS 1.2+ and the served certificate before re-enabling traffic.
- **OAuth introspection client:** rotate the introspection client secret at the authorization server, write the new secret to a new protected file, validate ownership/mode/ACL, then update the launcher configuration and restart. Do not place the secret on the command line.
- **Upstream credentials:** rotate through the upstream provider's approved authentication path. Keep audience/scope binding unchanged unless the operator has reviewed a resource change. The provider receives only a bounded identity/audience/scope request; it must not log that request or its returned token.
- **Downstream caller tokens:** revoke/expire at the authorization server and issue new resource-bound tokens. FVK does not refresh or cache downstream tokens.

## Backup and restore

Back up these as separate operator-controlled objects: trusted policy bundles and pinned digests; capability registry/lease history and signing-key custody; approval state needed for audit; descriptor pin store/history; action receipts/checkpoints/key and off-host checkpoints; TLS identity and provider configuration metadata (never export raw runtime tokens). Preserve owner/group/mode/ACL and filesystem semantics. Test restores into a separate directory and verify hashes/chains before making a restored store active.

Do not restore an older capability registry or receipt store over a newer active state without reconciling revocations and external actions. For policy changes, install a new immutable policy store and issue new leases bound to its digest; do not hot-edit a trusted bundle in place. Keep historical ledgers read-only and chain-verifiable.

## Secret incident workflow

```bash
# Resolve a current working-tree finding. JSON contains no source snippet or value.
fvk remediate plan [finding-id] --root /srv/project --json

# Resolve a finding produced by the current Git-history scanner.
fvk remediate plan [finding-id] --root /srv/project --history --json
```

The planner orders containment, validation, provider-specific revocation/rotation guidance, downstream verification and Git-history cleanup guidance. It never calls provider APIs, rotates/revokes tokens, deletes files, deletes evidence or rewrites history. History findings currently lack original per-finding source path/commit metadata; the plan states this limitation and requires separate forensic Git review.

Preserve evidence before history cleanup. Revoke/rotate first, then coordinate any history rewrite across branches, forks, clones, mirrors, CI caches and release artifacts. A Git rewrite is not a substitute for credential revocation.

## Performance and capacity

Run `python scripts/benchmark_v2.py --json benchmark.json` on the target class of host before setting deployment-specific limits. The report includes p50/p95/max latency and Python `tracemalloc` peaks for policy evaluation, local action receipt writes/checkpoints and the HTTP transport boundary. The v1.19 reference run and its exact environment/results are recorded in [the benchmark report](benchmarks/fvk-v2-ops-microbench.md). HTTP upstream process launch, TLS, OAuth introspection and real command-provider overhead are intentionally excluded from the transport microbenchmark; benchmark those separately in the deployment. These local synthetic numbers are observations, not SLAs. Repeat under representative CPU, filesystem, concurrency, payload and network conditions before changing worker counts or timeouts.

## Release-candidate evidence

Keep exact command output in the project-local `.workstate` logs. The full internal gate includes Python 3.9/3.11/3.13 tests, static/security checks, wheel/package validation, clean wheel installs, self-scan and adapter smoke. The major 2.0.0 candidate additionally requires the dated forward-compatibility audit and the unchanged complete hosted OS/CPU matrix. A hosted `SKIPPED` job on intermediate 1.x PRs is not a hosted PASS; local/internal validation is the required gate for those milestones.
