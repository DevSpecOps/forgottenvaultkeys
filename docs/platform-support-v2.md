# ForgottenVaultKeys 2.0 platform support contract

- **Decision:** architecture baseline accepted 2026-12-29.
- **Related:** [ADR 0008](architecture/adr/0008-v2-pre-rc-security-closure.md), [RFC 0001](rfcs/0001-agent-security-gateway-v2.md), [release policy](release-policy.md).
- **Scope:** v2.0.0 planned support contract; current v1.19.0 package metadata is unchanged by this document.

## Python runtime

FVK 2.0 will require **Python `>=3.11`** and retain zero mandatory runtime dependencies. The release matrix will cover Python **3.11, 3.12, 3.13, 3.14 and 3.15**. Python 3.11 remains in security-fix-only support through October 2027; 3.12–3.15 are also listed as supported by the Python Developer's Guide as of 2026-12-29. Python 3.10 reached end-of-life on 2026-10-01 and Python 3.9 on 2025-10-31, so neither is a supported v2 runtime. The v1 line's current `>=3.9` metadata and tests are not silently changed by this architecture decision.

Source: [Python Developer's Guide — Status of Python versions](https://devguide.python.org/versions/) (checked 2026-12-29). The final major-release compatibility audit must recheck the then-current lifecycle page and exact patch releases.

## Functional OS / architecture support

| OS / architecture | v2 functional support | v2 strict security mode | Required hosted test lane |
|---|---|---|---|
| Linux x86_64 | Supported | Supported only with the approved Linux isolation profile below | Native x86_64 |
| Linux aarch64 / ARM64 | Supported | Supported only with the approved Linux isolation profile below | Native ARM64 |
| Windows x86_64 | Supported, local/degraded trust mode | **Unavailable; fail closed** | Native Windows x86_64 |
| macOS Intel x86_64 | Supported, local/degraded trust mode | **Unavailable in 2.0; fail closed** | Native macOS Intel |
| macOS Apple Silicon ARM64 | Supported, local/degraded trust mode | **Unavailable in 2.0; fail closed** | Native macOS ARM64 |

“Functional support” means the package, scanner, policy tooling and applicable non-strict transports/tests run on that platform. It does **not** imply that its filesystem ACL, peer-identity, process-launch and egress controls satisfy strict mode. FVK must display the deployment mode and must not describe a local/degraded installation as an independently protected strict gateway.

## Linux strict profile

The only v2.0 strict profile is Linux x86_64/aarch64 with all of these conditions:

- three distinct non-root local OS identities for operator, gateway and agent; a local stdio upstream child uses a fourth distinct non-root UID. A remote Streamable HTTP server is identified by its exact HTTPS resource audience and provider, not a local UID. The gateway/agent do not share the operator's protected group;
- policy, lease/revocation state, approval decisions, receipt HMAC key and local ledger are outside agent-writable paths and protected from gateway write access where specified;
- an operator-controlled privileged launcher emits a root-owned, non-agent-writable deployment attestation binding the profile/version, UID map, gateway/agent cgroup or network-namespace identities, permitted egress destination-set digest and enforcement mechanism; the gateway verifies the attestation file owner/mode/path and live process membership. The launcher also validates gateway/agent and (for stdio) upstream process identities; for HTTP it validates audience-bound provider configuration. FVK fails if UID/group/ACL/owner/audience/attestation evidence is missing or inconsistent;
- the agent's cgroup/network namespace or equivalent mandatory host network policy denies direct access to upstream targets; only the gateway's designated egress path may reach them. A separate Unix socket alone is not proof that the agent cannot bypass the gateway;
- for stdio, upstream executables/configuration/credentials cannot be modified or read by the agent; for HTTP, the agent cannot reach the remote audience directly and only the gateway credential path can obtain the configured upstream credential; gateway and local upstream execution are constrained by a supported service manager and host policy;
- the external checkpoint sink and operator-side verifier are configured and a checkpoint is durably accepted before upstream intent forwarding.

FVK validates the attestation and runtime identity evidence it can observe; the installer/operator remains responsible for host firewall/network policy, launcher configuration and direct-connect/bypass probes from the agent boundary at installation and after network-policy changes. If the deployment cannot prove the required isolation, strict startup fails rather than falling back.

## Explicitly unsupported strict profiles

- **Windows:** strict mode remains unavailable until native ACL/owner verification, peer-identity binding, protected process launch and direct-upstream egress denial are implemented and covered by native adversarial tests. POSIX mode-bit emulation is not an acceptable substitute.
- **macOS:** the v1 POSIX trust-store checks do not prove complete agent/gateway/upstream execution isolation or mandatory network egress enforcement. Strict mode remains unavailable until a native launch/network boundary and bypass tests are implemented.

These are intentional v2.0 scope boundaries, not reasons to remove Windows or macOS from functional tests. Any future strict-mode expansion requires a separate accepted ADR, native security tests and a compatibility/release review.

## Required major-release matrix

The v2.0.0 hosted matrix must test every supported Python version on every supported OS/architecture lane: five Python versions × five OS/architecture lanes (25 runtime cells), plus lint, package/wheel, schema, security scanning and workflow validation. Linux strict-mode integration tests must additionally exercise the real three-UID base (and fourth UID for stdio child servers), operator TTY isolation, protected stores, exact HTTP audience binding, gateway-only egress, denial of agent direct-connect/bypass attempts, restart/revocation behavior and external checkpoint verification.

Infrastructure allocation failures are recorded as `INFRASTRUCTURE_FAILURE` and retried/diagnosed; they are not product failures and do not authorize dropping a matrix lane. A lane can be `PASS`, `FAIL` or `SKIPPED` only with a documented, pre-approved applicability reason; no required lane is silently skipped for convenience.

## Runtime evolution

At each compatibility audit, recheck Python EOL/patch lifecycle, supported OS releases, hosted runner labels/images, architectures, TLS/OpenSSL behavior, packaging/build tools and the pinned MCP protocol. Add new supported runtime endpoints with tests before declaring support. Do not silently add an untested endpoint or keep an EOL runtime in the v2 support statement.
