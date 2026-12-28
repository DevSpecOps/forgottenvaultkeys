# Trusted Policy Store (v1.12)

**Introduced in:** 1.12.0 internal milestone
**Runtime dependencies:** none
**Strict transports in this milestone:** MCP stdio

## Why a separate trust root exists

A project-local `.fvk.toml` is convenient for development, but an AI agent that can write to its project workspace may also be able to edit that file. A policy inside the agent's write boundary cannot be treated as the authority that constrains the same agent.

Strict mode therefore loads the complete `.fvk.toml` from an operator-managed directory outside the project workspace. The project-local file is ignored for MCP authorization, Agent Guard mode/limits, and the MCP policy-ledger archive setting when a trusted bundle is active.

## Install an immutable policy bundle

Provision a parent directory controlled by an operator identity and readable (but not writable) by the gateway service identity. For example, on Linux:

```bash
sudo groupadd --system fvk-policy
sudo install -d -o root -g fvk-policy -m 2750 /etc/fvk/policies
```

Add the dedicated, non-root gateway service account to the `fvk-policy` group. The parent directory must not be group/world writable and must not have extended ACL entries. Install a reviewed project policy into a new store path:

```bash
sudo fvk policy trust install \
  --source /srv/agent-project/.fvk.toml \
  --root /srv/agent-project \
  --store /etc/fvk/policies/production-2026-12-29 \
  --json
```

The command validates the source TOML before copying it. `--root` is required and identifies the full project tree; the installer refuses any store path inside that tree. It never guesses the project boundary from the config file's parent. Strict bundles must explicitly declare `[agent_guard]` keys `mode`, `default_profile` and `profiles`; every profile must explicitly declare `agents`, `allow_tools`, `allow_resources` and `allow_prompts`. This prevents permissive v1 wildcard defaults from being inherited silently. Explicit wildcard entries such as `allow_tools = ["*"]` remain accepted as deliberate operator choices: v1.12 protects the integrity of the selected v1 policy, but it does not convert it into the v2 deny-by-default capability model. Review every explicit wildcard carefully. The resulting directory contains only:

- `.fvk.toml` — validated policy, mode `0440`;
- `manifest.json` — `fvk.policy-trust-manifest.v1`, mode `0440`.

The store directory is mode `2550` (`setgid` + read/traverse for owner/group); both files are `0440`. The store inherits the operator group from a setgid parent directory; the store itself retains its setgid bit so both files inherit the same operator group, rather than the installing process's primary group. Verification checks UID and GID consistency across the directory and both files. The installer never overwrites an existing store. To change policy, install a new versioned directory and update the service launcher to the new directory and digest.

Record the reported `policy_sha256` in a separately protected service configuration, deployment secret, or launcher—not in the agent-writable project. The manifest digest alone is not an independent trust root because an attacker able to replace both files could also rewrite the manifest.

## Verify as the actual gateway identity

Run verification under the same dedicated non-root OS identity that will run FVK:

```bash
sudo -u fvk fvk policy trust verify \
  --store /etc/fvk/policies/production-2026-12-29 \
  --root /srv/agent-project \
  --sha256 <64-lowercase-hex-digest> \
  --strict --json
```

Strict verification requires `--root` so it can confirm the bundle is outside the entire agent-writable project tree; it also requires the bundle owner to differ from the effective runtime UID. The store, manifest and policy must have one OS owner, and all three must be read-only. Every ancestor must be a real directory, must not be group/world writable, must not be owned by the runtime identity, and must have no detected extended ACL. The bundle must not be inside the project root. Symlinks in any path component and symlinked bundle entries are rejected. The loader uses no-follow file opens and verifies file identity before reading.

## Start the MCP stdio gateway in strict mode

```bash
fvk mcp-proxy \
  --root /srv/agent-project \
  --agent codex \
  --trusted-policy-store /etc/fvk/policies/production-2026-12-29 \
  --trusted-policy-sha256 <64-lowercase-hex-digest> \
  --require-trusted-policy \
  -- python -m example_mcp_server
```

The store and independent pin must be supplied together. The proxy verifies the platform trust boundary, manifest, content size, SHA-256 and TOML semantics before launching the upstream process. It also checks the configured agent against the trusted profile before spawn. Failure at any step returns startup refusal; it does not fall back to workspace `.fvk.toml` or launch the upstream server.

The `--agent` value is still a profile-selection label, not cryptographic or OS-principal authentication. The `--agent`, `--profile` (when set), store path, independent digest and upstream command must all be supplied by a protected operator-controlled launcher. Do not populate them from agent-controlled messages or workspace files. v1.12 hardens policy provenance; it does not claim to authenticate the AI agent or prevent the same OS identity from bypassing the proxy by launching another executable.

When a trusted bundle is active, the same validated trusted configuration is used by Agent Guard and by MCP audit-ledger rotation. The rotation path is not re-read from the workspace config.

## Platform and identity limits

Strict verification is currently supported only on Linux and macOS POSIX filesystems:

- Linux: checks POSIX ACL access/default xattrs and fails closed if ACL metadata cannot be inspected or any extended ACL is present.
- macOS: checks `ls -lde` ACL output and fails closed if ACL metadata cannot be inspected or an extended ACL entry is present.
- Windows and other POSIX variants: strict install/verify/startup are rejected until platform-native ACL verification is implemented and tested.
- Root runtime: explicitly rejected. The gateway must run as a dedicated non-root service identity distinct from the policy-store owner.

This is an OS permission boundary, not a sandbox. It does not protect against a privileged administrator, kernel compromise, an operator who changes the launcher pin, or an agent running as the same privileged identity as the store owner. Ensure the upstream server cannot be launched through a separate unguarded path; the policy gateway alone cannot prevent bypass if the agent can execute arbitrary programs with equivalent credentials.

## Integrity versus signatures

The manifest is versioned and strict; the policy bytes are hashed with SHA-256; the expected digest is pinned outside the workspace. This provides integrity relative to that external pin. It is not a digital signature, does not identify a human signer, and does not provide non-repudiation. No new runtime dependency or public-key signature claim is introduced in v1.12.

## Compatibility

Without trusted-policy options, existing v1 workspace `.fvk.toml` behavior remains available. `--require-trusted-policy` turns the trust bundle into a mandatory startup precondition. Strict mode is additive and does not silently change existing users' configuration semantics. The next capability-leases milestone will build on this trust root; it does not retroactively grant v2 privileges to v1 profiles.
