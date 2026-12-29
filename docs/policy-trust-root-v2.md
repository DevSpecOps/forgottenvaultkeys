# v2 operator-owned compiled-policy trust root

This runbook covers the **v2** compiled-policy trust root. It is separate from the existing v1 `fvk policy trust` workflow, which installs TOML `.fvk.toml` bundles. Do not mix the two command namespaces or manifest formats.

## Security model

The v2 trust store is Linux-only for strict mode and contains exactly:

- `compiled-policy.json` — the complete canonical `fvk.compiled-policy.v2` envelope;
- `manifest.json` — the closed `fvk.policy-trust-manifest.v2` integrity manifest.

The manifest binds the compiled envelope's exact byte length and SHA-256, its semantic policy digest, policy ID/revision, operator owner UID, operator group GID, trusted agent UID, canonicalization and compiler version. The manifest itself is canonical RFC 8785 JCS followed by one LF. Two independent values are required at runtime:

- `policy_sha256`: semantic policy digest recomputed from normalized v2 policy content;
- `store_sha256`: SHA-256 of exact canonical `manifest.json` bytes, including the final LF.

The manifest is not a signature. Both pins must be stored outside the agent-writable project and supplied independently by a trusted launcher/service configuration. Never load either pin from the trust store being verified or from an agent-controlled workspace.

## Install a new immutable policy store

First validate, test and compile the reviewed source policy:

```text
fvk policy v2 validate ./policy.json
fvk policy v2 test ./policy.json ./policy-tests.json
fvk policy v2 compile ./policy.json --out ./compiled-policy.json --json
```

Prepare a dedicated non-root operator account and a non-root operator/gateway read group. The gateway runtime UID must differ from the operator UID and be a member of the operator group; the agent UID must not be a member of a group that can write the trust store. The store parent must already exist, be outside the project root, have no symlinked components, no extended POSIX ACLs and no group/world write bits. `/tmp` and other sticky/world-writable parents are intentionally rejected.

A root bootstrap must specify the real local operator account and group IDs explicitly:

```text
fvk policy v2 trust install \
  --compiled ./compiled-policy.json \
  --store /var/lib/fvk/policies/workspace-review/revision-1 \
  --root /srv/agent/workspace \
  --expected-policy-digest <policy_sha256> \
  --agent-uid <non-root-agent-uid> \
  --owner-uid <non-root-operator-uid> \
  --operator-gid <non-root-operator-group-gid> \
  --json
```

A non-root operator may omit `--owner-uid` (it defaults to the current UID) and may omit `--operator-gid` when the protected parent directory already has the intended group. `--agent-uid` is mandatory in both commands and must come from the trusted launcher configuration, never from agent-supplied request data. The agent account must exist, differ from operator and gateway, must not belong to the operator group, and must not own the store or any ancestor directory. This prevents an agent-controlled parent directory from renaming/replacing an otherwise read-only child store. A non-root installer cannot assign the store to another UID or a group of which it is not a member. Root must not own the installed v2 trust root.

The command refuses to overwrite an existing destination. It creates a private directory during population, opens all created members relative to the directory descriptor, fsyncs the files and directory, then finalizes the directory as `2550` and files as `0440`. On failure it removes only the directory inode created by that operation when it can prove that identity; it never removes a pre-existing/replaced destination.

Record the returned `policy_sha256` and `store_sha256` in the trusted launcher's separately protected configuration. The install output is a provisioning result, not a trust channel. Transfer the two values through the operator's approved deployment process before starting the gateway.

## Verify at runtime

Run verification as the actual non-root gateway runtime identity, not as root or as the agent:

```text
fvk policy v2 trust verify \
  --store /var/lib/fvk/policies/workspace-review/revision-1 \
  --root /srv/agent/workspace \
  --expected-policy-digest <independently-provisioned-policy_sha256> \
  --expected-store-digest <independently-provisioned-store_sha256> \
  --agent-uid <trusted-launcher-agent-uid> \
  --json
```

The runtime verifies every path component using directory-relative `O_NOFOLLOW` opens and inode comparisons; verifies operator, gateway and agent UID separation, excludes the agent from the operator group and from ownership of every store path component; verifies directory/file ownership, exact modes, group access, ACL absence and hard-link count; rejects missing or unexpected entries; checks the store manifest pin and compiled-envelope byte digest; and independently revalidates the policy semantic digest with the v2 JCS implementation. It refuses root runtime and fails closed on unsupported platforms or incomplete filesystem evidence.

The `load_policy_trust_store_v2` API returns the verified normalized policy and verification report. The CLI `verify` command runs the same load/verification path. This trust-root module is **not yet wired into MCP forwarding** and does not authenticate the calling agent/server, issue or revoke leases, enforce budgets/approval, impose egress isolation or authorize execution. A successful trust-store verification is not a gateway authorization decision.

## Update and retirement lifecycle

Trust stores are immutable; do not edit `manifest.json`, replace either file, or reuse an existing destination. For an update:

1. Review and test the new source policy, then compile it.
2. Install it at a new revision-specific path, producing new semantic and store pins.
3. Provision both pins through the independent launcher channel.
4. Stop the old gateway process, switch the configured store path and both pins, start a new process and verify it before allowing traffic.
5. Retain the old immutable store and its deployment evidence according to the operator's retention policy.

To retire a policy, stop all gateway processes using its pins and withdraw those pins from the active trusted launcher configuration. Merely changing a file or launcher setting does not revoke a lease or stop a process that has already loaded policy. Active lease revocation generations and runtime enforcement are a subsequent v2 implementation slice.

## Fail-closed recovery

A digest mismatch, missing file, unexpected file, symlink, hard link, ownership/mode/ACL failure or inaccessible operator group is a trust incident. Do not work around it by granting write access to everyone, copying the policy into the agent workspace, disabling strict checks or regenerating pins from the suspect store. Preserve the suspect directory and logs, stop dependent gateway processes, inspect the operator-controlled source and provisioning channel, then install a fresh store at a new path only after the incident is understood. Windows and macOS remain mandatory functional test lanes but do not support v2 strict mode under the accepted ADR 0008 contract.
