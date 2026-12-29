# HTTP Security and Credential Providers (v1.18)

## Security roles

FVK does **not** act as an OAuth authorization server, identity provider, token issuer or generic token broker. An operator configures an external OAuth authorization server and a separate credential provider for each upstream MCP resource. The two directions are independent:

1. **Downstream HTTP authentication.** An OAuth access token sent as one `Authorization: Bearer` header is validated at the FVK protected-resource boundary using RFC 7662 HTTPS token introspection. FVK requires `active = true`, the exact configured issuer, exactly one audience equal to the protected resource URI, a future integer `exp`, a valid optional `nbf`, the exact configured subject, an explicitly allowlisted `client_id` and all configured scopes. The OAuth subject must equal the configured FVK `--agent` principal; a token cannot select or widen another FVK identity or capability lease.
2. **Upstream stdio credentials.** A separate operator-selected executable is invoked for each accepted HTTP request. It receives only the configured upstream server ID, exact HTTPS audience, authenticated subject/client ID and required scopes. It returns a short-lived access-token grant for that exact audience. FVK validates provider ID, audience, `Bearer` token type, token syntax/size, expiry (at most one hour) and scope coverage. The upstream token is passed only to the isolated stdio child through one reserved `FVK_UPSTREAM_*` environment variable. The incoming downstream bearer token is never passed to the provider, upstream child, MCP request body, argv, logs or action receipt.

FVK stores neither token. There is no credential cache or refresh reuse in v1.18: the configured provider runs once for each request and its output is held only for that isolated child process. FVK does not implement JWT signature validation; trust in token issuance, claims and signature is delegated to the configured authorization server and the upstream resource server. Introspection response `aud` is an assertion by that authorization server; it is not a replacement for the upstream resource server validating its own token.

## Downstream OAuth configuration

The operator provisions an OAuth client at the authorization server for RFC 7662 introspection. Save its client secret in a regular, non-symlink file owned by the FVK gateway identity, with no group/other access and no extended ACL. The introspection endpoint and issuer/authorization-server URIs must use HTTPS. The FVK resource URI must exactly match the listener's scheme, host, port and endpoint path and must use HTTPS as required by RFC 9728. Consequently, enabling downstream OAuth requires a TLS listener even on loopback; there is no HTTP loopback exception for an OAuth-protected resource. A loopback-only local listener without downstream OAuth can remain plain HTTP.

FVK publishes RFC 9728 Protected Resource Metadata at the path-aware well-known URI, for example:

```text
https://mcp-gateway.example.internal/.well-known/oauth-protected-resource/mcp
```

The metadata includes `resource`, `authorization_servers`, `bearer_methods_supported: ["header"]` and configured `scopes_supported`. An unauthenticated request to the MCP endpoint returns `401` with a `WWW-Authenticate: Bearer resource_metadata="..."` challenge. An inactive, wrong-issuer, wrong-audience, expired, not-yet-valid, wrong-subject or non-allowlisted-client token returns `401`; an active token lacking required scopes returns `403` with an `insufficient_scope` challenge. An unavailable or malformed introspection service returns a generic `503` and `Retry-After`, without exposing response or network diagnostics.

No duplicate Authorization headers are accepted. FVK does not accept bearer tokens in query strings, cookies, `Proxy-Authorization` or other alternate channels. Cookie and proxy credentials are rejected. The metadata endpoint is public by design; it does not itself authenticate a caller. CORS advertises the `Authorization` header only when downstream OAuth authentication has been configured.

## Upstream credential provider contract

Configure `--upstream-credential-provider` as an absolute executable file. FVK invokes the argument vector directly with `shell=False`; the executable path is not a shell command string and no token is placed in command-line arguments. The provider receives one UTF-8 JSON object on stdin:

```json
{
  "schema": "fvk.upstream-credential-request.v1",
  "server_id": "workspace-files",
  "audience": "https://files.example.internal/api",
  "subject": "codex-agent",
  "client_id": "approved-mcp-client",
  "required_scopes": ["files:read"]
}
```

The provider must write exactly one bounded UTF-8 JSON object (maximum 16 KiB) to stdout. The example uses a JSON Unicode escape for the “t”; parsers decode it to the ordinary `access_token` field name:

```json
{
  "schema": "fvk.upstream-credential.v1",
  "provider_id": "workspace-files-vault.v1",
  "audience": "https://files.example.internal/api",
  "access_\u0074oken": "[short-lived-upstream-token]",
  "token_type": "Bearer",
  "expires_at": 1798561200,
  "scopes": ["files:read"]
}
```

The `provider_id` must equal the operator-configured ID. The audience must match byte-for-byte, the access token must use the Bearer token syntax, `expires_at` must be in the future and no more than one hour ahead, and all requested scopes must be granted. Unknown/duplicate fields, malformed JSON, nonzero exit, timeout, oversized output, wrong provider ID/audience/token type or missing scopes fail closed before the upstream MCP process is started. Provider stderr is discarded; provider diagnostics are not returned to callers or logged. The provider receives no FVK `FVK_UPSTREAM_*` variable inherited from the parent process.

FVK constructs the HTTP upstream child's environment from a small safe default allowlist (`PATH`, locale/time-zone and platform temporary/system variables), then adds only the selected token variable (default `FVK_UPSTREAM_ACCESS_TOKEN`). Additional parent environment variables are passed only by explicit repeatable `--upstream-env NAME` flags; names in the reserved `FVK_UPSTREAM_*` namespace cannot be allowlisted. All other parent variables—including cloud keys, OAuth client secrets and application secrets—are excluded. The parent process environment is not mutated. If an upstream MCP response/event contains the exact credential value, FVK suppresses the response; matching text in upstream stderr is redacted before Agent Guard or stderr output. The access token itself is never persisted. Action receipts retain the provider ID and exact audience, plus keyed HMACs of downstream subject and client ID; raw OAuth identities and tokens are not stored in receipts.

The provider is executable operator code and runs under the FVK gateway OS identity. Protect the executable and any provider-owned secret material accordingly; use a least-privilege wrapper and narrowly scoped external credentials. The provider receives only a small process-launch environment allowlist (`PATH`, locale/time-zone and platform temporary/system variables); application secrets, cloud keys, `HOME`, and all `FVK_UPSTREAM_*` entries are not inherited. Supply any required provider configuration through its protected executable/wrapper or an explicitly designed secret integration, not ambient process environment.

## Local-only setup with an upstream provider

Downstream OAuth remains optional for a loopback listener. An operator can add an upstream provider while retaining a fixed, locally launched FVK agent principal:

```bash
fvk mcp-http \
  --root /workspace/project --agent codex-agent --session local-files \
  --trusted-policy-store /srv/fvk/operator/trusted-policy \
  --trusted-policy-sha256 [trusted-policy-sha256] \
  --capability-store /srv/fvk/operator/capabilities \
  --capability-lease [opaque-capability-lease-id] \
  --capability-state-dir /var/lib/fvk/gateway-state \
  --task project-review --server-id workspace-files \
  --agent-uid [agent-uid] --server-uid [upstream-server-uid] \
  --action-ledger-socket /run/fvk/action-ledger/workspace-files.sock \
  --tool-descriptor-store /srv/fvk/operator/workspace-files/tool-descriptors \
  --upstream-credential-provider /usr/local/libexec/fvk/workspace-files-token-provider \
  --upstream-credential-provider-id workspace-files-vault.v1 \
  --upstream-audience https://files.example.internal/api \
  --upstream-required-scope files:read \
  --bind 127.0.0.1 --port 8765 \
  -- python -m workspace_mcp_server
```

A local process that can connect to this listener still shares the configured FVK principal and lease. Loopback is network exposure reduction, **not caller authentication**. Use only a trusted single-user host or a separately protected local process boundary.

## Authenticated remote listener

Non-loopback bind is rejected unless all of the following are configured: TLS certificate and private key, downstream OAuth introspection, an upstream credential provider and exact audience, explicit non-loopback Host allowlist, explicit Origin allowlist and `--allow-remote-bind`. The TLS private key must be an **unencrypted PEM private key** in a regular, non-symlink, gateway-owned file with mode 0600 or stricter and no extended ACL; encrypted PEM keys are not supported. FVK uses TLS 1.2 or newer. Do not terminate TLS after the FVK listener or expose a plaintext remote socket.

Example shape (replace every operator-specific value):

```bash
fvk mcp-http \
  --root /srv/workspaces/project --agent codex-agent --session remote-review \
  --trusted-policy-store /srv/fvk/operator/trusted-policy \
  --trusted-policy-sha256 [trusted-policy-sha256] \
  --capability-store /srv/fvk/operator/capabilities \
  --capability-lease [opaque-capability-lease-id] \
  --capability-state-dir /var/lib/fvk/gateway-state \
  --task project-review --server-id workspace-files \
  --agent-uid [agent-uid] --server-uid [upstream-server-uid] \
  --action-ledger-socket /run/fvk/action-ledger/workspace-files.sock \
  --tool-descriptor-store /srv/fvk/operator/workspace-files/tool-descriptors \
  --bind 10.20.0.15 --port 8765 --allow-remote-bind \
  --tls-certfile /srv/fvk/tls/server-chain.pem \
  --tls-keyfile /srv/fvk/tls/server-key.pem \
  --allowed-host mcp-gateway.example.internal \
  --allowed-origin https://approved-client.example \
  --downstream-introspection-endpoint https://auth.example.internal/oauth/introspect \
  --downstream-issuer https://auth.example.internal/ \
  --downstream-authorization-server https://auth.example.internal/ \
  --downstream-resource-uri https://mcp-gateway.example.internal:8765/mcp \
  --downstream-introspection-client-id fvk-gateway-introspection \
  --downstream-introspection-client-secret-file /srv/fvk/operator/oauth-introspection.secret \
  --downstream-subject codex-agent \
  --downstream-allowed-client-id approved-mcp-client \
  --downstream-required-scope mcp:access \
  --upstream-credential-provider /usr/local/libexec/fvk/workspace-files-token-provider \
  --upstream-credential-provider-id workspace-files-vault.v1 \
  --upstream-audience https://files.example.internal/api \
  --upstream-required-scope files:read \
  -- python -m workspace_mcp_server
```

The authorization server must issue the downstream token for the exact FVK resource URI. The external upstream credential provider must obtain a distinct token for the exact upstream audience (using the authorization server's resource indicator or the upstream server's own credential contract). FVK does not assume that one bearer token is valid for both resources. The upstream resource server remains responsible for validating the upstream token's own issuer, audience, expiry and authorization.

## Receipt and capability invariants

OAuth authentication does not grant MCP actions. The configured FVK agent principal, trusted policy, task-scoped capability lease, descriptor pin, operator approval and action receipt checks remain authoritative. The downstream `sub` must map exactly to `--agent`; `client_id` must be explicitly allowlisted. A downstream token cannot widen the lease or change the configured task/server/session/OS identity. Action intent/outcome records bind `mcp-streamable-http`, provider ID, upstream audience, and keyed HMACs of subject/client ID. They never store bearer tokens or raw caller identifiers.

## Deferred scope

FVK does not implement OAuth authorization endpoints, user login, dynamic client registration, token minting, JWT signing, JWT signature verification, generic refresh-token storage, browser sessions or arbitrary credential forwarding. Key rotation, multiple upstream audiences per gateway instance and provider-side delegated authorization UX remain future design topics. A single listener instance is bound to one configured FVK principal, one upstream MCP server identity and one exact upstream audience.
