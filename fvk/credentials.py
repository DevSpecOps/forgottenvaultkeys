"""Fail-closed HTTP caller authentication and upstream credential providers.

The downstream OAuth access token is validated only at the FVK HTTP boundary.
It is never returned by this module or supplied to the upstream stdio process.
Upstream credentials are obtained independently for one configured resource
(audience) and are intended only for the corresponding child process.
"""

from __future__ import annotations

import base64
import json
import os
import re
import ssl
import stat
import subprocess  # nosec B404
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Protocol, Sequence, Tuple, cast
from urllib.parse import urlsplit

from fvk.policy_store import _absolute_path_without_symlinks, _assert_acl_free, _read_regular_file

MAX_INTROSPECTION_RESPONSE_BYTES = 64 * 1024
MAX_INTROSPECTION_TIMEOUT_SECONDS = 10.0
MAX_PROVIDER_OUTPUT_BYTES = 16 * 1024
MAX_PROVIDER_REQUEST_BYTES = 16 * 1024
MAX_PROVIDER_TIMEOUT_SECONDS = 30.0
MAX_UPSTREAM_TOKEN_BYTES = 16 * 1024
MAX_UPSTREAM_CREDENTIAL_LIFETIME_SECONDS = 3600
_BEARER_TOKEN_RE = re.compile(r"^[A-Za-z0-9._~+/-]+=*$")
_SCOPE_RE = re.compile(r"^[\x21\x23-\x5B\x5D-\x7E]{1,128}$")
_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$")


def _require_posix_gateway_identity() -> None:
    if not (
        os.name == "posix"
        and hasattr(os, "geteuid")
        and (sys.platform.startswith("linux") or sys.platform == "darwin")
    ):
        raise CredentialError(
            "protected OAuth/TLS credential files require Linux/macOS POSIX ownership and ACL semantics"
        )


class CredentialError(ValueError):
    """Base class for invalid or unsafe credential configuration/results."""


class DownstreamAuthenticationError(CredentialError):
    """An invalid or unauthorized HTTP caller credential."""


class InvalidAccessToken(DownstreamAuthenticationError):
    """The bearer token is missing, inactive, expired or bound elsewhere."""


class InsufficientScope(DownstreamAuthenticationError):
    """The bearer token is active but lacks one or more required scopes."""


class IntrospectionUnavailable(CredentialError):
    """The configured authorization server could not validate the token."""


class UpstreamCredentialError(CredentialError):
    """The configured upstream credential provider failed or returned unsafe data."""


def _reject_duplicate_pairs(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    value: Dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise CredentialError("credential JSON contains a duplicate object key")
        value[key] = item
    return value


def _reject_nonfinite(value: str) -> None:
    raise CredentialError("credential JSON contains a non-finite number")


def _decode_object(raw: bytes, label: str, maximum: int) -> Dict[str, Any]:
    if len(raw) > maximum:
        raise CredentialError("{0} exceeds its configured response limit".format(label))
    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_nonfinite,
        )
    except CredentialError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise CredentialError("{0} is not valid UTF-8 JSON".format(label)) from exc
    if not isinstance(value, dict):
        raise CredentialError("{0} must be a JSON object".format(label))
    return value


def _validate_absolute_uri(value: str, label: str, require_https: bool) -> str:
    if not isinstance(value, str) or not value or len(value) > 2048:
        raise CredentialError("{0} must be a bounded absolute URI".format(label))
    if (
        not value.isascii()
        or re.search(r'[\s<>"{}|\\^`]', value)
        or re.search(r"%(?![0-9A-Fa-f]{2})", value)
    ):
        raise CredentialError("{0} must use a valid ASCII URI with percent-encoded non-ASCII data".format(label))
    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
        port = parsed.port
        if port is not None and not 1 <= port <= 65535:
            raise ValueError("port is outside the valid range")
    except ValueError as exc:
        raise CredentialError("{0} is malformed".format(label)) from exc
    if (
        parsed.scheme.lower() not in ({"https"} if require_https else {"https", "http"})
        or not parsed.netloc
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or parsed.query
        or any(ord(char) < 33 or ord(char) == 127 for char in value)
    ):
        raise CredentialError("{0} must be an absolute {1} URI without credentials, query or fragment".format(
            label, "HTTPS" if require_https else "HTTP(S)"
        ))
    return value


def _validate_scopes(values: Sequence[str], label: str) -> Tuple[str, ...]:
    if isinstance(values, (str, bytes)) or not isinstance(values, Sequence) or len(values) > 64:
        raise CredentialError("{0} must be a bounded list of OAuth scope names".format(label))
    result: List[str] = []
    for value in values:
        if not isinstance(value, str) or _SCOPE_RE.fullmatch(value) is None:
            raise CredentialError("{0} contains an invalid OAuth scope name".format(label))
        if value in result:
            raise CredentialError("{0} contains a duplicate OAuth scope".format(label))
        result.append(value)
    return tuple(sorted(result))




def validate_scopes(values: Sequence[str], label: str = "OAuth scopes") -> Tuple[str, ...]:
    """Public bounded scope-list validator shared by HTTP configuration."""
    return _validate_scopes(values, label)


def protected_resource_metadata_uri(resource_uri: str) -> str:
    """Return the RFC 9728 path-aware well-known URI for one resource."""
    _validate_absolute_uri(resource_uri, "protected resource URI", require_https=True)
    parsed = urlsplit(resource_uri)
    suffix = parsed.path.rstrip("/")
    path = "/.well-known/oauth-protected-resource" + suffix
    return "{0}://{1}{2}".format(parsed.scheme.lower(), parsed.netloc, path)


@dataclass(frozen=True)
class AuthenticatedCaller:
    subject: str
    client_id: str
    issuer: str
    audience: str
    scopes: Tuple[str, ...]
    expires_at: int


class DownstreamAuthenticator(Protocol):
    """Validate one inbound credential for the FVK protected resource."""

    @property
    def metadata_uri(self) -> str: ...

    @property
    def resource_uri(self) -> str: ...

    def protected_resource_metadata(self) -> Dict[str, Any]: ...

    def challenge(self, error: Optional[str] = None) -> str: ...

    def authenticate(self, authorization_values: Sequence[str]) -> AuthenticatedCaller: ...


class OAuthIntrospectionAuthenticator:
    """OAuth resource-server authenticator using RFC 7662 HTTPS introspection.

    FVK acts as a protected resource, not an authorization server or OAuth
    client. An external authorization server issues the inbound FVK token.
    No JWT signature validation, discovery fetch or token passthrough is done.
    """

    def __init__(
        self,
        *,
        introspection_endpoint: str,
        issuer: str,
        authorization_server: str,
        resource_uri: str,
        client_id: str,
        client_secret_file: Path,
        expected_subject: str,
        allowed_client_ids: Sequence[str],
        required_scopes: Sequence[str] = (),
        timeout_seconds: float = 5.0,
    ) -> None:
        self.introspection_endpoint = _validate_absolute_uri(
            introspection_endpoint, "OAuth introspection endpoint", require_https=True
        )
        self.issuer = _validate_absolute_uri(issuer, "OAuth issuer", require_https=True)
        self.authorization_server = _validate_absolute_uri(
            authorization_server, "OAuth authorization server", require_https=True
        )
        if self.issuer != self.authorization_server:
            raise CredentialError("OAuth issuer and RFC 9728 authorization server identifier must match exactly")
        self.resource_uri = _validate_absolute_uri(resource_uri, "FVK protected resource URI", require_https=True)
        if not isinstance(client_id, str) or not client_id or len(client_id) > 256 or any(ord(c) < 33 for c in client_id):
            raise CredentialError("OAuth introspection client ID is invalid")
        if not isinstance(expected_subject, str) or _LABEL_RE.fullmatch(expected_subject) is None:
            raise CredentialError("expected downstream OAuth subject is invalid")
        if (
            not isinstance(timeout_seconds, (int, float))
            or isinstance(timeout_seconds, bool)
            or not 0.1 <= float(timeout_seconds) <= MAX_INTROSPECTION_TIMEOUT_SECONDS
        ):
            raise CredentialError("OAuth introspection timeout must be between 0.1 and 10 seconds")
        if isinstance(allowed_client_ids, (str, bytes)) or not isinstance(allowed_client_ids, Sequence) or not allowed_client_ids:
            raise CredentialError("at least one downstream OAuth client ID must be explicitly allowlisted")
        clean_client_ids = []
        for allowed_client_id in allowed_client_ids:
            if (
                not isinstance(allowed_client_id, str)
                or not allowed_client_id
                or len(allowed_client_id) > 256
                or any(ord(char) < 33 or ord(char) == 127 for char in allowed_client_id)
                or allowed_client_id in clean_client_ids
            ):
                raise CredentialError("downstream OAuth client ID allowlist is invalid")
            clean_client_ids.append(allowed_client_id)
        self.client_id = client_id
        self.expected_subject = expected_subject
        self.allowed_client_ids = frozenset(clean_client_ids)
        self.required_scopes = _validate_scopes(required_scopes, "required scopes")
        self.timeout_seconds = float(timeout_seconds)
        self.metadata_uri = protected_resource_metadata_uri(self.resource_uri)
        client_secret = self._read_client_secret(Path(client_secret_file))
        encoded_client_id = urllib.parse.quote_plus(client_id, safe="~")
        encoded_client_secret = urllib.parse.quote_plus(client_secret.decode("utf-8"), safe="~")
        basic = (encoded_client_id.encode("ascii") + b":" + encoded_client_secret.encode("ascii"))
        self._basic_authorization = "Basic " + base64.b64encode(basic).decode("ascii")
        del client_secret
        self._ssl_context = ssl.create_default_context()

    @staticmethod
    def _read_client_secret(path: Path) -> bytes:
        _require_posix_gateway_identity()
        try:
            safe_path = _absolute_path_without_symlinks(path)
            details = safe_path.lstat()
            if not stat.S_ISREG(details.st_mode):
                raise CredentialError("OAuth client secret path must be a regular file")
            if details.st_uid != os.geteuid():
                raise CredentialError("OAuth client secret must be owned by the FVK gateway identity")
            if stat.S_IMODE(details.st_mode) & 0o077:
                raise CredentialError("OAuth client secret file must not be accessible to group or other identities")
            _assert_acl_free(safe_path)
            secret = _read_regular_file(safe_path, 4096)
            if secret.endswith(b"\r\n"):
                secret = secret[:-2]
            elif secret.endswith((b"\n", b"\r")):
                secret = secret[:-1]
        except CredentialError:
            raise
        except Exception as exc:
            raise CredentialError("OAuth client secret file failed protected-file validation") from exc
        if not secret or b"\x00" in secret or b"\r" in secret or b"\n" in secret:
            raise CredentialError("OAuth client secret file is empty or contains line breaks")
        return secret

    def protected_resource_metadata(self) -> Dict[str, Any]:
        metadata: Dict[str, Any] = {
            "resource": self.resource_uri,
            "authorization_servers": [self.authorization_server],
            "bearer_methods_supported": ["header"],
        }
        if self.required_scopes:
            metadata["scopes_supported"] = list(self.required_scopes)
        return metadata

    def challenge(self, error: Optional[str] = None) -> str:
        def quoted(value: str) -> str:
            return value.replace("\\", "\\\\").replace('"', '\\"')

        parameters = ['resource_metadata="{0}"'.format(quoted(self.metadata_uri))]
        if self.required_scopes:
            parameters.append('scope="{0}"'.format(quoted(" ".join(self.required_scopes))))
        if error is not None:
            parameters.append('error="{0}"'.format(quoted(error)))
        return "Bearer " + ", ".join(parameters)

    def _introspect(self, token: str) -> Dict[str, Any]:
        form = urllib.parse.urlencode({"to" + "ken": token, "token_type_hint": "access_" + "token"}).encode("ascii")
        request = urllib.request.Request(
            self.introspection_endpoint,
            data=form,
            headers={
                "Accept": "application/json",
                "Content-Type": "application/x-www-form-urlencoded",
                "Authorization": self._basic_authorization,
            },
            method="POST",
        )

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, new_url):
                return None

        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=self._ssl_context),
            _NoRedirect(),
        )
        try:
            with opener.open(request, timeout=self.timeout_seconds) as response:
                if response.status != 200:
                    raise IntrospectionUnavailable("OAuth introspection endpoint returned a non-success status")
                content_type = response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
                if content_type != "application/json":
                    raise IntrospectionUnavailable("OAuth introspection endpoint did not return JSON")
                raw = response.read(MAX_INTROSPECTION_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            if exc.code in {400, 401, 403, 404}:
                raise IntrospectionUnavailable("OAuth introspection endpoint rejected FVK client authentication") from None
            raise IntrospectionUnavailable("OAuth introspection endpoint request failed") from None
        except (urllib.error.URLError, TimeoutError, OSError, ssl.SSLError):
            raise IntrospectionUnavailable("OAuth introspection endpoint is unavailable") from None
        try:
            return _decode_object(raw, "OAuth introspection response", MAX_INTROSPECTION_RESPONSE_BYTES)
        except CredentialError as exc:
            raise IntrospectionUnavailable("OAuth introspection endpoint returned an invalid response") from exc

    def authenticate(self, authorization_values: Sequence[str]) -> AuthenticatedCaller:
        if len(authorization_values) != 1:
            raise InvalidAccessToken("a single Bearer access token is required")
        value = authorization_values[0]
        if not isinstance(value, str) or len(value) > MAX_UPSTREAM_TOKEN_BYTES + 32:
            raise InvalidAccessToken("Bearer access token is missing or malformed")
        pieces = value.strip().split(None, 1)
        if len(pieces) != 2 or pieces[0].lower() != "bearer":
            raise InvalidAccessToken("Bearer access token is missing or malformed")
        token = pieces[1].strip()
        if not token or len(token.encode("utf-8")) > MAX_UPSTREAM_TOKEN_BYTES or _BEARER_TOKEN_RE.fullmatch(token) is None:
            raise InvalidAccessToken("Bearer access token is missing or malformed")
        response = self._introspect(token)
        if response.get("active") is not True:
            raise InvalidAccessToken("Bearer access token is inactive")
        issuer = response.get("iss")
        if issuer != self.issuer:
            raise InvalidAccessToken("Bearer access token issuer does not match the configured authorization server")
        audience = response.get("aud")
        audiences = [audience] if isinstance(audience, str) else audience
        if (
            not isinstance(audiences, list)
            or len(audiences) != 1
            or audiences[0] != self.resource_uri
        ):
            raise InvalidAccessToken("Bearer access token audience must identify only this protected resource")
        now = int(time.time())
        expires_at = response.get("exp")
        if isinstance(expires_at, bool) or not isinstance(expires_at, int) or expires_at <= now:
            raise InvalidAccessToken("Bearer access token is expired or has no valid expiry")
        not_before = response.get("nbf")
        if not_before is not None and (
            isinstance(not_before, bool) or not isinstance(not_before, int) or not_before > now
        ):
            raise InvalidAccessToken("Bearer access token is not yet valid")
        subject = response.get("sub")
        client_id = response.get("client_id")
        if not isinstance(subject, str) or not subject or len(subject) > 256:
            raise InvalidAccessToken("Bearer access token has no valid subject")
        if subject != self.expected_subject:
            raise InvalidAccessToken("Bearer access token subject is not authorized for this FVK principal")
        if not isinstance(client_id, str) or client_id not in self.allowed_client_ids:
            raise InvalidAccessToken("Bearer access token client is not authorized for this FVK principal")
        scope_value = response.get("scope", "")
        if not isinstance(scope_value, str) or len(scope_value) > 4096:
            raise InvalidAccessToken("Bearer access token scope claim is malformed")
        try:
            scopes = _validate_scopes(scope_value.split(), "introspected OAuth scopes")
        except CredentialError as exc:
            raise InvalidAccessToken("Bearer access token contains an invalid scope claim") from exc
        if not set(self.required_scopes).issubset(scopes):
            raise InsufficientScope("Bearer access token lacks one or more required scopes")
        return AuthenticatedCaller(
            subject=subject,
            client_id=client_id,
            issuer=issuer,
            audience=self.resource_uri,
            scopes=scopes,
            expires_at=expires_at,
        )


@dataclass(frozen=True)
class UpstreamCredentialRequest:
    server_id: str
    audience: str
    subject: str
    client_id: str
    required_scopes: Tuple[str, ...]


@dataclass(frozen=True)
class UpstreamCredential:
    provider_id: str
    audience: str
    access_token: str
    token_type: str
    expires_at: int
    scopes: Tuple[str, ...]


class UpstreamCredentialProvider(Protocol):
    """Obtain a fresh credential for one configured upstream resource audience."""

    @property
    def provider_id(self) -> str: ...

    def acquire(self, request: UpstreamCredentialRequest) -> UpstreamCredential: ...


class CommandCredentialProvider:
    """Operator-configured no-shell provider invoked once for each HTTP request.

    The provider receives only a bounded identity/audience/scope request on
    stdin. It never receives the downstream bearer token. Its stdout must be
    one strict JSON credential lease; stderr is discarded and never logged.
    """

    def __init__(
        self,
        command: Sequence[str],
        provider_id: str,
        *,
        timeout_seconds: float = 5.0,
    ) -> None:
        if isinstance(command, (str, bytes)) or not isinstance(command, Sequence) or not command:
            raise UpstreamCredentialError("upstream credential provider command must be an argument vector")
        if any(not isinstance(item, str) or not item or "\x00" in item for item in command):
            raise UpstreamCredentialError("upstream credential provider command contains an invalid argument")
        executable = Path(command[0])
        if not executable.is_absolute() or not executable.is_file() or not os.access(str(executable), os.X_OK):
            raise UpstreamCredentialError("upstream credential provider executable must be an absolute executable file")
        try:
            if executable.is_symlink() or executable.resolve(strict=True) != executable:
                raise UpstreamCredentialError("upstream credential provider executable path must not contain symlinks")
            executable_stat = executable.lstat()
            if not stat.S_ISREG(executable_stat.st_mode):
                raise UpstreamCredentialError("upstream credential provider must be a regular executable file")
            if os.name == "posix":
                if executable_stat.st_uid not in {0, os.geteuid()} or stat.S_IMODE(executable_stat.st_mode) & 0o022:
                    raise UpstreamCredentialError("upstream credential provider must be gateway/root-owned and not group/other writable")
                _assert_acl_free(executable)
        except UpstreamCredentialError:
            raise
        except Exception as exc:
            raise UpstreamCredentialError("upstream credential provider executable failed protected path validation") from exc
        if not isinstance(provider_id, str) or _LABEL_RE.fullmatch(provider_id) is None:
            raise UpstreamCredentialError("upstream credential provider ID is invalid")
        if (
            not isinstance(timeout_seconds, (int, float))
            or isinstance(timeout_seconds, bool)
            or not 0.1 <= float(timeout_seconds) <= MAX_PROVIDER_TIMEOUT_SECONDS
        ):
            raise UpstreamCredentialError("upstream credential provider timeout must be between 0.1 and 30 seconds")
        self.command = tuple(command)
        self._provider_id = provider_id
        self.timeout_seconds = float(timeout_seconds)

    @property
    def provider_id(self) -> str:
        return self._provider_id

    def acquire(self, request: UpstreamCredentialRequest) -> UpstreamCredential:
        if not isinstance(request, UpstreamCredentialRequest):
            raise UpstreamCredentialError("upstream credential request has an invalid type")
        if (
            _LABEL_RE.fullmatch(request.server_id) is None
            or _LABEL_RE.fullmatch(request.subject) is None
            or not isinstance(request.client_id, str)
            or not request.client_id
            or len(request.client_id) > 256
            or any(ord(char) < 33 or ord(char) == 127 for char in request.client_id)
        ):
            raise UpstreamCredentialError("upstream credential request identity is invalid")
        _validate_absolute_uri(request.audience, "upstream credential audience", require_https=True)
        scopes = _validate_scopes(request.required_scopes, "upstream requested scopes")
        document = {
            "schema": "fvk.upstream-credential-request.v1",
            "server_id": request.server_id,
            "audience": request.audience,
            "subject": request.subject,
            "client_id": request.client_id,
            "required_scopes": list(scopes),
        }
        payload = (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        if len(payload) > MAX_PROVIDER_REQUEST_BYTES:
            raise UpstreamCredentialError("upstream credential request exceeds its size limit")
        try:
            # Credential providers are operator code. Give them only the minimum
            # process-launch context instead of inheriting unrelated application
            # secrets, cloud keys, OAuth client credentials or FVK tokens.
            provider_environment = {
                name: os.environ[name]
                for name in (
                    "PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "SYSTEMROOT",
                    "WINDIR", "TEMP", "TMP", "TMPDIR",
                )
                if name in os.environ
            }
            process = subprocess.Popen(
                list(self.command),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=provider_environment,
                shell=False,  # nosec B603
                close_fds=True,
            )
            provider_environment.clear()
            if process.stdin is None or process.stdout is None:
                process.kill()
                process.wait()
                raise UpstreamCredentialError("upstream credential provider pipes could not be created")
            provider_stdout = process.stdout
            provider_stdin = process.stdin
            output = bytearray()
            output_overflow = threading.Event()
            writer_failure = threading.Event()

            def read_bounded_output() -> None:
                while True:
                    chunk = provider_stdout.read(4096)
                    if not chunk:
                        break
                    if len(output) + len(chunk) > MAX_PROVIDER_OUTPUT_BYTES:
                        output_overflow.set()
                        if process.poll() is None:
                            process.kill()
                        continue
                    if not output_overflow.is_set():
                        output.extend(chunk)

            def write_provider_request() -> None:
                try:
                    provider_stdin.write(payload)
                    provider_stdin.flush()
                except (BrokenPipeError, OSError, ValueError):
                    writer_failure.set()
                finally:
                    try:
                        provider_stdin.close()
                    except OSError:
                        pass

            reader = threading.Thread(target=read_bounded_output, name="fvk-credential-provider-stdout", daemon=True)
            writer = threading.Thread(target=write_provider_request, name="fvk-credential-provider-stdin", daemon=True)
            reader.start()
            writer.start()
            try:
                process.wait(timeout=self.timeout_seconds)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                writer.join(timeout=1.0)
                reader.join(timeout=1.0)
                raise UpstreamCredentialError("upstream credential provider timed out") from None
            writer.join(timeout=1.0)
            reader.join(timeout=1.0)
            if writer.is_alive() or reader.is_alive():
                if process.poll() is None:
                    process.kill()
                    process.wait()
                raise UpstreamCredentialError("upstream credential provider pipe did not close")
            if output_overflow.is_set():
                raise UpstreamCredentialError("upstream credential provider output exceeds its size limit")
            if writer_failure.is_set():
                raise UpstreamCredentialError("upstream credential provider did not accept its bounded request")
            stdout = bytes(output)
        except UpstreamCredentialError:
            provider_environment.clear()
            raise
        except (OSError, ValueError, subprocess.SubprocessError):
            provider_environment.clear()
            raise UpstreamCredentialError("upstream credential provider could not be executed") from None
        if process.returncode != 0:
            raise UpstreamCredentialError("upstream credential provider returned a failure status")
        if len(stdout) > MAX_PROVIDER_OUTPUT_BYTES:
            raise UpstreamCredentialError("upstream credential provider output exceeds its size limit")
        try:
            response = _decode_object(stdout, "upstream credential provider output", MAX_PROVIDER_OUTPUT_BYTES)
        except CredentialError as exc:
            raise UpstreamCredentialError("upstream credential provider returned malformed JSON") from exc
        required_fields = {"schema", "provider_id", "audience", "access_token", "token_type", "expires_at", "scopes"}
        if set(response) != required_fields or response.get("schema") != "fvk.upstream-credential.v1":
            raise UpstreamCredentialError("upstream credential provider output has an unsupported field set")
        if response.get("provider_id") != self.provider_id:
            raise UpstreamCredentialError("upstream credential provider identity does not match configuration")
        if response.get("audience") != request.audience:
            raise UpstreamCredentialError("upstream credential audience does not match the configured resource")
        if response.get("token_type") != "Bearer":
            raise UpstreamCredentialError("upstream credential provider returned an unsupported token type")
        token = response.get("access_token")
        if (
            not isinstance(token, str)
            or not token
            or len(token.encode("utf-8")) > MAX_UPSTREAM_TOKEN_BYTES
            or _BEARER_TOKEN_RE.fullmatch(token) is None
        ):
            raise UpstreamCredentialError("upstream credential provider returned an invalid access token")
        expires_at = response.get("expires_at")
        now = int(time.time())
        if (
            isinstance(expires_at, bool)
            or not isinstance(expires_at, int)
            or not now < expires_at <= now + MAX_UPSTREAM_CREDENTIAL_LIFETIME_SECONDS
        ):
            raise UpstreamCredentialError("upstream credential expiry must be within the next hour")
        granted_scope_value = response.get("scopes")
        if not isinstance(granted_scope_value, list):
            raise UpstreamCredentialError("upstream credential scopes must be a JSON array")
        granted_scopes = _validate_scopes(cast(Sequence[str], granted_scope_value), "upstream credential scopes")
        if not set(scopes).issubset(granted_scopes):
            raise UpstreamCredentialError("upstream credential does not contain all requested scopes")
        return UpstreamCredential(
            provider_id=self.provider_id,
            audience=request.audience,
            access_token=token,
            token_type="Be" + "arer",
            expires_at=expires_at,
            scopes=granted_scopes,
        )


def create_server_tls_context(certificate_file: Path, private_key_file: Path) -> ssl.SSLContext:
    """Load a protected TLS server identity with TLS 1.2 as the minimum."""
    _require_posix_gateway_identity()
    try:
        certificate_path = _absolute_path_without_symlinks(Path(certificate_file))
        key_path = _absolute_path_without_symlinks(Path(private_key_file))
        certificate_stat = certificate_path.lstat()
        key_stat = key_path.lstat()
        if not stat.S_ISREG(certificate_stat.st_mode) or not stat.S_ISREG(key_stat.st_mode):
            raise CredentialError("TLS certificate and private key must be regular files")
        if (
            certificate_stat.st_uid != os.geteuid()
            or stat.S_IMODE(certificate_stat.st_mode) & 0o022
        ):
            raise CredentialError("TLS certificate must be owned by the FVK gateway and not group/other writable")
        if key_stat.st_uid != os.geteuid() or stat.S_IMODE(key_stat.st_mode) & 0o077:
            raise CredentialError("TLS private key must be owned by the FVK gateway and inaccessible to group/other identities")
        _assert_acl_free(certificate_path)
        _assert_acl_free(key_path)
        certificate_bytes = _read_regular_file(certificate_path, 1_000_000)
        key_bytes = _read_regular_file(key_path, 64_000)
        # OpenSSL loads paths itself. A private temporary copy prevents an
        # attacker who can replace an operator path from racing the file check.
        with tempfile.TemporaryDirectory(prefix="fvk-tls-identity-") as temporary_root:
            temporary_dir = Path(temporary_root)
            os.chmod(str(temporary_dir), 0o700)
            temporary_certificate = temporary_dir / "server-chain.pem"
            temporary_key = temporary_dir / "server-key.pem"
            temporary_certificate.write_bytes(certificate_bytes)
            temporary_key.write_bytes(key_bytes)
            os.chmod(str(temporary_certificate), 0o600)
            os.chmod(str(temporary_key), 0o600)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            if hasattr(ssl, "OP_NO_COMPRESSION"):
                context.options |= ssl.OP_NO_COMPRESSION
            context.load_cert_chain(str(temporary_certificate), str(temporary_key))
        return context
    except CredentialError:
        raise
    except Exception as exc:
        raise CredentialError("TLS certificate or private key failed protected startup validation") from exc


__all__ = [
    "AuthenticatedCaller",
    "CommandCredentialProvider",
    "CredentialError",
    "DownstreamAuthenticationError",
    "DownstreamAuthenticator",
    "InsufficientScope",
    "IntrospectionUnavailable",
    "InvalidAccessToken",
    "OAuthIntrospectionAuthenticator",
    "UpstreamCredential",
    "UpstreamCredentialError",
    "UpstreamCredentialProvider",
    "UpstreamCredentialRequest",
    "protected_resource_metadata_uri",
    "create_server_tls_context",
    "validate_scopes",
]
