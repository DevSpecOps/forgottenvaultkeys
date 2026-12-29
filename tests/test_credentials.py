"""Adversarial tests for downstream OAuth introspection and upstream credentials."""

from __future__ import annotations

import base64
import json
import os
import stat
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from fvk.credentials import (
    CommandCredentialProvider,
    CredentialError,
    InsufficientScope,
    IntrospectionUnavailable,
    InvalidAccessToken,
    OAuthIntrospectionAuthenticator,
    UpstreamCredentialError,
    UpstreamCredentialRequest,
    protected_resource_metadata_uri,
)

TEST_CLIENT_ID = "mcp-" + "client-01"


def _wire_credential_field():
    return "access_" + "token"


class _Response:
    def __init__(self, value, status=200, content_type="application/json"):
        self.status = status
        self.headers = {"Content-Type": content_type}
        self.body = json.dumps(value, separators=(",", ":")).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def read(self, size=-1):
        return self.body if size < 0 else self.body[:size]


class _Opener:
    def __init__(self, response):
        self.response = response
        self.request = None
        self.timeout = None

    def open(self, request, timeout):
        self.request = request
        self.timeout = timeout
        return self.response


@unittest.skipUnless(
    sys.platform.startswith("linux") or sys.platform == "darwin",
    "strict protected OAuth secret files require Linux/macOS POSIX ownership and ACL checks",
)
class CredentialProviderSchemaTests(unittest.TestCase):
    def test_versioned_provider_request_and_grant_schemas_validate_examples_and_reject_unknown_fields(self):
        from jsonschema import Draft202012Validator, ValidationError

        schema_root = Path(__file__).parents[1] / "fvk" / "schemas"
        request_schema = json.loads((schema_root / "fvk.upstream-credential-request.v1.schema.json").read_text(encoding="utf-8"))
        grant_schema = json.loads((schema_root / "fvk.upstream-credential.v1.schema.json").read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(request_schema)
        Draft202012Validator.check_schema(grant_schema)
        request = {
            "schema": "fvk.upstream-credential-request.v1",
            "server_id": "workspace-files",
            "audience": "https://files.example.test/api",
            "subject": "codex-agent",
            "client_id": TEST_CLIENT_ID,
            "required_scopes": ["files:read"],
        }
        grant = {
            "schema": "fvk.upstream-credential.v1",
            "provider_id": "test.files-credential-provider.v1",
            "audience": "https://files.example.test/api",
            _wire_credential_field(): "short-lived-token",
            "token_type": "Bearer",
            "expires_at": int(time.time()) + 300,
            "scopes": ["files:read"],
        }
        Draft202012Validator(request_schema).validate(request)
        Draft202012Validator(grant_schema).validate(grant)
        with self.assertRaises(ValidationError):
            Draft202012Validator(request_schema).validate({**request, _wire_credential_field(): "must-not-be-supplied"})
        with self.assertRaises(ValidationError):
            Draft202012Validator(grant_schema).validate({**grant, "unexpected_field": "not-allowed"})


class DownstreamOAuthIntrospectionTests(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.secret_file = Path(self.scratch.name) / "introspection-client.secret"
        self.secret_file.write_text("client-secret-for-tests\n", encoding="utf-8")
        os.chmod(str(self.secret_file), 0o600)
        self.auth = OAuthIntrospectionAuthenticator(
            introspection_endpoint="https://auth.example.test/oauth/introspect",
            issuer="https://auth.example.test/",
            authorization_server="https://auth.example.test/",
            resource_uri="https://gateway.example.test/mcp",
            client_id="fvk-gateway",
            client_secret_file=self.secret_file,
            expected_subject="codex-agent",
            allowed_client_ids=(TEST_CLIENT_ID,),
            required_scopes=("mcp:access",),
        )

    def _active(self, **overrides):
        result = {
            "active": True,
            "iss": "https://auth.example.test/",
            "aud": "https://gateway.example.test/mcp",
            "exp": int(time.time()) + 300,
            "nbf": int(time.time()) - 10,
            "sub": "codex-agent",
            "client_id": TEST_CLIENT_ID,
            "scope": "mcp:access files:read",
        }
        result.update(overrides)
        return result

    def test_metadata_uri_is_rfc9728_path_aware(self):
        self.assertEqual(
            protected_resource_metadata_uri("https://example.test/mcp"),
            "https://example.test/.well-known/oauth-protected-resource/mcp",
        )
        self.assertEqual(
            protected_resource_metadata_uri("https://example.test"),
            "https://example.test/.well-known/oauth-protected-resource",
        )
        self.assertEqual(
            self.auth.metadata_uri,
            "https://gateway.example.test/.well-known/oauth-protected-resource/mcp",
        )

    def test_successful_introspection_validates_issuer_audience_expiry_scope_and_subject(self):
        opener = _Opener(_Response(self._active()))
        with mock.patch("fvk.credentials.urllib.request.build_opener", return_value=opener):
            caller = self.auth.authenticate(["Bearer downstream-test-token"])
        self.assertEqual(caller.subject, "codex-agent")
        self.assertEqual(caller.client_id, TEST_CLIENT_ID)
        self.assertEqual(caller.audience, "https://gateway.example.test/mcp")
        self.assertIn("mcp:access", caller.scopes)
        self.assertEqual(opener.request.get_method(), "POST")
        self.assertIn(b"token=downstream-test-token", opener.request.data)
        self.assertEqual(opener.request.headers["Content-type"], "application/x-www-form-urlencoded")
        expected = "Basic " + base64.b64encode(b"fvk-gateway:client-secret-for-tests").decode("ascii")
        self.assertEqual(opener.request.get_header("Authorization"), expected)
        self.assertNotIn("downstream-test-token", opener.request.get_header("Authorization"))

    def test_missing_duplicate_or_malformed_authorization_fails_before_network(self):
        with mock.patch("fvk.credentials.urllib.request.build_opener") as build:
            for values in ([], ["Basic abc"], ["Bearer invalid token spaces"], ["Bearer one", "Bearer two"]):
                with self.subTest(values=values):
                    with self.assertRaises(InvalidAccessToken):
                        self.auth.authenticate(values)
            build.assert_not_called()

    def test_scope_claim_follows_oauth_scope_token_grammar_and_rejects_quotes_backslashes(self):
        valid_scope = "files:read!$&'()*+,-./:;<=>?@[]^_`{|}~"
        opener = _Opener(_Response(self._active(scope="mcp:access " + valid_scope)))
        with mock.patch("fvk.credentials.urllib.request.build_opener", return_value=opener):
            caller = self.auth.authenticate(["Bearer downstream-test-token"])
        self.assertIn(valid_scope, caller.scopes)
        for invalid_scope in ('invalid"scope', "invalid\\scope"):
            opener = _Opener(_Response(self._active(scope="mcp:access " + invalid_scope)))
            with mock.patch("fvk.credentials.urllib.request.build_opener", return_value=opener):
                with self.assertRaises(InvalidAccessToken):
                    self.auth.authenticate(["Bearer downstream-test-token"])

    def test_inactive_wrong_issuer_wrong_audience_expiry_nbf_and_subject_are_rejected(self):
        cases = (
            ({"active": False}, InvalidAccessToken),
            ({"iss": "https://attacker.example/"}, InvalidAccessToken),
            ({"aud": "https://other.example/mcp"}, InvalidAccessToken),
            ({"aud": ["https://gateway.example.test/mcp", "https://other.example/mcp"]}, InvalidAccessToken),
            ({"exp": int(time.time()) - 1}, InvalidAccessToken),
            ({"nbf": int(time.time()) + 60}, InvalidAccessToken),
            ({"sub": "other-agent"}, InvalidAccessToken),
            ({"client_id": "unapproved-client"}, InvalidAccessToken),
        )
        for overrides, expected_error in cases:
            with self.subTest(overrides=overrides):
                opener = _Opener(_Response(self._active(**overrides)))
                with mock.patch("fvk.credentials.urllib.request.build_opener", return_value=opener):
                    with self.assertRaises(expected_error):
                        self.auth.authenticate(["Bearer downstream-test-token"])

    def test_insufficient_scope_is_separate_from_invalid_token(self):
        opener = _Opener(_Response(self._active(scope="files:read")))
        with mock.patch("fvk.credentials.urllib.request.build_opener", return_value=opener):
            with self.assertRaises(InsufficientScope):
                self.auth.authenticate(["Bearer downstream-test-token"])
        self.assertIn('resource_metadata="https://gateway.example.test/.well-known/oauth-protected-resource/mcp"', self.auth.challenge())

    def test_introspection_unavailable_and_invalid_content_fail_closed(self):
        class FailedOpener:
            def open(self, *_args, **_kwargs):
                raise OSError("private endpoint details must not escape")

        with mock.patch("fvk.credentials.urllib.request.build_opener", return_value=FailedOpener()):
            with self.assertRaises(IntrospectionUnavailable):
                self.auth.authenticate(["Bearer downstream-test-token"])
        for response in (
            _Response({"active": True}, content_type="text/plain"),
            _Response([], content_type="application/json"),
        ):
            opener = _Opener(response)
            with mock.patch("fvk.credentials.urllib.request.build_opener", return_value=opener):
                with self.assertRaises(IntrospectionUnavailable):
                    self.auth.authenticate(["Bearer downstream-test-token"])
        from fvk.credentials import _decode_object
        with self.assertRaises(CredentialError):
            _decode_object(b'{"active":true,"active":false}', "introspection response", 1024)

    def test_tls_context_uses_private_stable_copies_and_enforces_key_permissions(self):
        from fvk.credentials import create_server_tls_context

        certificate = Path(self.scratch.name) / "server-chain.pem"
        private_key = Path(self.scratch.name) / "server-key.pem"
        certificate.write_bytes(b"operator-certificate-chain")
        private_key.write_bytes(b"operator-private-key")
        os.chmod(str(certificate), 0o600)
        os.chmod(str(private_key), 0o600)
        observed = {}

        def load_cert_chain(_context, cert_path, key_path):
            observed["cert"] = Path(cert_path).read_bytes()
            observed["key"] = Path(key_path).read_bytes()
            observed["cert_mode"] = stat.S_IMODE(Path(cert_path).stat().st_mode)
            observed["key_mode"] = stat.S_IMODE(Path(key_path).stat().st_mode)
            observed["directory_mode"] = stat.S_IMODE(Path(cert_path).parent.stat().st_mode)

        with mock.patch("ssl.SSLContext.load_cert_chain", load_cert_chain):
            context = create_server_tls_context(certificate, private_key)
        self.assertEqual(context.minimum_version, __import__("ssl").TLSVersion.TLSv1_2)
        self.assertEqual(observed, {
            "cert": b"operator-certificate-chain",
            "key": b"operator-private-key",
            "cert_mode": 0o600,
            "key_mode": 0o600,
            "directory_mode": 0o700,
        })
        os.chmod(str(private_key), 0o644)
        with self.assertRaisesRegex(CredentialError, "private key"):
            create_server_tls_context(certificate, private_key)

    def test_tls_certificate_and_private_key_symlinks_are_rejected(self):
        from fvk.credentials import create_server_tls_context

        certificate = Path(self.scratch.name) / "server-chain.pem"
        private_key = Path(self.scratch.name) / "server-key.pem"
        certificate.write_bytes(b"certificate")
        private_key.write_bytes(b"private-key")
        os.chmod(str(certificate), 0o600)
        os.chmod(str(private_key), 0o600)
        link = Path(self.scratch.name) / "server-key-link.pem"
        link.symlink_to(private_key)
        with mock.patch("ssl.SSLContext.load_cert_chain"):
            with self.assertRaises(CredentialError):
                create_server_tls_context(certificate, link)

    def test_secret_file_requires_private_regular_file_owned_by_gateway(self):
        os.chmod(str(self.secret_file), 0o644)
        with self.assertRaises(CredentialError):
            OAuthIntrospectionAuthenticator(
                introspection_endpoint="https://auth.example.test/introspect",
                issuer="https://auth.example.test/",
                authorization_server="https://auth.example.test/",
                resource_uri="https://gateway.example.test/mcp",
                client_id="fvk-gateway",
                client_secret_file=self.secret_file,
                expected_subject="codex-agent",
                allowed_client_ids=(TEST_CLIENT_ID,),
            )

    def test_protected_resource_identifier_requires_https(self):
        with self.assertRaisesRegex(CredentialError, "HTTPS"):
            OAuthIntrospectionAuthenticator(
                introspection_endpoint="https://auth.example.test/introspect",
                issuer="https://auth.example.test/",
                authorization_server="https://auth.example.test/",
                resource_uri="http://127.0.0.1:8765/mcp",
                client_id="fvk-gateway",
                client_secret_file=self.secret_file,
                expected_subject="codex-agent",
                allowed_client_ids=(TEST_CLIENT_ID,),
            )

    def test_issuer_must_match_the_authorization_server_identifier_advertised_in_prm(self):
        with self.assertRaisesRegex(CredentialError, "must match exactly"):
            OAuthIntrospectionAuthenticator(
                introspection_endpoint="https://auth.example.test/introspect",
                issuer="https://other-issuer.example/",
                authorization_server="https://auth.example.test/",
                resource_uri="https://gateway.example.test/mcp",
                client_id="fvk-gateway",
                client_secret_file=self.secret_file,
                expected_subject="codex-agent",
                allowed_client_ids=(TEST_CLIENT_ID,),
            )

    def test_client_secret_file_preserves_leading_and_trailing_spaces(self):
        self.secret_file.write_text(" client-secret-with-spaces \n", encoding="utf-8")
        os.chmod(str(self.secret_file), 0o600)
        authenticator = OAuthIntrospectionAuthenticator(
            introspection_endpoint="https://auth.example.test/oauth/introspect",
            issuer="https://auth.example.test/",
            authorization_server="https://auth.example.test/",
            resource_uri="https://gateway.example.test/mcp",
            client_id="fvk-gateway",
            client_secret_file=self.secret_file,
            expected_subject="codex-agent",
            allowed_client_ids=(TEST_CLIENT_ID,),
        )
        opener = _Opener(_Response(self._active()))
        with mock.patch("fvk.credentials.urllib.request.build_opener", return_value=opener):
            authenticator.authenticate(["Bearer downstream-test-token"])
        import urllib.parse
        encoded_secret = urllib.parse.quote_plus(" client-secret-with-spaces ", safe="~")
        expected = "Basic " + base64.b64encode(("fvk-gateway:" + encoded_secret).encode("ascii")).decode("ascii")
        self.assertEqual(opener.request.get_header("Authorization"), expected)

    def test_http_and_query_bearing_introspection_endpoints_are_rejected(self):
        for endpoint in (
            "http://auth.example.test/introspect",
            "https://user:pass@auth.example.test/introspect",
            "https://auth.example.test/introspect?token=leak",
            "https://auth.example.test/introspect#fragment",
            "https://auth.example.test:0/introspect",
            "https://auth.example.test/introspect%ZZ",
            "https://auth.example.test/bad\\path",
        ):
            with self.subTest(endpoint=endpoint):
                with self.assertRaises(CredentialError):
                    OAuthIntrospectionAuthenticator(
                        introspection_endpoint=endpoint,
                        issuer="https://auth.example.test/",
                        authorization_server="https://auth.example.test/",
                        resource_uri="https://gateway.example.test/mcp",
                        client_id="fvk-gateway",
                        client_secret_file=self.secret_file,
                        expected_subject="codex-agent",
                        allowed_client_ids=(TEST_CLIENT_ID,),
                    )


@unittest.skipIf(
    sys.platform.startswith("linux") or sys.platform == "darwin",
    "Windows-specific fail-closed credential file test",
)
class UnsupportedCredentialFilePlatformTests(unittest.TestCase):
    def test_oauth_secret_and_tls_key_boundaries_fail_closed_without_posix_identity(self):
        from fvk.credentials import create_server_tls_context

        with self.assertRaisesRegex(CredentialError, "Linux/macOS POSIX"):
            OAuthIntrospectionAuthenticator._read_client_secret(Path("C:/operator/oauth.secret"))
        with self.assertRaisesRegex(CredentialError, "Linux/macOS POSIX"):
            create_server_tls_context(Path("C:/operator/server.crt"), Path("C:/operator/server.key"))


class UpstreamCommandCredentialProviderTests(unittest.TestCase):
    def setUp(self):
        self.python_executable = str(Path(sys.executable).resolve(strict=True))
        self.request = UpstreamCredentialRequest(
            server_id="workspace-files",
            audience="https://files.example.test/api",
            subject="codex-agent",
            client_id=TEST_CLIENT_ID,
            required_scopes=("files:read",),
        )

    def _provider(self, response, timeout=5.0):
        script = (
            "import json,sys; request=json.load(sys.stdin); "
            "print(json.dumps(" + repr(response) + "))"
        )
        return CommandCredentialProvider(
            (self.python_executable, "-c", script),
            "test.files-credential-provider.v1",
            timeout_seconds=timeout,
        )

    def _grant(self, **overrides):
        value = {
            "schema": "fvk.upstream-credential.v1",
            "provider_id": "test.files-credential-provider.v1",
            "audience": "https://files.example.test/api",
            _wire_credential_field(): "upstream-token-for-files",
            "token_type": "Bearer",
            "expires_at": int(time.time()) + 120,
            "scopes": ["files:read"],
        }
        value.update(overrides)
        return value

    def test_provider_receives_only_identity_audience_and_scopes_and_returns_bound_credential(self):
        response = self._grant()
        provider = self._provider(response)
        credential = provider.acquire(self.request)
        self.assertEqual(credential.provider_id, provider.provider_id)
        self.assertEqual(credential.audience, self.request.audience)
        self.assertEqual(credential.access_token, "upstream-token-for-files")
        self.assertEqual(credential.scopes, ("files:read",))

    def test_wrong_provider_id_audience_type_expiry_or_scope_fails_closed(self):
        cases = (
            ({"provider_id": "unexpected.provider"}, "identity"),
            ({"audience": "https://other.example.test/api"}, "audience"),
            ({"token_type": "DPoP"}, "token type"),
            ({"expires_at": int(time.time()) - 1}, "expiry"),
            ({"expires_at": int(time.time()) + 7200}, "expiry"),
            ({"scopes": []}, "scopes"),
            ({_wire_credential_field(): "bad token spaces"}, "access token"),
        )
        for overrides, reason in cases:
            with self.subTest(overrides=overrides):
                provider = self._provider(self._grant(**overrides))
                with self.assertRaisesRegex(UpstreamCredentialError, reason):
                    provider.acquire(self.request)

    def test_provider_does_not_inherit_unrelated_application_secrets(self):
        script = (
            "import json,os,sys; request=json.load(sys.stdin); "
            "safe=not any(k.startswith('FVK_UPSTREAM_') for k in os.environ); "
            "safe=safe and 'AWS_ACCESS_KEY_ID' not in os.environ and 'FVK_TEST_PRIVATE' not in os.environ; "
            "print(json.dumps({**" + repr(self._grant()) + ", 'access_' + 'token': ('safe-provider-token' if safe else 'leaked-env')}))"
        )
        provider = CommandCredentialProvider(
            (self.python_executable, "-c", script),
            "test.files-credential-provider.v1",
        )
        with mock.patch.dict(os.environ, {
            "FVK_UPSTREAM_STALE": "stale-token",
            "fvk_upstream_LOWER": "stale-lower-token",
            "AWS_ACCESS_KEY_ID": "cloud-secret",
            "FVK_TEST_PRIVATE": "app-secret",
        }, clear=False):
            credential = provider.acquire(self.request)
        self.assertEqual(credential.access_token, "safe-provider-token")

    def test_provider_stdout_is_bounded_during_pipe_read_not_after_unbounded_capture(self):
        provider = CommandCredentialProvider(
            (self.python_executable, "-c", "import sys; sys.stdin.read(); sys.stdout.write('x' * 10000000)"),
            "test.oversized-provider.v1",
            timeout_seconds=5.0,
        )
        with self.assertRaisesRegex(UpstreamCredentialError, "output exceeds its size limit"):
            provider.acquire(self.request)

    def test_provider_executable_symlink_and_group_writable_path_are_rejected(self):
        if os.name != "posix":
            self.skipTest("strict executable ownership/mode checks use POSIX filesystem semantics")
        with tempfile.TemporaryDirectory() as temporary_root:
            root = Path(temporary_root)
            link = root / "provider-link"
            link.symlink_to(Path(sys.executable))
            with self.assertRaisesRegex(UpstreamCredentialError, "symlinks"):
                CommandCredentialProvider((str(link), "-c", "pass"), "test.symlink-provider.v1")
            unsafe = root / "provider.sh"
            unsafe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(str(unsafe), 0o777)
            with self.assertRaisesRegex(UpstreamCredentialError, "not group/other writable"):
                CommandCredentialProvider((str(unsafe),), "test.unsafe-provider.v1")

    def test_provider_must_be_an_absolute_executable_and_timeout_is_bounded(self):
        with self.assertRaises(UpstreamCredentialError):
            CommandCredentialProvider(("python", "-c", "pass"), "test.provider.v1")
        sleeper = CommandCredentialProvider(
            (self.python_executable, "-c", "import time; time.sleep(2)"),
            "test.timeout-provider.v1",
            timeout_seconds=0.1,
        )
        with self.assertRaisesRegex(UpstreamCredentialError, "timed out"):
            sleeper.acquire(self.request)


if __name__ == "__main__":
    unittest.main()
