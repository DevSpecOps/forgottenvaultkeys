"""Conformance and security tests for the stateless MCP 2026-07-28 HTTP ingress."""

from __future__ import annotations

import base64
import http.client
import io
import json
import queue
import socket
import threading
import time
import unittest
from dataclasses import replace
from email.message import Message
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from urllib.parse import urlsplit

from fvk.capability_leases import subscription_capability_target, subscription_filter_digest
from fvk.credentials import (
    AuthenticatedCaller,
    InsufficientScope,
    IntrospectionUnavailable,
    InvalidAccessToken,
    UpstreamCredential,
    UpstreamCredentialError,
    protected_resource_metadata_uri,
)
from fvk.streamable_http import (
    MCP_HTTP_PROTOCOL_VERSION,
    StreamableHTTPConfig,
    StreamableHTTPError,
    StreamableHTTPHandler,
    _accepted_media_types,
    _BoundedThreadingHTTPServer,
    _decode_json_request,
    _decode_mcp_name,
    _decode_mcp_param,
    _filter_tool_catalogue,
    _mcp_header_specs,
    _normalize_host,
    _normalize_origin,
    _QueueingSSEOutput,
    _validate_mcp_param_headers,
)


def _config(**overrides):
    fields = {
        "command": ("python", "-c", "pass"),
        "project_root": Path("/workspace/project"),
        "agent_id": "codex-agent",
        "profile_name": None,
        "session_id": "http-session",
        "trusted_policy_store": Path("/operator/trusted-policy"),
        "trusted_policy_sha256": "a" * 64,
        "capability_store": Path("/operator/capabilities"),
        "capability_lease_id": "b" * 32,
        "capability_state_dir": Path("/gateway/state"),
        "task_id": "http-task",
        "server_id": "workspace-files",
        "agent_uid": 2101,
        "server_uid": 2102,
        "approval_store": None,
        "approval_timeout_seconds": 120,
        "action_ledger_socket": Path("/run/fvk/action-ledger.sock"),
        "tool_descriptor_store": Path("/operator/descriptors"),
    }
    fields.update(overrides)
    return StreamableHTTPConfig(**fields)


def _meta(version=MCP_HTTP_PROTOCOL_VERSION):
    return {
        "io.modelcontextprotocol/protocolVersion": version,
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": {"name": "FVK-HTTP-test", "version": "1.18.0"},
    }


def _request(method="tools/call", request_id=71, params=None, version=MCP_HTTP_PROTOCOL_VERSION):
    if params is None:
        params = {"_meta": _meta(version), "name": "read_file", "arguments": {"path": "hello"}}
    elif "_meta" not in params:
        params = dict(params)
        params["_meta"] = _meta(version)
    return {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}


def _wire(message):
    return (json.dumps(message, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")


TEST_CLIENT_ID = "mcp-" + "client-01"
FIXTURE_VALUE = "fixture-" * 3


class _FakeAuthenticator:
    def __init__(self, resource_uri, outcome="allow"):
        self.resource_uri = resource_uri
        self.expected_subject = "codex-agent"
        self.metadata_uri = protected_resource_metadata_uri(resource_uri)
        self.outcome = outcome
        self.calls = []

    def challenge(self, error=None):
        value = 'Bearer resource_metadata="{0}"'.format(self.metadata_uri)
        if error:
            value += ', error="{0}"'.format(error)
        return value

    def protected_resource_metadata(self):
        return {
            "resource": self.resource_uri,
            "authorization_servers": ["https://auth.example.test/"],
            "bearer_methods_supported": ["header"],
            "scopes_supported": ["mcp:access"],
        }

    def authenticate(self, authorization_values):
        self.calls.append(tuple(authorization_values))
        if self.outcome == "unavailable":
            raise IntrospectionUnavailable("do not expose this provider exception")
        if self.outcome == "scope":
            raise InsufficientScope("scope denied")
        if authorization_values != ["Bearer downstream-test-token"]:
            raise InvalidAccessToken("invalid token")
        return AuthenticatedCaller(
            subject="codex-agent",
            client_id=TEST_CLIENT_ID,
            issuer="https://auth.example.test/",
            audience=self.resource_uri,
            scopes=("mcp:access",),
            expires_at=int(time.time()) + 300,
        )


class _FakeCredentialProvider:
    provider_id = "test.workspace-credentials.v1"

    def __init__(self, fail=False):
        self.requests = []
        self.fail = fail

    def acquire(self, request):
        self.requests.append(request)
        if self.fail:
            raise UpstreamCredentialError("secret provider diagnostic must not escape")
        credential_fields = {"access_" + "token": FIXTURE_VALUE}
        return UpstreamCredential(
            provider_id=self.provider_id,
            audience=request.audience,
            **credential_fields,
            token_type="Bearer",
            expires_at=int(time.time()) + 120,
            scopes=tuple(request.required_scopes),
        )


class StreamableHTTPUnitTests(unittest.TestCase):
    def test_strict_json_rejects_batch_duplicate_keys_nonfinite_and_bad_ids(self):
        for raw in (
            b'[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]',
            b'{"jsonrpc":"2.0","id":1,"id":2,"method":"tools/list"}',
            b'{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"x":NaN}}',
            b'{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"x":1e999}}',
            b'{"jsonrpc":"2.0","id":true,"method":"tools/list"}',
            b'{"jsonrpc":"2.0","method":"tools/list","result":{}}',
        ):
            with self.subTest(raw=raw):
                with self.assertRaises(StreamableHTTPError):
                    _decode_json_request(raw)

    def test_origin_and_host_are_normalized_and_reject_credentials_paths_and_null(self):
        self.assertEqual(_normalize_origin("HTTPS://Example.COM:443"), "https://example.com")
        self.assertEqual(_normalize_origin("http://[::1]:8080"), "http://[::1]:8080")
        self.assertEqual(_normalize_host("[::1]"), "::1")
        for origin in ("null", "file:///tmp", "https://user@example.com", "https://example.com/path", "https://example.com?x=1"):
            with self.subTest(origin=origin):
                with self.assertRaises(StreamableHTTPError):
                    _normalize_origin(origin)
        for host in ("", "user@example.com", "example.com/path", "example.com?x=1", "example.com#fragment", "example.com:8765"):
            with self.subTest(host=host):
                with self.assertRaises(StreamableHTTPError):
                    _normalize_host(host)

    def test_accept_requires_json_and_sse_and_returns_quality(self):
        self.assertEqual(_accepted_media_types(["application/json, text/event-stream"]), (1.0, 1.0))
        self.assertGreater(_accepted_media_types(["application/json;q=0.2, text/event-stream;q=0.9"])[1], 0.2)
        for header in ([], ["application/json"], ["text/event-stream;q=0"], ["application/json;q=1.5, text/event-stream"]):
            with self.subTest(header=header):
                with self.assertRaises(StreamableHTTPError):
                    _accepted_media_types(header)

    def test_mcp_name_and_parameter_sentinel_round_trip(self):
        name = "résumé tool"
        sentinel = "=?base64?" + base64.b64encode(name.encode("utf-8")).decode("ascii") + "?="
        self.assertEqual(_decode_mcp_name(sentinel), name)
        self.assertEqual(_decode_mcp_name("read_file"), "read_file")
        literal_sentinel = "=?base64?" + base64.b64encode(b"=?base64?literal?=").decode("ascii") + "?="
        self.assertEqual(_decode_mcp_name(literal_sentinel), "=?base64?literal?=")
        self.assertEqual(_decode_mcp_param(sentinel), name)
        self.assertEqual(_decode_mcp_param(literal_sentinel), "=?base64?literal?=")
        for invalid in ("=?base64?bad?=", "=?base64?AAAA", "résumé tool", "bad\r\nvalue"):
            with self.subTest(value=invalid):
                with self.assertRaises(StreamableHTTPError):
                    _decode_mcp_name(invalid)

    def test_x_mcp_header_schema_requires_unique_top_level_static_properties(self):
        specs = _mcp_header_specs({
            "type": "object",
            "properties": {
                "path": {"type": "string", "x-mcp-header": "X-File-Path"},
                "limit": {"type": "integer", "x-mcp-header": "X-Page-Limit"},
            },
        })
        self.assertEqual({name for name, _, _ in specs}, {"X-File-Path", "X-Page-Limit"})
        invalid = (
            {"type": "object", "properties": {"items": {"type": "array", "x-mcp-header": "X-Items"}}},
            {"type": "object", "properties": {"x": {"type": "object", "x-mcp-header": "X-Header"}}},
            {"type": "object", "properties": {"x": {"type": "string", "x-mcp-header": "bad header"}}},
            {"type": "object", "properties": {"x": {"type": "string", "x-mcp-header": "X-A"}, "y": {"type": "string", "x-mcp-header": "x-a"}}},
        )
        for schema in invalid:
            with self.subTest(schema=schema):
                with self.assertRaises(StreamableHTTPError):
                    _mcp_header_specs(schema)

    def test_unpinned_or_invalid_tool_header_descriptor_is_removed_from_catalogue(self):
        good = {"name": "read_file", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}}}
        bad = {"name": "unsafe_header", "inputSchema": {"type": "object", "properties": {"items": {"type": "array", "x-mcp-header": "X-Items"}}}}
        message = {"jsonrpc": "2.0", "id": 1, "result": {"resultType": "complete", "tools": [good, bad]}}
        filtered = json.loads(_filter_tool_catalogue(_wire(message)))
        self.assertEqual([item["name"] for item in filtered["result"]["tools"]], ["read_file"])

    def test_x_mcp_header_inside_array_or_composition_is_invalid_even_below_properties(self):
        invalid = (
            {
                "type": "object", "properties": {
                    "items": {"type": "array", "items": {"type": "object", "properties": {
                        "id": {"type": "string", "x-mcp-header": "X-Item-Id"},
                    }}},
                },
            },
            {
                "type": "object", "properties": {
                    "value": {"allOf": [{"type": "object", "properties": {
                        "id": {"type": "string", "x-mcp-header": "X-Value-Id"},
                    }}]},
                },
            },
            {
                "type": "object", "$defs": {"nested": {"type": "object", "properties": {
                    "id": {"type": "string", "x-mcp-header": "X-Def-Id"},
                }}}, "properties": {},
            },
            {
                "type": "object", "properties": {
                    "label": {"type": "string", "properties": {
                        "id": {"type": "string", "x-mcp-header": "X-Unreachable-Id"},
                    }},
                },
            },
        )
        for schema in invalid:
            with self.subTest(schema=schema):
                with self.assertRaises(StreamableHTTPError):
                    _mcp_header_specs(schema)

    def test_integer_mcp_param_values_are_compared_numerically(self):
        headers = Message()
        headers["Mcp-Param-Limit"] = "42"
        handler = SimpleNamespace(headers=headers)
        descriptor = {
            "inputSchema": {
                "type": "object",
                "properties": {"limit": {"type": "integer", "x-mcp-header": "Limit"}},
            },
        }
        _validate_mcp_param_headers(handler, descriptor, {"limit": 42})
        for numerically_equal in ("42.0", "042"):
            with self.subTest(value=numerically_equal):
                headers.replace_header("Mcp-Param-Limit", numerically_equal)
                _validate_mcp_param_headers(handler, descriptor, {"limit": 42})
        for mismatched in ("+43", "42.5", "41"):
            with self.subTest(value=mismatched):
                headers.replace_header("Mcp-Param-Limit", mismatched)
                with self.assertRaises(StreamableHTTPError):
                    _validate_mcp_param_headers(handler, descriptor, {"limit": 42})

    def test_sse_flush_ignores_empty_line_without_emitting_an_unbound_frame(self):
        output_queue = queue.Queue()
        output = _QueueingSSEOutput(output_queue, threading.Event(), "tools/list")
        output.write(b"\n")
        output.flush()
        self.assertTrue(output_queue.empty())
        output.write(b"\r\n")
        output.flush()
        self.assertTrue(output_queue.empty())

    def test_subscription_capability_target_binds_filter_semantics_and_sort_order(self):
        first = {"toolsListChanged": True, "resourceSubscriptions": ["file:///a", "file:///b"]}
        second = {"resourceSubscriptions": ["file:///b", "file:///a"], "toolsListChanged": True}
        self.assertEqual(subscription_filter_digest(first), subscription_filter_digest(second))
        self.assertEqual(subscription_capability_target(first), subscription_capability_target(second))
        self.assertNotEqual(subscription_capability_target(first), subscription_capability_target({"promptsListChanged": True}))

    def test_config_defaults_to_loopback_and_requires_explicit_remote_override(self):
        _config().validate()
        with self.assertRaisesRegex(StreamableHTTPError, "explicit --allow-remote-bind"):
            _config(bind="0.0.0.0").validate()
        with self.assertRaisesRegex(StreamableHTTPError, "require listener TLS"):
            _config(
                bind="0.0.0.0", allow_remote_bind=True,
                allowed_hosts=("localhost", "127.0.0.1", "::1", "example.com"),
                allowed_origins=("https://client.example",),
            ).validate()
        for overrides in (
            {"bind": "0.0.0.0", "allow_remote_bind": True},
            {"bind": "0.0.0.0", "allow_remote_bind": True, "allowed_hosts": ("localhost", "127.0.0.1", "::1")},
        ):
            with self.subTest(remote_overrides=overrides):
                with self.assertRaises(StreamableHTTPError):
                    _config(**overrides).validate()
        with self.assertRaises(StreamableHTTPError):
            _config(bind="example.com", allow_remote_bind=True).validate()
        with self.assertRaises(StreamableHTTPError):
            _config(max_workers=0).validate()
        for invalid_command in ("python -m server", b"python"):
            with self.subTest(command=invalid_command):
                with self.assertRaises(StreamableHTTPError):
                    _config(command=invalid_command).validate()
        for reserved_notification in (
            "tools/call", "ping", "notifications/resources/updated", "initialize",
            "sampling/createMessage", "roots/list", "elicitation/create",
        ):
            with self.subTest(reserved_notification=reserved_notification):
                with self.assertRaises(StreamableHTTPError):
                    _config(allowed_notifications=(reserved_notification,)).validate()
        for overrides in (
            {"socket_timeout_seconds": 0},
            {"socket_timeout_seconds": float("inf")},
            {"request_timeout": float("nan")},
            {"max_request_timeout": 0.1},
        ):
            with self.subTest(overrides=overrides):
                with self.assertRaises(StreamableHTTPError):
                    _config(**overrides).validate()


    def test_upstream_credential_provider_requires_https_audience_and_reserved_env_name(self):
        provider = _FakeCredentialProvider()
        with self.assertRaisesRegex(StreamableHTTPError, "absolute HTTPS"):
            _config(upstream_credential_provider=provider, upstream_audience="http://files.example.test/api").validate()
        with self.assertRaisesRegex(StreamableHTTPError, "FVK_UPSTREAM_"):
            _config(
                upstream_credential_provider=provider,
                upstream_audience="https://files.example.test/api",
                upstream_token_env="ACCESS_TOKEN",
            ).validate()
        for invalid_allowlist in (("FVK_UPSTREAM_LEAK",), ("PATH", "PATH"), ("BAD=VALUE",)):
            with self.subTest(invalid_allowlist=invalid_allowlist):
                with self.assertRaisesRegex(StreamableHTTPError, "allowlist"):
                    _config(upstream_environment_allowlist=invalid_allowlist).validate()
        with self.assertRaisesRegex(StreamableHTTPError, "require an upstream credential provider"):
            _config(upstream_audience="https://files.example.test/api").validate()

    def test_downstream_oauth_requires_tls_even_for_loopback_resource(self):
        auth = _FakeAuthenticator("https://127.0.0.1:8765/mcp")
        with self.assertRaisesRegex(StreamableHTTPError, "requires TLS even on a loopback"):
            _config(downstream_authenticator=auth, port=8765).validate()

    def test_oauth_subject_must_match_the_fixed_fvk_agent_and_prm_uri_cannot_be_spoofed(self):
        auth = _FakeAuthenticator("https://127.0.0.1:8765/mcp")
        auth.expected_subject = "different-agent"
        oauth_config = _config(
            downstream_authenticator=auth, port=8765,
            tls_certfile=Path("/operator/tls/server.crt"),
            tls_keyfile=Path("/operator/tls/server.key"),
        )
        with mock.patch("fvk.streamable_http.create_server_tls_context", return_value=object()):
            with self.assertRaisesRegex(StreamableHTTPError, "must map exactly"):
                oauth_config.validate()
            auth.expected_subject = "codex-agent"
            auth.metadata_uri = "https://attacker.example/.well-known/oauth-protected-resource/mcp"
            with self.assertRaisesRegex(StreamableHTTPError, "protected resource URI"):
                oauth_config.validate()

    def test_remote_listener_requires_tls_downstream_auth_and_upstream_provider(self):
        provider = _FakeCredentialProvider()
        auth = _FakeAuthenticator("https://gateway.example.test:8765/mcp")
        remote = _config(
            bind="0.0.0.0", port=8765, allow_remote_bind=True,
            allowed_hosts=("localhost", "127.0.0.1", "::1", "gateway.example.test"),
            allowed_origins=("https://client.example",),
            tls_certfile=Path("/operator/tls/server.crt"),
            tls_keyfile=Path("/operator/tls/server.key"),
            downstream_authenticator=auth,
            upstream_credential_provider=provider,
            upstream_audience="https://files.example.test/api",
        )
        with mock.patch("fvk.streamable_http.create_server_tls_context", return_value=object()):
            remote.validate()
        with self.assertRaisesRegex(StreamableHTTPError, "listener TLS"):
            _config(
                bind="0.0.0.0", port=8765, allow_remote_bind=True,
                allowed_hosts=("gateway.example.test",),
                allowed_origins=("https://client.example",),
            ).validate()
        with self.assertRaisesRegex(StreamableHTTPError, "audience-bound"):
            no_provider = replace(remote, upstream_credential_provider=None, upstream_audience=None)
            with mock.patch("fvk.streamable_http.create_server_tls_context", return_value=object()):
                no_provider.validate()


class StreamableHTTPIntegrationTests(unittest.TestCase):
    def test_server_can_bind_without_listening_until_explicit_activation(self):
        import socket

        server = _BoundedThreadingHTTPServer(
            ("127.0.0.1", 0), StreamableHTTPHandler, _config(), bind_and_activate=False,
        )
        try:
            self.assertEqual(server.socket.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN), 0)
            server.server_bind()
            self.assertEqual(server.socket.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN), 0)
            server.server_activate()
            self.assertEqual(server.socket.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN), 1)
        finally:
            server.server_close()

    def setUp(self):
        self.config = _config(allowed_origins=("https://client.example",), allowed_hosts=("127.0.0.1",))
        self.server = _BoundedThreadingHTTPServer(("127.0.0.1", 0), StreamableHTTPHandler, self.config)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self.thread.start()
        self.host, self.port = self.server.server_address[:2]
        self.requests = []
        self.run_patch = mock.patch.object(StreamableHTTPHandler, "_run_proxy", self.fake_run)
        self.run_patch.start()
        self.descriptor_patch = mock.patch.object(
            StreamableHTTPHandler,
            "_descriptor_for_tool",
            return_value=(
                {
                    "name": "read_file",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"path": {"type": "string", "x-mcp-header": "X-File-Path"}},
                        "required": ["path"],
                    },
                },
                "a" * 64,
            ),
        )
        self.descriptor_patch.start()

    def fake_run(self, request, stdout, cancel_event):
        self.requests.append(request)
        if request.method == "server/discover":
            stdout.write(_wire({
                "jsonrpc": "2.0", "id": request.request_id,
                "result": {
                    "resultType": "complete",
                    "supportedVersions": [MCP_HTTP_PROTOCOL_VERSION, "2025-11-25"],
                    "capabilities": {"tools": {}},
                    "ttlMs": 30000,
                    "cacheScope": "private",
                },
            }))
            return 0
        if request.method == "subscriptions/listen":
            stdout.write(_wire({
                "jsonrpc": "2.0", "method": "notifications/subscriptions/acknowledged",
                "params": {"notifications": {"toolsListChanged": True}, "_meta": {"io.modelcontextprotocol/subscriptionId": request.request_id}},
            }))
            return 0
        if request.is_notification:
            return 0
        stdout.write(_wire({"jsonrpc": "2.0", "id": request.request_id, "result": {"ok": True}}))
        return 0

    def tearDown(self):
        self.descriptor_patch.stop()
        self.run_patch.stop()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    def _post(self, message, headers=None, raw=None):
        connection = http.client.HTTPConnection(self.host, self.port, timeout=3)
        request_headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if headers:
            request_headers.update(headers)
        body = _wire(message) if raw is None else raw
        connection.request("POST", self.config.endpoint, body=body, headers=request_headers)
        response = connection.getresponse()
        payload = response.read()
        result_headers = response.headers
        connection.close()
        return response.status, result_headers, payload

    def _tool_message(self, request_id=1, name="read_file", path="hello"):
        return _request("tools/call", request_id, {
            "_meta": _meta(), "name": name, "arguments": {"path": path},
        })

    def _configure_auth(self, outcome="allow", provider=None):
        resource_uri = "https://127.0.0.1:{0}{1}".format(self.port, self.config.endpoint)
        authenticator = _FakeAuthenticator(resource_uri, outcome=outcome)
        if provider is not None:
            self.config = replace(
                self.config,
                port=self.port,
                tls_certfile=Path("/operator/tls/test-server.crt"),
                tls_keyfile=Path("/operator/tls/test-server.key"),
                downstream_authenticator=authenticator,
                upstream_credential_provider=provider,
                upstream_audience="https://files.example.test/api",
                upstream_required_scopes=("files:read",),
            )
        else:
            self.config = replace(
                self.config,
                port=self.port,
                tls_certfile=Path("/operator/tls/test-server.crt"),
                tls_keyfile=Path("/operator/tls/test-server.key"),
                downstream_authenticator=authenticator,
            )
        with mock.patch("fvk.streamable_http.create_server_tls_context", return_value=object()):
            self.config.validate()
        self.server.config = self.config
        return authenticator

    def test_run_proxy_delegates_to_shared_strict_engine_with_http_transport_binding(self):
        handler = StreamableHTTPHandler.__new__(StreamableHTTPHandler)
        handler.server = SimpleNamespace(config=self.config)
        message = _request("tools/call", 50, {"_meta": _meta(), "name": "read_file", "arguments": {"path": "hello"}})
        request = SimpleNamespace(
            message=message, method="tools/call", request_id=50,
            is_notification=False, keep_stream_open=False, expected_descriptor_sha256="b" * 64,
            upstream_env={}, credential_provider_id=None, credential_audience=None,
            caller_subject="oauth-user@example.test", caller_client_id="external-mcp-client-01",
            upstream_credential_expires_at=int(time.time()) + 120,
            downstream_caller_expires_at=int(time.time()) + 180,
        )
        output = io.BytesIO()
        with mock.patch("fvk.streamable_http.run_stdio_proxy", return_value=0) as delegated:
            original_run_proxy = self.run_patch.temp_original
            self.assertEqual(original_run_proxy(handler, request, output, None), 0)
        kwargs = delegated.call_args.kwargs
        self.assertTrue(kwargs["require_trusted_policy"])
        self.assertTrue(kwargs["require_tool_descriptors"])
        self.assertTrue(kwargs["require_current_mcp_peer"])
        self.assertEqual(kwargs["expected_descriptor_sha256"], "b" * 64)
        self.assertEqual(kwargs["downstream_caller_subject"], "oauth-user@example.test")
        self.assertEqual(kwargs["downstream_caller_client_id"], "external-mcp-client-01")
        self.assertEqual(kwargs["action_transport"], "mcp-streamable-http")
        self.assertEqual(kwargs["capability_store"], self.config.capability_store)
        self.assertEqual(kwargs["tool_descriptor_store"], self.config.tool_descriptor_store)
        self.assertEqual(kwargs["action_ledger_socket"], self.config.action_ledger_socket)
        forwarded = json.loads(kwargs["stdin"].getvalue())
        self.assertEqual(forwarded, message)

    def test_request_scoped_sse_returns_error_after_notification_without_terminal_response(self):
        def notification_only_run(handler, request, stdout, cancel_event):
            stdout.write(_wire({
                "jsonrpc": "2.0", "method": "notifications/tools/list_changed",
                "params": {"_meta": {"io.modelcontextprotocol/subscriptionId": request.request_id}},
            }))
            return 0

        with mock.patch.object(StreamableHTTPHandler, "_run_proxy", notification_only_run):
            connection = http.client.HTTPConnection(self.host, self.port, timeout=3)
            message = _request("tools/list", 52, {"_meta": _meta()})
            connection.request("POST", self.config.endpoint, body=_wire(message), headers={
                "Content-Type": "application/json", "Accept": "text/event-stream;q=1, application/json;q=0.5",
                "MCP-Protocol-Version": MCP_HTTP_PROTOCOL_VERSION, "Mcp-Method": "tools/list",
            })
            response = connection.getresponse()
            self.assertEqual(response.status, 200)
            payload = response.read()
            self.assertIn(b'"code":-32001', payload)
            connection.close()

    def test_request_scoped_sse_returns_protocol_error_when_upstream_emits_no_response(self):
        with mock.patch.object(StreamableHTTPHandler, "_run_proxy", return_value=0):
            connection = http.client.HTTPConnection(self.host, self.port, timeout=3)
            message = _request("tools/list", 51, {"_meta": _meta()})
            connection.request("POST", self.config.endpoint, body=_wire(message), headers={
                "Content-Type": "application/json", "Accept": "text/event-stream;q=1, application/json;q=0.5",
                "MCP-Protocol-Version": MCP_HTTP_PROTOCOL_VERSION, "Mcp-Method": "tools/list",
            })
            response = connection.getresponse()
            self.assertEqual(response.status, 200)
            payload = response.read()
            self.assertIn(b'"code":-32001', payload)
            connection.close()

    def test_server_discover_advertises_only_the_http_gateway_supported_revision(self):
        status, _, payload = self._post(
            _request("server/discover", 48, {"_meta": _meta()}),
            {"MCP-Protocol-Version": MCP_HTTP_PROTOCOL_VERSION, "Mcp-Method": "server/discover"},
        )
        self.assertEqual(status, 200)
        result = json.loads(payload)["result"]
        self.assertEqual(result["supportedVersions"], [MCP_HTTP_PROTOCOL_VERSION])

    def test_server_discover_without_current_upstream_version_is_returned_as_internal_error(self):
        payload = _wire({
            "jsonrpc": "2.0", "id": 49,
            "result": {"resultType": "complete", "supportedVersions": ["2025-11-25"]},
        })
        from fvk.streamable_http import _filter_server_discover
        filtered = json.loads(_filter_server_discover(payload))
        self.assertEqual(filtered["error"]["code"], -32603)
        self.assertNotIn("result", filtered)

    def test_host_authority_must_include_exact_nondefault_listener_port(self):
        correct = {
            "Host": "127.0.0.1:{0}".format(self.port),
            "MCP-Protocol-Version": MCP_HTTP_PROTOCOL_VERSION,
            "Mcp-Method": "tools/list",
        }
        status, _, _ = self._post(
            _request("tools/list", 89, {"_meta": _meta()}), correct,
        )
        self.assertEqual(status, 200)
        for host in ("127.0.0.1", "127.0.0.1:{0}".format(self.port + 1), "user@127.0.0.1:{0}".format(self.port)):
            with self.subTest(host=host):
                status, _, _ = self._post(
                    _request("tools/list", 88, {"_meta": _meta()}), {
                        "Host": host,
                        "MCP-Protocol-Version": MCP_HTTP_PROTOCOL_VERSION,
                        "Mcp-Method": "tools/list",
                    },
                )
                self.assertEqual(status, 403)

    def test_oauth_missing_or_invalid_bearer_is_401_before_request_body_is_read(self):
        authenticator = self._configure_auth()
        self.server.config = replace(self.config, socket_timeout_seconds=1.0)
        self.config = self.server.config
        connection = socket.create_connection((self.host, self.port), timeout=2)
        connection.sendall((
            "POST {0} HTTP/1.1\r\nHost: 127.0.0.1:{1}\r\n"
            "Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\n"
            "MCP-Protocol-Version: {2}\r\nMcp-Method: tools/list\r\n"
            "Content-Length: 8192\r\nConnection: close\r\n\r\n"
            .format(self.config.endpoint, self.port, MCP_HTTP_PROTOCOL_VERSION)
        ).encode("ascii"))
        response = connection.recv(4096)
        connection.close()
        self.assertIn(b"HTTP/1.1 401 ", response)
        self.assertIn(b'WWW-Authenticate: Bearer resource_metadata=', response)
        self.assertEqual(self.requests, [])
        self.assertEqual(authenticator.calls, [])

        status, headers, _ = self._post(
            _request("tools/list", 90, {"_meta": _meta()}),
            {"Authorization": "Bearer wrong-token"},
        )
        self.assertEqual(status, 401)
        self.assertIn('error="invalid_token"', headers.get("WWW-Authenticate"))
        self.assertEqual(self.requests, [])

    def test_oauth_insufficient_scope_is_403_and_introspection_failure_is_503(self):
        authenticator = self._configure_auth(outcome="scope")
        status, headers, _ = self._post(
            _request("tools/list", 91, {"_meta": _meta()}),
            {"Authorization": "Bearer downstream-test-token"},
        )
        self.assertEqual(status, 403)
        self.assertIn('error="insufficient_scope"', headers.get("WWW-Authenticate"))
        self.assertEqual(self.requests, [])

        authenticator.outcome = "unavailable"
        status, headers, payload = self._post(
            _request("tools/list", 92, {"_meta": _meta()}),
            {"Authorization": "Bearer downstream-test-token"},
        )
        self.assertEqual(status, 503)
        self.assertEqual(headers.get("Retry-After"), "1")
        self.assertNotIn(b"secret provider diagnostic", payload)
        self.assertEqual(self.requests, [])

    def test_rfc9728_metadata_is_public_and_path_aware(self):
        authenticator = self._configure_auth()
        connection = http.client.HTTPConnection(self.host, self.port, timeout=3)
        connection.request(
            "GET",
            urlsplit(authenticator.metadata_uri).path,
            headers={"Host": "127.0.0.1:{0}".format(self.port)},
        )
        response = connection.getresponse()
        payload = response.read()
        self.assertEqual(response.status, 200)
        self.assertEqual(response.getheader("Content-Type"), "application/json")
        metadata = json.loads(payload)
        self.assertEqual(metadata["resource"], authenticator.resource_uri)
        self.assertEqual(metadata["authorization_servers"], ["https://auth.example.test/"])
        self.assertEqual(metadata["bearer_methods_supported"], ["header"])
        connection.close()

        connection = http.client.HTTPConnection(self.host, self.port, timeout=3)
        connection.request("GET", "/not-metadata", headers={"Host": "127.0.0.1:{0}".format(self.port)})
        response = connection.getresponse()
        self.assertEqual(response.status, 405)
        response.read()
        connection.close()

    def test_cors_preflight_allows_authorization_only_when_oauth_is_configured(self):
        self._configure_auth()
        connection = http.client.HTTPConnection(self.host, self.port, timeout=3)
        connection.request("OPTIONS", self.config.endpoint, headers={
            "Origin": "https://client.example",
            "Host": "127.0.0.1:{0}".format(self.port),
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "authorization, content-type, accept, mcp-protocol-version, mcp-method",
        })
        response = connection.getresponse()
        self.assertEqual(response.status, 204)
        self.assertIn("Authorization", response.getheader("Access-Control-Allow-Headers"))
        response.read()
        connection.close()

        self.server.config = _config(
            allowed_origins=("https://client.example",),
            allowed_hosts=("127.0.0.1",),
        )
        connection = http.client.HTTPConnection(self.host, self.port, timeout=3)
        connection.request("OPTIONS", self.config.endpoint, headers={
            "Origin": "https://client.example",
            "Host": "127.0.0.1:{0}".format(self.port),
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "authorization",
        })
        response = connection.getresponse()
        self.assertEqual(response.status, 403)
        response.read()
        connection.close()

    def test_distinct_upstream_credential_is_obtained_and_only_it_enters_child_environment(self):
        provider = _FakeCredentialProvider()
        self._configure_auth(provider=provider)
        captured = {}

        def proxy_smoke(_command, _project_root, **kwargs):
            captured["upstream_env"] = dict(kwargs["upstream_env"])
            captured["credential_provider_id"] = kwargs["credential_provider_id"]
            captured["credential_audience"] = kwargs["credential_audience"]
            captured["clear_upstream_credential_env"] = kwargs["clear_upstream_credential_env"]
            captured["request_timeout"] = kwargs["request_timeout"]
            captured["max_request_timeout"] = kwargs["max_request_timeout"]
            captured["stdin"] = kwargs["stdin"].getvalue()
            kwargs["stdout"].write(_wire({"jsonrpc": "2.0", "id": 93, "result": {"resultType": "complete", "tools": [], "ttlMs": 0, "cacheScope": "private"}}))
            return 0

        observed_requests = []
        original_proxy = self.run_patch.temp_original

        def proxy_wrapper(handler, request, stdout, cancel_event):
            observed_requests.append(request)
            return original_proxy(handler, request, stdout, cancel_event)

        with mock.patch.object(StreamableHTTPHandler, "_run_proxy", proxy_wrapper):
            with mock.patch("fvk.streamable_http.run_stdio_proxy", side_effect=proxy_smoke):
                status, _, payload = self._post(
                    _request("tools/list", 93, {"_meta": _meta()}),
                    {
                        "Authorization": "Bearer downstream-test-token",
                        "MCP-Protocol-Version": MCP_HTTP_PROTOCOL_VERSION,
                        "Mcp-Method": "tools/list",
                    },
                )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(payload)["id"], 93)
        self.assertEqual(len(provider.requests), 1)
        provider_request = provider.requests[0]
        self.assertEqual(provider_request.subject, "codex-agent")
        self.assertEqual(provider_request.client_id, TEST_CLIENT_ID)
        self.assertEqual(provider_request.audience, "https://files.example.test/api")
        self.assertEqual(provider_request.required_scopes, ("files:read",))
        self.assertNotIn("downstream-test-token", repr(provider_request))
        self.assertEqual(captured["upstream_env"], {("FVK_" + "UPSTREAM_ACCESS_TOKEN"): FIXTURE_VALUE})
        self.assertNotIn(b"downstream-test-token", captured["stdin"])
        self.assertEqual(captured["credential_provider_id"], provider.provider_id)
        self.assertEqual(captured["credential_audience"], "https://files.example.test/api")
        self.assertTrue(captured["clear_upstream_credential_env"])
        self.assertGreater(captured["request_timeout"], 0)
        self.assertLessEqual(captured["request_timeout"], 120)
        self.assertLessEqual(captured["max_request_timeout"], 120)
        self.assertEqual(len(observed_requests), 1)
        self.assertIsNone(observed_requests[0].upstream_env)

    def test_downstream_access_token_expiry_bounds_long_lived_http_work(self):
        self._configure_auth()
        captured = {}

        def proxy_smoke(_command, _project_root, **kwargs):
            captured["request_timeout"] = kwargs["request_timeout"]
            captured["max_request_timeout"] = kwargs["max_request_timeout"]
            kwargs["stdout"].write(_wire({
                "jsonrpc": "2.0", "id": 96,
                "result": {"resultType": "complete", "tools": [], "ttlMs": 0, "cacheScope": "private"},
            }))
            return 0

        with mock.patch.object(StreamableHTTPHandler, "_run_proxy", self.run_patch.temp_original):
            with mock.patch("fvk.streamable_http.run_stdio_proxy", side_effect=proxy_smoke):
                status, _, _ = self._post(
                    _request("tools/list", 96, {"_meta": _meta()}),
                    {
                        "Authorization": "Bearer downstream-test-token",
                        "MCP-Protocol-Version": MCP_HTTP_PROTOCOL_VERSION,
                        "Mcp-Method": "tools/list",
                    },
                )
        self.assertEqual(status, 200)
        self.assertLessEqual(captured["request_timeout"], 300)
        self.assertLessEqual(captured["max_request_timeout"], 300)

    def test_provider_failure_returns_503_without_starting_upstream(self):
        provider = _FakeCredentialProvider(fail=True)
        self._configure_auth(provider=provider)
        with mock.patch.object(StreamableHTTPHandler, "_run_proxy") as run_proxy:
            status, headers, payload = self._post(
                _request("tools/list", 94, {"_meta": _meta()}),
                {
                    "Authorization": "Bearer downstream-test-token",
                    "MCP-Protocol-Version": MCP_HTTP_PROTOCOL_VERSION,
                    "Mcp-Method": "tools/list",
                },
            )
        self.assertEqual(status, 503)
        self.assertEqual(headers.get("Retry-After"), "1")
        self.assertNotIn(b"secret provider diagnostic", payload)
        run_proxy.assert_not_called()
        self.assertEqual(len(provider.requests), 1)

    def test_local_provider_without_downstream_oauth_uses_fixed_fvk_principal(self):
        provider = _FakeCredentialProvider()
        self.config = replace(
            self.config,
            port=self.port,
            upstream_credential_provider=provider,
            upstream_audience="https://files.example.test/api",
            upstream_required_scopes=("files:read",),
        )
        self.config.validate()
        self.server.config = self.config
        def local_proxy_smoke(_command, _project_root, **kwargs):
            kwargs["stdout"].write(_wire({
                "jsonrpc": "2.0", "id": 95,
                "result": {"resultType": "complete", "tools": [], "ttlMs": 0, "cacheScope": "private"},
            }))
            return 0

        with mock.patch.object(StreamableHTTPHandler, "_run_proxy", self.run_patch.temp_original):
            with mock.patch("fvk.streamable_http.run_stdio_proxy", side_effect=local_proxy_smoke):
                status, _, _ = self._post(
                    _request("tools/list", 95, {"_meta": _meta()}),
                    {"MCP-Protocol-Version": MCP_HTTP_PROTOCOL_VERSION, "Mcp-Method": "tools/list"},
                )
        self.assertEqual(status, 200)
        self.assertEqual(provider.requests[0].subject, self.config.agent_id)
        self.assertEqual(provider.requests[0].client_id, "fvk-local-launcher")

    def test_post_tool_call_requires_exact_mirrored_headers_and_returns_json(self):
        status, headers, payload = self._post(
            self._tool_message(),
            {"MCP-Protocol-Version": MCP_HTTP_PROTOCOL_VERSION, "Mcp-Method": "tools/call", "Mcp-Name": "read_file", "Mcp-Param-X-File-Path": "hello"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(headers.get_content_type(), "application/json")
        self.assertEqual(json.loads(payload)["id"], 1)
        self.assertEqual(self.requests[0].method, "tools/call")

    def test_mismatched_mcp_name_or_param_header_is_400_and_not_forwarded(self):
        status, _, payload = self._post(
            self._tool_message(2),
            {"MCP-Protocol-Version": MCP_HTTP_PROTOCOL_VERSION, "Mcp-Method": "tools/call", "Mcp-Name": "delete_file", "Mcp-Param-X-File-Path": "hello"},
        )
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(payload)["error"]["code"], -32020)
        self.assertEqual(self.requests, [])
        status, _, payload = self._post(
            self._tool_message(3),
            {"MCP-Protocol-Version": MCP_HTTP_PROTOCOL_VERSION, "Mcp-Method": "tools/call", "Mcp-Name": "read_file", "Mcp-Param-X-File-Path": "not-hello"},
        )
        self.assertEqual(status, 400)
        self.assertEqual(self.requests, [])

    def test_unsupported_version_returns_specific_error_and_no_forwarding(self):
        status, _, payload = self._post(
            _request("tools/list", 4, {"_meta": _meta("2025-11-25")}, "2025-11-25"),
            {"MCP-Protocol-Version": "2025-11-25", "Mcp-Method": "tools/list"},
        )
        response = json.loads(payload)
        self.assertEqual(status, 400)
        self.assertEqual(response["error"]["code"], -32022)
        self.assertEqual(response["error"]["data"]["supported"], [MCP_HTTP_PROTOCOL_VERSION])
        self.assertEqual(self.requests, [])

    def test_origin_is_checked_on_every_request_and_cors_preflight_is_narrow(self):
        status, _, _ = self._post(
            _request("tools/list", 5, {"_meta": _meta()}),
            {"Origin": "https://evil.example", "MCP-Protocol-Version": MCP_HTTP_PROTOCOL_VERSION, "Mcp-Method": "tools/list"},
        )
        self.assertEqual(status, 403)
        self.assertEqual(self.requests, [])
        connection = http.client.HTTPConnection(self.host, self.port, timeout=3)
        connection.request("OPTIONS", self.config.endpoint, headers={
            "Origin": "https://client.example", "Host": "127.0.0.1:{0}".format(self.port),
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type, accept, mcp-protocol-version, mcp-method",
        })
        response = connection.getresponse()
        self.assertEqual(response.status, 204)
        self.assertEqual(response.getheader("Access-Control-Allow-Origin"), "https://client.example")
        self.assertIsNone(response.getheader("Content-Length"))
        response.read()
        connection.close()

    def test_previous_session_and_event_id_headers_are_ignored_and_never_echoed(self):
        status, headers, payload = self._post(
            _request("tools/list", 41, {"_meta": _meta()}),
            {
                "MCP-Protocol-Version": MCP_HTTP_PROTOCOL_VERSION,
                "Mcp-Method": "tools/list",
                "Mcp-Session-Id": "obsolete-session-token",
                "Last-Event-ID": "obsolete-event-id",
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(payload)["id"], 41)
        self.assertIsNone(headers.get("Mcp-Session-Id"))
        self.assertIsNone(headers.get("Last-Event-ID"))

    def test_unknown_mcp_param_extension_header_is_ignored(self):
        status, _, payload = self._post(
            self._tool_message(42),
            {
                "MCP-Protocol-Version": MCP_HTTP_PROTOCOL_VERSION,
                "Mcp-Method": "tools/call",
                "Mcp-Name": "read_file",
                "Mcp-Param-X-File-Path": "hello",
                "Mcp-Param-Vendor-Trace": "opaque-extension-value",
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(payload)["id"], 42)
        self.assertEqual(self.requests[0].params["arguments"]["path"], "hello")

    def test_unknown_mcp_param_extension_header_is_ignored_on_non_tool_methods(self):
        status, _, payload = self._post(
            _request("tools/list", 43, {"_meta": _meta()}),
            {
                "MCP-Protocol-Version": MCP_HTTP_PROTOCOL_VERSION,
                "Mcp-Method": "tools/list",
                "Mcp-Param-Vendor-Trace": "opaque-extension-value",
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(payload)["id"], 43)

    def test_cors_preflight_echoes_only_exact_valid_requested_headers(self):
        connection = http.client.HTTPConnection(self.host, self.port, timeout=3)
        connection.request("OPTIONS", self.config.endpoint, headers={
            "Origin": "https://client.example", "Host": "127.0.0.1:{0}".format(self.port),
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type, accept, mcp-protocol-version, mcp-method, mcp-param-X-File-Path",
        })
        response = connection.getresponse()
        self.assertEqual(response.status, 204)
        self.assertEqual(
            response.getheader("Access-Control-Allow-Headers"),
            "Content-Type, Accept, MCP-Protocol-Version, Mcp-Method, Mcp-Param-X-File-Path",
        )
        response.read()
        connection.close()

        for requested_headers in ("mcp-param-", "x-unknown-header"):
            with self.subTest(requested_headers=requested_headers):
                connection = http.client.HTTPConnection(self.host, self.port, timeout=3)
                connection.request("OPTIONS", self.config.endpoint, headers={
                    "Origin": "https://client.example", "Host": "127.0.0.1:{0}".format(self.port),
                    "Access-Control-Request-Method": "POST",
                    "Access-Control-Request-Headers": requested_headers,
                })
                response = connection.getresponse()
                self.assertEqual(response.status, 403)
                response.read()
                connection.close()

    def test_invalid_accept_returns_406_without_reusing_header_mismatch_error_code(self):
        status, _, payload = self._post(
            _request("tools/list", 44, {"_meta": _meta()}),
            {"MCP-Protocol-Version": MCP_HTTP_PROTOCOL_VERSION, "Mcp-Method": "tools/list"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(payload)["id"], 44)

        connection = http.client.HTTPConnection(self.host, self.port, timeout=3)
        connection.request("POST", self.config.endpoint,
            body=_wire(_request("tools/list", 45, {"_meta": _meta()})),
            headers={
                "Content-Type": "application/json", "Accept": "application/json",
                "MCP-Protocol-Version": MCP_HTTP_PROTOCOL_VERSION, "Mcp-Method": "tools/list",
            })
        response = connection.getresponse()
        self.assertEqual(response.status, 406)
        self.assertEqual(response.read(), b"")
        connection.close()

    def test_unknown_http_method_is_origin_and_host_gated_before_405(self):
        import socket
        cases = (
            ("https://evil.example", 403),
            ("https://client.example", 405),
        )
        for origin, expected_status in cases:
            with self.subTest(origin=origin):
                client = socket.create_connection((self.host, self.port), timeout=3)
                client.sendall((
                    "TRACE {0} HTTP/1.1\r\nHost: 127.0.0.1:{1}\r\nOrigin: {2}\r\nConnection: close\r\n\r\n"
                    .format(self.config.endpoint, self.port, origin)
                ).encode("ascii"))
                response = client.recv(4096)
                client.close()
                self.assertIn(("HTTP/1.1 {0} ".format(expected_status)).encode("ascii"), response)

    def test_non_post_is_rejected_and_no_get_sse_or_sessions_exist(self):
        connection = http.client.HTTPConnection(self.host, self.port, timeout=3)
        connection.request("GET", self.config.endpoint, headers={"Host": "127.0.0.1:{0}".format(self.port)})
        response = connection.getresponse()
        self.assertEqual(response.status, 405)
        self.assertEqual(response.getheader("Allow"), "POST")
        response.read()
        connection.close()

    def test_startup_trust_and_tls_wrap_complete_before_socket_listens(self):
        events = []

        class FakeSocket:
            pass

        class FakeTLSContext:
            def wrap_socket(self, sock, server_side):
                self.assert_side = server_side
                events.append("tls-wrap")
                return sock

        class FakeServer:
            server_address = ("127.0.0.1", 43210)
            socket = FakeSocket()

            def __init__(self, address, handler, config, bind_and_activate=True):
                self.server_address = (address[0], address[1] or 43210)
                self.config = config
                self.bind_and_activate = bind_and_activate
                events.append("init")

            def server_bind(self):
                events.append("bind")

            def server_activate(self):
                events.append("listen")

            def serve_forever(self, poll_interval=0.2):
                events.append("serve")

            def shutdown(self):
                events.append("shutdown")

            def server_close(self):
                events.append("close")

        from fvk.streamable_http import serve_streamable_http
        config = _config(
            port=0,
            tls_certfile=Path("/operator/tls/server.crt"),
            tls_keyfile=Path("/operator/tls/server.key"),
        )
        with mock.patch("fvk.streamable_http._verify_operator_boundary", side_effect=lambda config: events.append("verify")):
            with mock.patch("fvk.streamable_http._BoundedThreadingHTTPServer", FakeServer):
                with mock.patch("fvk.streamable_http.create_server_tls_context", return_value=FakeTLSContext()):
                    serve_streamable_http(config)
        self.assertEqual(events[:6], ["verify", "init", "bind", "tls-wrap", "listen", "serve"])

    def test_authorization_and_cookie_headers_are_not_accepted(self):
        status, _, _ = self._post(
            self._tool_message(13),
            {"Authorization": "Bearer do-not-forward", "MCP-Protocol-Version": MCP_HTTP_PROTOCOL_VERSION,
             "Mcp-Method": "tools/call", "Mcp-Name": "read_file", "Mcp-Param-X-File-Path": "hello"},
        )
        self.assertEqual(status, 400)
        status, _, _ = self._post(
            self._tool_message(14),
            {"Cookie": "session=do-not-forward", "MCP-Protocol-Version": MCP_HTTP_PROTOCOL_VERSION,
             "Mcp-Method": "tools/call", "Mcp-Name": "read_file", "Mcp-Param-X-File-Path": "hello"},
        )
        self.assertEqual(status, 400)
        self.assertEqual(self.requests, [])

    def test_allowlisted_extension_notification_returns_202_without_body(self):
        self.config = replace(self.config, allowed_notifications=("vendor/example_event",))
        self.server.config = self.config
        message = {"jsonrpc": "2.0", "method": "vendor/example_event", "params": {"ok": True}}
        status, headers, payload = self._post(message)
        self.assertEqual(status, 202)
        self.assertEqual(payload, b"")
        self.assertIn(headers.get("Content-Length"), (None, "0"))

    def test_request_scoped_sse_headers_are_sent_before_a_slow_upstream_response(self):
        started = threading.Event()
        release = threading.Event()

        def slow_run(handler, request, stdout, cancel_event):
            started.set()
            self.assertTrue(release.wait(3))
            stdout.write(_wire({"jsonrpc": "2.0", "id": request.request_id, "result": {"resultType": "complete", "tools": []}}))
            return 0

        with mock.patch.object(StreamableHTTPHandler, "_run_proxy", slow_run):
            connection = http.client.HTTPConnection(self.host, self.port, timeout=3)
            message = _request("tools/list", 46, {"_meta": _meta()})
            connection.request("POST", self.config.endpoint, body=_wire(message), headers={
                "Content-Type": "application/json", "Accept": "text/event-stream;q=1, application/json;q=0.5",
                "MCP-Protocol-Version": MCP_HTTP_PROTOCOL_VERSION, "Mcp-Method": "tools/list",
            })
            response = connection.getresponse()
            self.assertEqual(response.status, 200)
            self.assertTrue(response.getheader("Content-Type").startswith("text/event-stream"))
            self.assertTrue(started.wait(1))
            release.set()
            payload = response.read()
            self.assertIn(b'"id":46', payload)
            connection.close()

    def test_normal_request_sse_disconnect_cancels_upstream_worker(self):
        started = threading.Event()
        cancelled = threading.Event()

        def waiting_run(handler, request, stdout, cancel_event):
            started.set()
            while not cancel_event.is_set():
                time.sleep(0.01)
            cancelled.set()
            return 130

        with mock.patch.object(StreamableHTTPHandler, "_run_proxy", waiting_run):
            with mock.patch("fvk.streamable_http.MCP_HTTP_SSE_HEARTBEAT_SECONDS", 0.05):
                connection = http.client.HTTPConnection(self.host, self.port, timeout=3)
                message = _request("tools/list", 47, {"_meta": _meta()})
                connection.request("POST", self.config.endpoint, body=_wire(message), headers={
                    "Content-Type": "application/json", "Accept": "text/event-stream;q=1, application/json;q=0.5",
                    "MCP-Protocol-Version": MCP_HTTP_PROTOCOL_VERSION, "Mcp-Method": "tools/list",
                })
                client_socket = connection.sock
                response = connection.getresponse()
                self.assertEqual(response.status, 200)
                self.assertTrue(started.wait(1))
                assert client_socket is not None
                client_socket.shutdown(2)
                connection.close()
                self.assertTrue(cancelled.wait(3), "ordinary request disconnect must cancel the upstream process")

    def test_body_read_timeout_returns_408_and_releases_worker(self):
        import socket

        self.config = replace(self.config, socket_timeout_seconds=1.0)
        self.server.config = self.config
        client = socket.create_connection((self.host, self.port), timeout=3)
        client.sendall((
            "POST {0} HTTP/1.1\r\nHost: 127.0.0.1:{1}\r\n"
            "Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\n"
            "MCP-Protocol-Version: {2}\r\nMcp-Method: tools/list\r\n"
            "Content-Length: 100\r\nConnection: close\r\n\r\n{{\"jsonrpc\":"
            .format(self.config.endpoint, self.port, MCP_HTTP_PROTOCOL_VERSION)
        ).encode("ascii"))
        response = client.recv(4096)
        client.close()
        self.assertIn(b"HTTP/1.1 408 ", response)

    def test_long_lived_subscription_uses_sse_and_disconnect_cancels_worker(self):
        cancelled = threading.Event()
        received = threading.Event()

        def fake_subscription_run(handler, request, stdout, cancel_event):
            self.requests.append(request)
            stdout.write(_wire({"jsonrpc": "2.0", "method": "notifications/subscriptions/acknowledged", "params": {"notifications": {"toolsListChanged": True}, "_meta": {"io.modelcontextprotocol/subscriptionId": request.request_id}}}))
            received.set()
            while not cancel_event.is_set():
                time.sleep(0.01)
            cancelled.set()
            return 130

        with mock.patch.object(StreamableHTTPHandler, "_run_proxy", fake_subscription_run):
            with mock.patch("fvk.streamable_http.MCP_HTTP_SSE_HEARTBEAT_SECONDS", 0.05):
                connection = http.client.HTTPConnection(self.host, self.port, timeout=3)
                message = _request("subscriptions/listen", 9, {"_meta": _meta(), "notifications": {"toolsListChanged": True}})
                connection.request("POST", self.config.endpoint, body=_wire(message), headers={
                    "Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                    "MCP-Protocol-Version": MCP_HTTP_PROTOCOL_VERSION, "Mcp-Method": "subscriptions/listen",
                })
                client_socket = connection.sock
                response = connection.getresponse()
                self.assertEqual(response.status, 200)
                self.assertTrue(response.getheader("Content-Type").startswith("text/event-stream"))
                line = response.fp.readline()
                self.assertTrue(line.startswith(b"data: "), line)
                self.assertNotIn(b"id:", line)
                self.assertTrue(received.wait(1))
                assert client_socket is not None
                client_socket.shutdown(2)
                connection.close()
                self.assertTrue(cancelled.wait(3), "HTTP disconnect must cancel the upstream subscription worker")


if __name__ == "__main__":
    unittest.main()
