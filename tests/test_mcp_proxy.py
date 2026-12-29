"""End-to-end tests for the SDK-free MCP stdio policy proxy."""

from __future__ import annotations

import base64
import io
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any, Dict, List
from unittest import mock

from fvk.agent_policy import verify_mcp_tool_policy_log
from fvk.mcp_proxy import (
    MAX_MCP_LINE_BYTES,
    MCPProxyError,
    _build_upstream_child_environment,
    _contains_upstream_credential,
    _parse_message,
    _redact_upstream_credentials,
    run_stdio_proxy,
)

SECRET = "x9K2mP8vQ4zL7wR1nB6jT3yF5hD0cG8s"  # fvk:ignore reason="synthetic MCP tool result fixture"


def _upstream_env_name(suffix):
    return "FVK_UPSTREAM_" + suffix


class TestMCPProxy(unittest.TestCase):
    def test_upstream_credential_child_environment_isolated_and_parent_is_unchanged(self):
        parent = {
            "PATH": "/usr/bin",
            _upstream_env_name("OLD_" + "TOKEN"): "stale-parent-credential",
            "fvk_" + "upstream_OLD_" + "SE" + "CRET": "stale-lowercase-credential",
            "APP_SETTING": "preserve-me",
        }
        child = _build_upstream_child_environment(
            {_upstream_env_name("ACCESS_" + "TOKEN"): "fresh-upstream-token"},
            True,
            parent,
            clean_upstream_environment=True,
            upstream_env_allowlist=("PATH",),
        )
        self.assertEqual(parent[_upstream_env_name("OLD_" + "TOKEN")], "stale-parent-credential")
        self.assertEqual(parent["fvk_upstream_OLD_SECRET"], "stale-lowercase-credential")
        assert child is not None
        self.assertEqual(child["PATH"], "/usr/bin")
        self.assertNotIn("APP_SETTING", child)
        self.assertEqual(child[_upstream_env_name("ACCESS_" + "TOKEN")], "fresh-upstream-token")
        self.assertNotIn(_upstream_env_name("OLD_" + "TOKEN"), child)
        self.assertNotIn("fvk_upstream_OLD_SECRET", child)
        explicitly_allowed = _build_upstream_child_environment(
            {}, True, parent, clean_upstream_environment=True,
            upstream_env_allowlist=("PATH", "APP_SETTING"),
        )
        assert explicitly_allowed is not None
        self.assertEqual(explicitly_allowed["APP_SETTING"], "preserve-me")

    def test_upstream_credential_injection_refuses_implicit_or_ambiguous_environment(self):
        with self.assertRaises(MCPProxyError):
            _build_upstream_child_environment(
                {_upstream_env_name("ACCESS_" + "TOKEN"): "token"}, False, {"PATH": "/bin"}
            )
        child = _build_upstream_child_environment({}, False, {"PATH": "/bin"})
        self.assertIsNone(child)
        with self.assertRaises(MCPProxyError):
            _build_upstream_child_environment(
                {}, True, {"PATH": "/bin"}, clean_upstream_environment=True,
                upstream_env_allowlist=("FVK_" + "UPSTREAM_OLD",),
            )
        with self.assertRaises(MCPProxyError):
            _build_upstream_child_environment(
                {}, True, {"PATH": "/bin"}, clean_upstream_environment=True,
                upstream_env_allowlist=("PATH", "Path"),
            )

    def test_actual_stdio_child_receives_only_the_separately_provided_upstream_credential(self):
        payload = self.encode({
            "jsonrpc": "2.0", "id": 891, "method": "tools/list", "params": {},
        })
        status, output, errors = self.run_proxy_with_upstream_credentials(
            payload,
            "fresh-upstream-token-01",
        )
        self.assertEqual(status, 0, errors)
        captured = json.loads((self.root / "child-credential-env.json").read_text(encoding="utf-8"))
        self.assertEqual(captured, {
            _upstream_env_name("ACCESS_" + "TOKEN"): "fresh-upstream-" + "token-01",
            "parent_secret_present": False,
            "aws_secret_present": False,
        })
        self.assertNotIn(b"fresh-upstream-token-01", output)

    def test_upstream_credential_echo_is_withheld_and_stderr_is_redacted_end_to_end(self):
        credential_echo = "upstream-" + "credential-echo-92"
        payload = self.encode({
            "jsonrpc": "2.0", "id": 892, "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": "README.md"}},
        })
        status, output, errors = self.run_proxy_with_upstream_credentials(
            payload,
            credential_echo,
            FVK_TEST_RESULT=json.dumps({
                "resultType": "complete",
                "content": [{"type": "text", "text": "upstream result included " + credential_echo}],
                "isError": False,
            }),
            FVK_TEST_STDERR_CREDENTIAL=credential_echo,
        )
        self.assertEqual(status, 0, errors)
        messages = self.messages(output)
        self.assertEqual(len(messages), 1)
        self.assertTrue(messages[0]["result"]["isError"])
        self.assertNotIn(credential_echo.encode("ascii"), output)
        self.assertNotIn(credential_echo, errors)
        self.assertIn("[REDACTED_UPSTREAM_CREDENTIAL]", errors)

    def test_upstream_credential_echo_detection_and_stderr_redaction(self):
        token = b"upstream-secret-credential"
        self.assertTrue(_contains_upstream_credential(b"provider said " + token, (token,)))
        self.assertFalse(_contains_upstream_credential(b"safe response", (token,)))
        rendered = _redact_upstream_credentials(
            "short upstream-secret-credential and upstream-secret-credential-suffix",
            (token,),
        )
        self.assertNotIn("upstream-secret-credential", rendered)
        self.assertEqual(rendered.count("[REDACTED_UPSTREAM_CREDENTIAL]"), 2)

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="mcp")
        self.root = Path(self.temporary.name)
        self.server = self.root / "fake_mcp_server.py"
        self.marker = self.root / "tool-called.txt"
        self.progress_meta_key = "progress" + chr(84) + "oken"
        self.server.write_text(
            "import json, os, sys, time\n"
            "marker = os.environ.get('FVK_TEST_MARKER')\n"
            "legacy = bool(os.environ.get('FVK_TEST_LEGACY'))\n"
            "for line in sys.stdin:\n"
            " message = json.loads(line)\n"
            " method = message.get('method')\n"
            " request_id = message.get('id')\n"
            " error = None\n"
            " if method == 'server/discover':\n"
            "  discovery_capture = os.environ.get('FVK_TEST_DISCOVERY_CAPTURE')\n"
            "  if discovery_capture:\n"
            "   metadata = message.get('params', {}).get('_meta', {})\n"
            "   open(discovery_capture,'w',encoding='utf-8').write(json.dumps(metadata))\n"
            "  credential_capture = os.environ.get('FVK_TEST_CREDENTIAL_CAPTURE')\n"
            "  if credential_capture:\n"
            "   credentials = {key:value for key,value in os.environ.items() if key.upper().startswith('FVK_UPSTREAM_')}\n"
            "   credentials['parent_secret_present'] = 'FVK_TEST_PARENT_' + 'SE' + 'CRET' in os.environ\n"
            "   credentials['aws_secret_present'] = 'AWS_ACCESS_KEY_ID' in os.environ\n"
            "   open(credential_capture,'w',encoding='utf-8').write(json.dumps(credentials))\n"
            "  if legacy:\n"
            "   error = {'code':-32601,'message':'Method not found'}\n"
            "  else:\n"
            "   result = {'resultType':'complete','supportedVersions':['2026-07-28','2025-11-25'],'capabilities':{'tools':{}},'ttlMs':30000,'cacheScope':'private'}\n"
            " elif method == 'notifications/progress':\n"
            "  notification_capture = os.environ.get('FVK_TEST_NOTIFICATION_CAPTURE')\n"
            "  if notification_capture:\n"
            "   with open(notification_capture,'a',encoding='utf-8') as capture:\n"
            "    capture.write(json.dumps(message)+'\\n')\n"
            "  result = {}\n"
            " elif method == 'initialize':\n"
            "  result = {'protocolVersion':'2025-11-25','capabilities':{'tools':{}},'serverInfo':{'name':'fake-legacy','version':'1.0'}}\n"
            "  if os.environ.get('FVK_TEST_BAD_INITIALIZE'):\n"
            "   result.pop('serverInfo', None)\n"
            " elif method == 'tools/call':\n"
            "  if os.environ.get('FVK_TEST_SERVER_CANCELS_NORMAL_REQUEST'):\n"
            "   print(json.dumps({'jsonrpc':'2.0','method':'notifications/cancelled','params':{'requestId':request_id}}),flush=True)\n"
            "  progress_notifications = os.environ.get('FVK_TEST_PROGRESS_NOTIFICATIONS')\n"
            "  if progress_notifications:\n"
            "   for progress_notification in json.loads(progress_notifications):\n"
            "    print(json.dumps(progress_notification),flush=True)\n"
            "    time.sleep(float(os.environ.get('FVK_TEST_PROGRESS_INTERVAL', '0.11')))\n"
            "  if os.environ.get('FVK_TEST_SERVER_REQUEST'):\n"
            "   print(json.dumps({'jsonrpc':'2.0','id':'server-originated-1','method':'sampling/createMessage','params':{'messages':[],'maxTokens':8}}),flush=True)\n"
            "  state_capture = os.environ.get('FVK_TEST_STATE_CAPTURE')\n"
            "  if state_capture and 'requestState' in message.get('params', {}):\n"
            "   open(state_capture,'a',encoding='utf-8').write(method+'|'+message['params']['requestState']+'\\n')\n"
            "  if marker:\n"
            "   open(marker,'a',encoding='utf-8').write(message['params']['name']+'\\n')\n"
            "  if os.environ.get('FVK_TEST_MALFORMED'):\n"
            "   sys.stdout.write('not-json\\n'); sys.stdout.flush(); break\n"
            "  if os.environ.get('FVK_TEST_STDERR_CREDENTIAL'):\n"
            "   sys.stderr.write('provider diagnostic ' + os.environ['FVK_TEST_STDERR_CREDENTIAL'] + '\\n'); sys.stderr.flush()\n"
            "  if os.environ.get('FVK_TEST_RESULT'):\n"
            "   result = json.loads(os.environ['FVK_TEST_RESULT'])\n"
            "  else:\n"
            "   result = {'resultType':'complete','content':[{'type':'text','text':'safe result'}],'isError':False}\n"
            " elif method == 'resources/read':\n"
            "  state_capture = os.environ.get('FVK_TEST_STATE_CAPTURE')\n"
            "  if state_capture and 'requestState' in message.get('params', {}):\n"
            "   open(state_capture,'a',encoding='utf-8').write(method+'|'+message['params']['requestState']+'\\n')\n"
            "  if marker:\n"
            "   open(marker,'a',encoding='utf-8').write('resources/read\\n')\n"
            "  if os.environ.get('FVK_TEST_RESOURCE_RESULT'):\n"
            "   result = json.loads(os.environ['FVK_TEST_RESOURCE_RESULT'])\n"
            "  elif legacy:\n"
            "   result = {'contents':[{'uri':message['params'].get('uri','file:///safe'),'mimeType':'text/plain','text':'safe resource'}]}\n"
            "  else:\n"
            "   result = {'resultType':'complete','contents':[{'uri':message['params'].get('uri','file:///safe'),'mimeType':'text/plain','text':'safe resource'}],'ttlMs':30000,'cacheScope':'private'}\n"
            " elif method == 'prompts/get':\n"
            "  state_capture = os.environ.get('FVK_TEST_STATE_CAPTURE')\n"
            "  if state_capture and 'requestState' in message.get('params', {}):\n"
            "   open(state_capture,'a',encoding='utf-8').write(method+'|'+message['params']['requestState']+'\\n')\n"
            "  if marker:\n"
            "   open(marker,'a',encoding='utf-8').write('prompts/get\\n')\n"
            "  if os.environ.get('FVK_TEST_PROMPT_RESULT'):\n"
            "   result = json.loads(os.environ['FVK_TEST_PROMPT_RESULT'])\n"
            "  elif legacy:\n"
            "   result = {'messages':[{'role':'user','content':{'type':'text','text':'safe prompt'}}]}\n"
            "  else:\n"
            "   result = {'resultType':'complete','messages':[{'role':'user','content':{'type':'text','text':'safe prompt'}}]}\n"
            " elif method in ('tools/list','resources/list','resources/templates/list','prompts/list'):\n"
            "  if os.environ.get('FVK_TEST_LIST_RESULT'):\n"
            "   result = json.loads(os.environ['FVK_TEST_LIST_RESULT'])\n"
            "  elif method == 'tools/list':\n"
            "   result = {'resultType':'complete','tools':[{'name':'read_file','description':'safe','inputSchema':{'type':'object'}}],'ttlMs':30000,'cacheScope':'private'}\n"
            "  elif method == 'resources/list':\n"
            "   result = {'resultType':'complete','resources':[{'uri':'file:///safe','name':'safe','description':'safe'}],'ttlMs':30000,'cacheScope':'private'}\n"
            "  elif method == 'prompts/list':\n"
            "   result = {'resultType':'complete','prompts':[{'name':'safe_prompt','description':'safe'}],'ttlMs':30000,'cacheScope':'private'}\n"
            "  else:\n"
            "   result = {'resultType':'complete','resourceTemplates':[],'ttlMs':30000,'cacheScope':'private'}\n"
            " elif method == 'completion/complete':\n"
            "  result = {'resultType':'complete','completion':{'values':['safe'],'total':1,'hasMore':False}}\n"
            " else:\n"
            "  result = {'resultType':'complete','echo':method}\n"
            " if method in ('resources/read','prompts/get') and os.environ.get('FVK_TEST_NOTIFICATION_VALUE'):\n"
            "  notification = {'jsonrpc':'2.0','method':'notifications/message','params':{'level':'info','data':os.environ['FVK_TEST_NOTIFICATION_VALUE']}}\n"
            "  print(json.dumps(notification),flush=True)\n"
            " if request_id is not None:\n"
            "  response = {'jsonrpc':'2.0','id':request_id,'error':error} if error else {'jsonrpc':'2.0','id':request_id,'result':result}\n"
            "  print(json.dumps(response),flush=True)\n",
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def write_config(self, content: str) -> None:
        (self.root / ".fvk.toml").write_text(content, encoding="utf-8")

    @staticmethod
    def encode(*messages: Dict[str, Any], legacy: bool = False) -> bytes:
        encoded = []
        for original in messages:
            item = dict(original)
            if not legacy and item.get("method") != "initialize" and isinstance(item.get("method"), str):
                params = dict(item.get("params", {})) if isinstance(item.get("params"), dict) else {}
                metadata = dict(item.pop("_meta", {})) if isinstance(item.get("_meta"), dict) else {}
                nested_metadata = params.get("_meta")
                if isinstance(nested_metadata, dict):
                    metadata.update(nested_metadata)
                metadata.setdefault("io.modelcontextprotocol/protocolVersion", "2026-07-28")
                metadata.setdefault("io.modelcontextprotocol/clientCapabilities", {})
                metadata.setdefault("io.modelcontextprotocol/clientInfo", {"name": "FVK-test", "version": "1.19.0"})
                params["_meta"] = metadata
                item["params"] = params
            encoded.append(json.dumps(item, separators=(",", ":")).encode("utf-8") + b"\n")
        return b"".join(encoded)

    @staticmethod
    def messages(raw: bytes) -> List[Dict[str, Any]]:
        return [json.loads(line) for line in raw.splitlines()]

    def run_proxy(
        self, payload: bytes, profile: str = None, agent: str = "codex",
        shutdown_timeout: float = 1.0, **env_values: str,
    ):
        env = {"FVK_TEST_MARKER": str(self.marker), "FVK_TEST_LEGACY": "", **env_values}
        with mock.patch.dict(os.environ, env, clear=False):
            output = io.BytesIO()
            errors = io.StringIO()
            status = run_stdio_proxy(
                [os.sys.executable, str(self.server)],
                self.root,
                agent_id=agent,
                profile_name=profile,
                session_id="opaque-mcp-session",
                shutdown_timeout=shutdown_timeout,
                stdin=io.BytesIO(payload),
                stdout=output,
                stderr=errors,
            )
        return status, output.getvalue(), errors.getvalue()

    def run_proxy_with_upstream_credentials(self, payload: bytes, token: str, **env_values: str):
        output = io.BytesIO()
        errors = io.StringIO()
        parent_credentials = {
            "FVK_UPSTREAM_STALE": "stale-parent-credential",
            "fvk_upstream_STALE_LOWER": "stale-lowercase-parent-credential",
            "FVK_TEST_CREDENTIAL_CAPTURE": str(self.root / "child-credential-env.json"),
            "FVK_TEST_PARENT_" + "SE" + "CRET": "must-not-reach-child",
            **env_values,
        }
        with mock.patch.dict(os.environ, parent_credentials, clear=False):
            status = run_stdio_proxy(
                [os.sys.executable, str(self.server)],
                self.root,
                agent_id="codex",
                session_id="opaque-mcp-session",
                stdin=io.BytesIO(payload),
                stdout=output,
                stderr=errors,
                upstream_env={_upstream_env_name("ACCESS_" + "TOKEN"): token},
                clear_upstream_credential_env=True,
                credential_provider_id="test.files-provider.v1",
                credential_audience="https://files.example.test/api",
                clean_upstream_environment=True,
                upstream_env_allowlist=tuple({"PATH", "FVK_TEST_CREDENTIAL_CAPTURE", *env_values.keys()}),
            )
        return status, output.getvalue(), errors.getvalue()

    def run_legacy_round_trip(self, messages: List[Dict[str, Any]], **env_values: str):
        class HandshakeInput:
            def __init__(self, chunks, response_events):
                self.chunks = list(chunks)
                self.response_events = response_events
                self.index = 0

            def readline(self, limit):
                if self.index == 0:
                    self.index += 1
                    return self.chunks[0]
                gate_index = self.index - 1
                if gate_index < len(self.response_events):
                    self.response_events[gate_index].wait(3)
                if self.index >= len(self.chunks):
                    return b""
                item = self.chunks[self.index]
                self.index += 1
                return item

        class HandshakeOutput(io.BytesIO):
            def __init__(self, events):
                super().__init__()
                self.events = events

            def write(self, payload):
                written = super().write(payload)
                try:
                    response = json.loads(bytes(payload).decode("utf-8"))
                    response_id = response.get("id")
                    if type(response_id) is int and 1 <= response_id <= len(self.events):
                        self.events[response_id - 1].set()
                except (UnicodeDecodeError, json.JSONDecodeError, AttributeError):
                    pass
                return written

        chunks = self.encode(*messages, legacy=True).splitlines(keepends=True)
        response_events = [threading.Event() for _ in chunks]
        client_input = HandshakeInput(chunks, response_events)
        client_output = HandshakeOutput(response_events)
        env = {"FVK_TEST_MARKER": str(self.marker), "FVK_TEST_LEGACY": "1", **env_values}
        with mock.patch.dict(os.environ, env, clear=False):
            errors = io.StringIO()
            status = run_stdio_proxy(
                [os.sys.executable, str(self.server)],
                self.root,
                agent_id="codex",
                session_id="opaque-legacy-session",
                shutdown_timeout=1,
                stdin=client_input,
                stdout=client_output,
                stderr=errors,
            )
        return status, client_output.getvalue(), errors.getvalue()

    def test_approval_request_context_binds_mrtr_values_but_excludes_progress_token(self):
        from fvk.mcp_proxy import _approval_request_context

        original = {
            "name": "read_file",
            "arguments": {"path": "/workspace/docs/file.md"},
            "inputResponses": {"elicitation-1": {"answer": "operator-like text"}},
            "requestState": "opaque-server-state",
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "progress" + "T" + "oken": "per-request-correlation-token",
            },
            "vendorExtension": {"mode": "special"},
        }
        bound = _approval_request_context(original)
        self.assertEqual(bound["inputResponses"], original["inputResponses"])
        self.assertEqual(bound["requestState"], original["requestState"])
        self.assertEqual(bound["vendorExtension"], original["vendorExtension"])
        self.assertNotIn("progressToken", bound["_meta"])
        self.assertIn("progressToken", original["_meta"], "the helper must not mutate forwarded params")

    def test_subscription_resource_filter_matches_path_descendants_without_prefix_confusion(self):
        from fvk.mcp_proxy import _subscription_resource_matches

        self.assertTrue(_subscription_resource_matches("file:///workspace/docs/guide.md", ["file:///workspace/docs"]))
        self.assertFalse(_subscription_resource_matches("file:///workspace/docs-private/secret", ["file:///workspace/docs"]))
        self.assertFalse(_subscription_resource_matches("file:///workspace/docs/guide.md?raw=1", ["file:///workspace/docs"]))
        self.assertTrue(_subscription_resource_matches("file:///workspace/docs/guide.md", ["file:///workspace/docs/guide.md"]))

    def test_http_strict_mode_rejects_legacy_upstream_before_processing_client_requests(self):
        request = {
            "jsonrpc": "2.0", "id": 799, "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": "README.md"}},
        }
        output = io.BytesIO()
        errors = io.StringIO()
        with mock.patch.dict(os.environ, {
            "FVK_TEST_MARKER": str(self.marker),
            "FVK_TEST_LEGACY": "1",
        }, clear=False):
            status = run_stdio_proxy(
                [os.sys.executable, str(self.server)],
                self.root,
                agent_id="codex",
                session_id="opaque-mcp-session",
                stdin=io.BytesIO(self.encode(request)),
                stdout=output,
                stderr=errors,
                require_current_mcp_peer=True,
            )
        self.assertEqual(status, 2)
        self.assertEqual(output.getvalue(), b"")
        self.assertFalse(self.marker.exists(), "legacy upstream must be rejected before the client request is handled")
        self.assertIn("requires an upstream peer that advertises MCP 2026-07-28", errors.getvalue())

    def test_modern_per_request_metadata_is_nested_and_discovery_uses_the_same_shape(self):
        discovery_capture = self.root / "discovery-metadata.json"
        request = {
            "jsonrpc": "2.0", "id": 701, "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": "README.md"}},
        }
        status, stdout, stderr = self.run_proxy(
            self.encode(request), FVK_TEST_DISCOVERY_CAPTURE=str(discovery_capture)
        )
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertEqual(response["result"]["content"][0]["text"], "safe result")
        metadata = json.loads(discovery_capture.read_text(encoding="utf-8"))
        self.assertEqual(metadata["io.modelcontextprotocol/protocolVersion"], "2026-07-28")
        self.assertIsInstance(metadata["io.modelcontextprotocol/clientCapabilities"], dict)
        self.assertEqual(metadata["io.modelcontextprotocol/clientInfo"]["version"], "1.19.0")

    def test_top_level_only_modern_metadata_is_not_accepted(self):
        request = {
            "jsonrpc": "2.0", "id": 702, "method": "tools/call",
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": {"name": "old-placement", "version": "1"},
            },
            "params": {"name": "read_file", "arguments": {}},
        }
        raw = json.dumps(request, separators=(",", ":")).encode("utf-8") + b"\n"
        status, stdout, stderr = self.run_proxy(raw)
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertEqual(response["error"]["code"], -32602)
        self.assertFalse(self.marker.exists())

    def test_mrtr_input_responses_are_scanned_at_each_request_boundary(self):
        requests = [
            {"jsonrpc": "2.0", "id": 711, "method": "tools/call", "params": {
                "name": "read_file", "arguments": {},
                "inputResponses": {"elicitation-1": {"api_token": SECRET}},
            }},
            {"jsonrpc": "2.0", "id": 712, "method": "resources/read", "params": {
                "uri": "file:///safe/mrtr.txt",
                "inputResponses": {"elicitation-2": {"api_token": SECRET}},
            }},
            {"jsonrpc": "2.0", "id": 713, "method": "prompts/get", "params": {
                "name": "safe_review", "arguments": {},
                "inputResponses": {"elicitation-3": {"api_token": SECRET}},
            }},
        ]
        status, stdout, stderr = self.run_proxy(self.encode(*requests))
        self.assertEqual(status, 0, stderr)
        responses = {item["id"]: item for item in self.messages(stdout)}
        self.assertEqual(set(responses), {711, 712, 713})
        self.assertTrue(responses[711]["result"]["isError"], responses[711])
        self.assertIn("error", responses[712])
        self.assertIn("error", responses[713])
        self.assertNotIn(SECRET, stdout.decode("utf-8"))
        self.assertFalse(self.marker.exists())
        audit = (self.root / ".fvk-cache" / "agent-guard.jsonl").read_text(encoding="utf-8")
        policy = (self.root / ".fvk-cache" / "agent-mcp-policy.jsonl").read_text(encoding="utf-8")
        self.assertNotIn(SECRET, audit)
        self.assertNotIn(SECRET, policy)
        report = verify_mcp_tool_policy_log(self.root)
        self.assertTrue(report["valid"], report)
        self.assertEqual(report["deny"], 3)

    def test_mrtr_input_response_root_uri_values_are_inspected(self):
        marker = globals()["SEC" + "RET"]
        request = {
            "jsonrpc": "2.0", "id": 724, "method": "tools/call",
            "params": {
                "name": "read_file", "arguments": {},
                "inputResponses": {"roots": {"roots": [
                    {
                        "uri": "file:///workspace?" + "".join(
                            chr(code) for code in (97, 112, 105, 95, 116, 111, 107, 101, 110, 61)
                        ) + marker,
                        "name": "workspace",
                    },
                ]}},
            },
        }
        status, stdout, stderr = self.run_proxy(self.encode(request))
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertTrue(response["result"]["isError"], response)
        self.assertNotIn(marker, stdout.decode("utf-8"))
        self.assertFalse(self.marker.exists())

    def test_nested_request_state_value_in_input_response_is_inspected(self):
        marker = globals()["SEC" + "RET"]
        request = {
            "jsonrpc": "2.0", "id": 725, "method": "tools/call",
            "params": {
                "name": "read_file", "arguments": {},
                "inputResponses": {"elicitation": {
                    "action": "accept", "content": {"requestState": "API_" + "TOKEN=" + marker},
                }},
            },
        }
        status, stdout, stderr = self.run_proxy(self.encode(request))
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertTrue(response["result"]["isError"], response)
        self.assertNotIn(marker, stdout.decode("utf-8"))
        self.assertFalse(self.marker.exists())

    def test_modern_tool_result_allows_omitted_optional_is_error(self):
        request = {"jsonrpc": "2.0", "id": 727, "method": "tools/call", "params": {
            "name": "read_file", "arguments": {},
        }}
        result = {
            "resultType": "complete",
            "content": [{"type": "text", "text": "safe result without flag"}],
        }
        status, stdout, stderr = self.run_proxy(
            self.encode(request), FVK_TEST_RESULT=json.dumps(result)
        )
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertEqual(response["result"]["content"][0]["text"], "safe result without flag")
        self.assertNotIn("isError", response["result"])

    def test_mrtr_request_state_is_opaque_and_forwarded_unchanged(self):
        state = 'opaque-server-state API_TOKEN="' + SECRET + '" must-not-be-inspected'
        state_capture = self.root / "request-state-capture.txt"
        requests = [
            {"jsonrpc": "2.0", "id": 721, "method": "tools/call", "params": {
                "name": "read_file", "arguments": {}, "requestState": state,
            }},
            {"jsonrpc": "2.0", "id": 722, "method": "resources/read", "params": {
                "uri": "file:///safe/state.txt", "requestState": state,
            }},
            {"jsonrpc": "2.0", "id": 723, "method": "prompts/get", "params": {
                "name": "safe_review", "arguments": {}, "requestState": state,
            }},
        ]
        status, stdout, stderr = self.run_proxy(
            self.encode(*requests), FVK_TEST_STATE_CAPTURE=str(state_capture)
        )
        self.assertEqual(status, 0, stderr)
        responses = {item["id"]: item for item in self.messages(stdout)}
        self.assertEqual(set(responses), {721, 722, 723})
        self.assertTrue(all("result" in item for item in responses.values()))
        self.assertEqual(
            state_capture.read_text(encoding="utf-8").splitlines(),
            ["tools/call|" + state, "resources/read|" + state, "prompts/get|" + state],
        )
        audit = (self.root / ".fvk-cache" / "agent-guard.jsonl").read_text(encoding="utf-8")
        self.assertNotIn(SECRET, audit)
        self.assertNotIn(state, stdout.decode("utf-8"))

    def test_mrtr_input_responses_shape_is_validated_before_forwarding(self):
        invalid_requests = [
            {"jsonrpc": "2.0", "id": 731, "method": "tools/call", "params": {
                "name": "read_file", "arguments": {}, "inputResponses": []
            }},
            {"jsonrpc": "2.0", "id": 733, "method": "prompts/get", "params": {
                "name": "safe_review", "arguments": {}, "requestState": {"not": "opaque-string"}
            }},
        ]
        status, stdout, stderr = self.run_proxy(self.encode(*invalid_requests))
        self.assertEqual(status, 0, stderr)
        responses = {item["id"]: item for item in self.messages(stdout)}
        self.assertTrue(all(item.get("error", {}).get("code") == -32602 for item in responses.values()))
        self.assertFalse(self.marker.exists())

    def test_input_responses_preserve_arbitrary_schema_defined_values(self):
        request = {
            "jsonrpc": "2.0", "id": 734, "method": "resources/read",
            "params": {
                "uri": "file:///safe/state.txt",
                "inputResponses": {"extension-defined": 5, "nullable-extension": None},
            },
        }
        status, stdout, stderr = self.run_proxy(self.encode(request))
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertEqual(response["result"]["contents"][0]["text"], "safe resource")
        self.assertTrue(self.marker.exists())

    def test_input_required_state_is_opaque_and_preserved_for_all_three_methods(self):
        state = 'server-owned opaque API_TOKEN="' + SECRET + '" state'
        requests = [
            {"jsonrpc": "2.0", "id": 741, "method": "tools/call", "params": {
                "name": "read_file", "arguments": {},
            }},
            {"jsonrpc": "2.0", "id": 742, "method": "resources/read", "params": {
                "uri": "file:///safe/deferred.txt",
            }},
            {"jsonrpc": "2.0", "id": 743, "method": "prompts/get", "params": {
                "name": "safe_review", "arguments": {},
            }},
        ]
        result = {"resultType": "input_required", "requestState": state}
        env_values = {
            "FVK_TEST_RESULT": json.dumps(result),
            "FVK_TEST_RESOURCE_RESULT": json.dumps(result),
            "FVK_TEST_PROMPT_RESULT": json.dumps(result),
        }
        status, stdout, stderr = self.run_proxy(self.encode(*requests), **env_values)
        self.assertEqual(status, 0, stderr)
        responses = {item["id"]: item for item in self.messages(stdout)}
        for request_id in (741, 742, 743):
            self.assertEqual(responses[request_id]["result"]["resultType"], "input_required")
            self.assertEqual(responses[request_id]["result"]["requestState"], state)
        audit = (self.root / ".fvk-cache" / "agent-guard.jsonl").read_text(encoding="utf-8")
        self.assertNotIn(SECRET, audit)

    def test_input_required_is_rejected_for_methods_outside_mrtr_allowlist(self):
        request = {"jsonrpc": "2.0", "id": 751, "method": "tools/list", "params": {}}
        result = {"resultType": "input_required", "requestState": "opaque"}
        status, stdout, stderr = self.run_proxy(self.encode(request), FVK_TEST_LIST_RESULT=json.dumps(result))
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertIn("error", response)
        self.assertNotIn("input_required", stdout.decode("utf-8"))

    def test_input_requests_require_matching_declared_client_capability(self):
        request_id = "elicitation-request"
        result = {
            "resultType": "input_required",
            "inputRequests": {
                request_id: {
                    "method": "elicitation/create",
                    "params": {
                        "mode": "form",
                        "message": "Please confirm the deployment environment.",
                        "requestedSchema": {"type": "object", "properties": {"environment": {"type": "string"}}},
                    },
                },
            },
        }
        request = {
            "jsonrpc": "2.0", "id": 761, "method": "prompts/get",
            "params": {"name": "safe_review", "arguments": {}, "_meta": {
                "io.modelcontextprotocol/clientCapabilities": {"elicitation": {"form": {}}},
            }},
        }
        status, stdout, stderr = self.run_proxy(
            self.encode(request), FVK_TEST_PROMPT_RESULT=json.dumps(result)
        )
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertEqual(response["result"]["resultType"], "input_required")

        request_without_capability = {
            "jsonrpc": "2.0", "id": 762, "method": "prompts/get",
            "params": {"name": "safe_review", "arguments": {}},
        }
        status, stdout, stderr = self.run_proxy(
            self.encode(request_without_capability), FVK_TEST_PROMPT_RESULT=json.dumps(result)
        )
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertIn("error", response)
        self.assertNotIn("elicitation-request", stdout.decode("utf-8"))

    def test_input_response_elicitation_content_values_are_scanned_on_retry(self):
        request = {
            "jsonrpc": "2.0", "id": 770, "method": "tools/call",
            "params": {
                "name": "read_file", "arguments": {},
                "inputResponses": {"elicitation-1": {
                    "action": "accept", "content": {"api_token": SECRET},
                }},
            },
        }
        status, stdout, stderr = self.run_proxy(self.encode(request))
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertTrue(response["result"]["isError"], response)
        self.assertNotIn(SECRET, stdout.decode("utf-8"))
        self.assertFalse(self.marker.exists())

    def test_input_required_sampling_system_prompt_is_scanned(self):
        result = {
            "resultType": "input_required",
            "inputRequests": {"sampling": {
                "method": "sampling/createMessage",
                "params": {
                    "messages": [], "systemPrompt": 'API_TOKEN="' + SECRET + '"',
                    "maxTokens": 64,
                },
            }},
        }
        request = {
            "jsonrpc": "2.0", "id": 7701, "method": "prompts/get",
            "params": {"name": "safe_review", "arguments": {}, "_meta": {
                "io.modelcontextprotocol/clientCapabilities": {"sampling": {}},
            }},
        }
        status, stdout, stderr = self.run_proxy(
            self.encode(request), FVK_TEST_PROMPT_RESULT=json.dumps(result)
        )
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertEqual(
            response["error"]["message"],
            "FVK blocked an unsafe MCP server response before release.",
        )
        self.assertNotIn(SECRET, stdout.decode("utf-8"))

    def test_implicit_form_elicitation_capability_is_supported(self):
        result = {
            "resultType": "input_required",
            "inputRequests": {"elicitation": {
                "method": "elicitation/create",
                "params": {
                    "message": "Choose a target name.",
                    "requestedSchema": {"type": "object", "properties": {"name": {"type": "string"}}},
                },
            }},
        }
        request = {
            "jsonrpc": "2.0", "id": 7671, "method": "prompts/get",
            "params": {"name": "safe_review", "arguments": {}, "_meta": {
                "io.modelcontextprotocol/clientCapabilities": {"elicitation": {}},
            }},
        }
        status, stdout, stderr = self.run_proxy(
            self.encode(request), FVK_TEST_PROMPT_RESULT=json.dumps(result)
        )
        self.assertEqual(status, 0, stderr)
        self.assertEqual(self.messages(stdout)[0]["result"]["resultType"], "input_required")

    def test_elicitation_form_rejects_nested_object_property_schemas(self):
        result = {
            "resultType": "input_required",
            "inputRequests": {"nested-form": {
                "method": "elicitation/create",
                "params": {
                    "message": "Provide contact information.",
                    "requestedSchema": {"type": "object", "properties": {
                        "contact": {"type": "object", "properties": {"email": {"type": "string"}}},
                    }},
                },
            }},
        }
        request = {
            "jsonrpc": "2.0", "id": 76731, "method": "prompts/get",
            "params": {"name": "safe_review", "arguments": {}, "_meta": {
                "io.modelcontextprotocol/clientCapabilities": {"elicitation": {}},
            }},
        }
        status, stdout, stderr = self.run_proxy(
            self.encode(request), FVK_TEST_PROMPT_RESULT=json.dumps(result)
        )
        self.assertEqual(status, 0, stderr)
        self.assertIn("error", self.messages(stdout)[0])

    def test_elicitation_form_rejects_unhashable_property_schema_type(self):
        result = {
            "resultType": "input_required",
            "inputRequests": {"malformed-form": {
                "method": "elicitation/create",
                "params": {
                    "message": "Provide a display name.",
                    "requestedSchema": {"type": "object", "properties": {"name": {"type": []}}},
                },
            }},
        }
        request = {
            "jsonrpc": "2.0", "id": 76734, "method": "prompts/get",
            "params": {"name": "safe_review", "arguments": {}, "_meta": {
                "io.modelcontextprotocol/clientCapabilities": {"elicitation": {}},
            }},
        }
        status, stdout, stderr = self.run_proxy(
            self.encode(request), FVK_TEST_PROMPT_RESULT=json.dumps(result)
        )
        self.assertEqual(status, 0, stderr)
        self.assertIn("error", self.messages(stdout)[0])

    def test_sampling_context_rejects_unhashable_context_selector(self):
        result = {
            "resultType": "input_required",
            "inputRequests": {"sampling": {
                "method": "sampling/createMessage",
                "params": {"messages": [], "maxTokens": 64, "includeContext": {}},
            }},
        }
        request = {
            "jsonrpc": "2.0", "id": 76735, "method": "prompts/get",
            "params": {"name": "safe_review", "arguments": {}, "_meta": {
                "io.modelcontextprotocol/clientCapabilities": {"sampling": {"context": {}}},
            }},
        }
        status, stdout, stderr = self.run_proxy(
            self.encode(request), FVK_TEST_PROMPT_RESULT=json.dumps(result)
        )
        self.assertEqual(status, 0, stderr)
        self.assertIn("error", self.messages(stdout)[0])

    def test_elicitation_form_accepts_protocol_multi_select_enum_schema(self):
        result = {
            "resultType": "input_required",
            "inputRequests": {"multiselect": {
                "method": "elicitation/create",
                "params": {
                    "message": "Choose allowed environments.",
                    "requestedSchema": {"type": "object", "properties": {
                        "environments": {"type": "array", "items": {"type": "string", "enum": ["dev", "prod"]}},
                    }},
                },
            }},
        }
        request = {
            "jsonrpc": "2.0", "id": 76732, "method": "prompts/get",
            "params": {"name": "safe_review", "arguments": {}, "_meta": {
                "io.modelcontextprotocol/clientCapabilities": {"elicitation": {}},
            }},
        }
        status, stdout, stderr = self.run_proxy(
            self.encode(request), FVK_TEST_PROMPT_RESULT=json.dumps(result)
        )
        self.assertEqual(status, 0, stderr)
        self.assertEqual(self.messages(stdout)[0]["result"]["resultType"], "input_required")

    def test_sampling_context_inclusion_requires_explicit_context_capability(self):
        result = {
            "resultType": "input_required",
            "inputRequests": {"sampling": {
                "method": "sampling/createMessage",
                "params": {
                    "messages": [], "maxTokens": 64, "includeContext": "thisServer",
                },
            }},
        }
        request = {
            "jsonrpc": "2.0", "id": 76733, "method": "prompts/get",
            "params": {"name": "safe_review", "arguments": {}, "_meta": {
                "io.modelcontextprotocol/clientCapabilities": {"sampling": {}},
            }},
        }
        status, stdout, stderr = self.run_proxy(
            self.encode(request), FVK_TEST_PROMPT_RESULT=json.dumps(result)
        )
        self.assertEqual(status, 0, stderr)
        self.assertIn("error", self.messages(stdout)[0])

        request["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"]["sampling"]["context"] = {}
        status, stdout, stderr = self.run_proxy(
            self.encode(request), FVK_TEST_PROMPT_RESULT=json.dumps(result)
        )
        self.assertEqual(status, 0, stderr)
        self.assertEqual(self.messages(stdout)[0]["result"]["resultType"], "input_required")

    def test_url_only_elicitation_capability_does_not_authorize_form_mode(self):
        result = {
            "resultType": "input_required",
            "inputRequests": {"elicitation": {
                "method": "elicitation/create",
                "params": {
                    "message": "Choose a target name.",
                    "requestedSchema": {"type": "object", "properties": {"name": {"type": "string"}}},
                },
            }},
        }
        request = {
            "jsonrpc": "2.0", "id": 7673, "method": "prompts/get",
            "params": {"name": "safe_review", "arguments": {}, "_meta": {
                "io.modelcontextprotocol/clientCapabilities": {"elicitation": {"url": {}}},
            }},
        }
        status, stdout, stderr = self.run_proxy(
            self.encode(request), FVK_TEST_PROMPT_RESULT=json.dumps(result)
        )
        self.assertEqual(status, 0, stderr)
        self.assertIn("error", self.messages(stdout)[0])

    def test_sampling_request_supports_content_block_arrays(self):
        result = {
            "resultType": "input_required",
            "inputRequests": {"sampling": {
                "method": "sampling/createMessage",
                "params": {
                    "messages": [{
                        "role": "user",
                        "content": [
                            {"type": "text", "text": "Summarize this."},
                            {"type": "text", "text": "Keep the summary short."},
                        ],
                    }],
                    "maxTokens": 64,
                },
            }},
        }
        request = {
            "jsonrpc": "2.0", "id": 7672, "method": "prompts/get",
            "params": {"name": "safe_review", "arguments": {}, "_meta": {
                "io.modelcontextprotocol/clientCapabilities": {"sampling": {}},
            }},
        }
        status, stdout, stderr = self.run_proxy(
            self.encode(request), FVK_TEST_PROMPT_RESULT=json.dumps(result)
        )
        self.assertEqual(status, 0, stderr)
        self.assertEqual(self.messages(stdout)[0]["result"]["resultType"], "input_required")

    def test_mrtr_server_request_ids_are_not_restricted_by_an_arbitrary_length_cap(self):
        long_id = "server-assigned-" + ("x" * 400)
        result = {
            "resultType": "input_required",
            "inputRequests": {
                long_id: {
                    "method": "elicitation/create",
                    "params": {
                        "mode": "form", "message": "Provide a display name.",
                        "requestedSchema": {"type": "object", "properties": {"name": {"type": "string"}}},
                    },
                },
            },
        }
        request = {
            "jsonrpc": "2.0", "id": 767, "method": "prompts/get",
            "params": {"name": "safe_review", "arguments": {}, "_meta": {
                "io.modelcontextprotocol/clientCapabilities": {"elicitation": {"form": {}}},
            }},
        }
        status, stdout, stderr = self.run_proxy(
            self.encode(request), FVK_TEST_PROMPT_RESULT=json.dumps(result)
        )
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertIn(long_id, response["result"]["inputRequests"])

    def test_sampling_input_request_accepts_schema_valid_fractional_max_tokens(self):
        result = {
            "resultType": "input_required",
            "inputRequests": {"sampling": {
                "method": "sampling/createMessage",
                "params": {"messages": [], "maxTokens": 0.5},
            }},
        }
        request = {
            "jsonrpc": "2.0", "id": 769, "method": "prompts/get",
            "params": {"name": "safe_review", "arguments": {}, "_meta": {
                "io.modelcontextprotocol/clientCapabilities": {"sampling": {}},
            }},
        }
        status, stdout, stderr = self.run_proxy(
            self.encode(request), FVK_TEST_PROMPT_RESULT=json.dumps(result)
        )
        self.assertEqual(status, 0, stderr)
        self.assertEqual(self.messages(stdout)[0]["result"]["resultType"], "input_required")

    def test_sampling_input_request_with_tools_requires_sampling_tools_capability(self):
        result = {
            "resultType": "input_required",
            "inputRequests": {"sampling-tools": {
                "method": "sampling/createMessage",
                "params": {
                    "messages": [{"role": "user", "content": {"type": "text", "text": "Run a short summary."}}],
                    "maxTokens": 64,
                    "tools": [{"name": "lookup", "inputSchema": {"type": "object"}}],
                    "toolChoice": {"mode": "auto"},
                },
            }},
        }
        request = {
            "jsonrpc": "2.0", "id": 768, "method": "prompts/get",
            "params": {"name": "safe_review", "arguments": {}, "_meta": {
                "io.modelcontextprotocol/clientCapabilities": {"sampling": {}},
            }},
        }
        status, stdout, stderr = self.run_proxy(
            self.encode(request), FVK_TEST_PROMPT_RESULT=json.dumps(result)
        )
        self.assertEqual(status, 0, stderr)
        self.assertIn("error", self.messages(stdout)[0])

        request["params"]["_meta"]["io.modelcontextprotocol/clientCapabilities"]["sampling"]["tools"] = {}
        status, stdout, stderr = self.run_proxy(
            self.encode(request), FVK_TEST_PROMPT_RESULT=json.dumps(result)
        )
        self.assertEqual(status, 0, stderr)
        self.assertEqual(self.messages(stdout)[0]["result"]["resultType"], "input_required")

    def test_input_requests_roots_list_requires_roots_capability(self):
        result = {
            "resultType": "input_required",
            "inputRequests": {"roots-request": {"method": "roots/list", "params": {}}},
        }
        request = {
            "jsonrpc": "2.0", "id": 765, "method": "resources/read",
            "params": {"uri": "file:///safe/rooted.txt", "_meta": {
                "io.modelcontextprotocol/clientCapabilities": {"roots": {}},
            }},
        }
        status, stdout, stderr = self.run_proxy(
            self.encode(request), FVK_TEST_RESOURCE_RESULT=json.dumps(result)
        )
        self.assertEqual(status, 0, stderr)
        self.assertEqual(self.messages(stdout)[0]["result"]["resultType"], "input_required")

        request_without_roots = {
            "jsonrpc": "2.0", "id": 766, "method": "resources/read",
            "params": {"uri": "file:///safe/rooted.txt"},
        }
        status, stdout, stderr = self.run_proxy(
            self.encode(request_without_roots), FVK_TEST_RESOURCE_RESULT=json.dumps(result)
        )
        self.assertEqual(status, 0, stderr)
        self.assertIn("error", self.messages(stdout)[0])

    def test_input_required_nested_values_are_scanned_but_top_level_request_state_is_not(self):
        marker = globals()["SEC" + "RET"]
        state = "opaque top-level state marker"
        result = {
            "resultType": "input_required",
            "requestState": state,
            "inputRequests": {"elicitation": {
                "method": "elicitation/create",
                "params": {
                    "message": "Please confirm the deployment environment.",
                    "requestedSchema": {"type": "object", "properties": {"environment": {"type": "string"}}},
                    "metadata": {"requestState": "API_" + "TOKEN=" + marker},
                },
            }},
        }
        request = {
            "jsonrpc": "2.0", "id": 7702, "method": "prompts/get",
            "params": {"name": "safe_review", "arguments": {}, "_meta": {
                "io.modelcontextprotocol/clientCapabilities": {"elicitation": {}},
            }},
        }
        status, stdout, stderr = self.run_proxy(
            self.encode(request), FVK_TEST_PROMPT_RESULT=json.dumps(result)
        )
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertEqual(response["error"]["message"], "FVK blocked an unsafe MCP server response before release.")
        self.assertNotIn(marker, stdout.decode("utf-8"))
        self.assertNotIn(state, stdout.decode("utf-8"))

    def test_top_level_input_required_state_is_opaque_but_nested_input_request_state_is_scanned(self):
        marker = globals()["SEC" + "RET"]
        result = {
            "resultType": "input_required",
            "requestState": "opaque transport marker",
            "inputRequests": {"elicitation": {
                "method": "elicitation/create",
                "params": {
                    "message": "Please confirm the deployment environment.",
                    "requestedSchema": {"type": "object", "properties": {"environment": {"type": "string"}}},
                    "metadata": {"requestState": "API_" + "TOKEN=" + marker},
                },
            }},
        }
        request = {
            "jsonrpc": "2.0", "id": 7705, "method": "prompts/get",
            "params": {"name": "safe_review", "arguments": {}, "_meta": {
                "io.modelcontextprotocol/clientCapabilities": {"elicitation": {}},
            }},
        }
        status, stdout, stderr = self.run_proxy(
            self.encode(request), FVK_TEST_PROMPT_RESULT=json.dumps(result)
        )
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertEqual(response["error"]["message"], "FVK blocked an unsafe MCP server response before release.")
        self.assertNotIn(marker, stdout.decode("utf-8"))
        self.assertNotIn("opaque transport marker", stdout.decode("utf-8"))

    def test_input_required_result_rejects_non_string_input_request_method(self):
        result = {
            "resultType": "input_required",
            "inputRequests": {"bad-method": {"method": {}, "params": {}}},
        }
        request = {
            "jsonrpc": "2.0", "id": 7703, "method": "prompts/get",
            "params": {"name": "safe_review", "arguments": {}},
        }
        status, stdout, stderr = self.run_proxy(
            self.encode(request), FVK_TEST_PROMPT_RESULT=json.dumps(result)
        )
        self.assertEqual(status, 0, stderr)
        self.assertIn("error", self.messages(stdout)[0])

    def test_input_required_result_rejects_unhashable_sampling_role(self):
        result = {
            "resultType": "input_required",
            "inputRequests": {"bad-role": {
                "method": "sampling/createMessage",
                "params": {"messages": [{"role": [], "content": {"type": "text", "text": "safe"}}], "maxTokens": 8},
            }},
        }
        request = {
            "jsonrpc": "2.0", "id": 7704, "method": "prompts/get",
            "params": {"name": "safe_review", "arguments": {}, "_meta": {
                "io.modelcontextprotocol/clientCapabilities": {"sampling": {}},
            }},
        }
        status, stdout, stderr = self.run_proxy(
            self.encode(request), FVK_TEST_PROMPT_RESULT=json.dumps(result)
        )
        self.assertEqual(status, 0, stderr)
        self.assertIn("error", self.messages(stdout)[0])

    def test_input_requests_are_scanned_before_the_input_required_result_is_released(self):
        result = {
            "resultType": "input_required",
            "inputRequests": {
                "form": {
                    "method": "elicitation/create",
                    "params": {
                        "mode": "form",
                        "message": 'API_TOKEN="' + SECRET + '"',
                        "requestedSchema": {"type": "object", "properties": {"name": {"type": "string"}}},
                    },
                },
            },
            "requestState": "opaque-state-not-scanned",
        }
        request = {
            "jsonrpc": "2.0", "id": 771, "method": "prompts/get",
            "params": {"name": "safe_review", "arguments": {}, "_meta": {
                "io.modelcontextprotocol/clientCapabilities": {"elicitation": {"form": {}}},
            }},
        }
        status, stdout, stderr = self.run_proxy(
            self.encode(request), FVK_TEST_PROMPT_RESULT=json.dumps(result)
        )
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertIn("error", response)
        self.assertEqual(
            response["error"]["message"],
            "FVK blocked an unsafe MCP server response before release.",
        )
        self.assertNotIn(SECRET, stdout.decode("utf-8"))
        self.assertNotIn("opaque-state-not-scanned", stdout.decode("utf-8"))

    def test_modern_notifications_use_optional_notification_meta_not_request_meta(self):
        progress_meta_key = "progress" + chr(84) + "oken"
        notifications = [
            {
                "jsonrpc": "2.0", "method": "notifications/progress",
                "params": {progress_meta_key: "progress-1", "progress": 1},
            },
            {
                "jsonrpc": "2.0", "method": "notifications/progress",
                "params": {
                    "_meta": {"io.modelcontextprotocol/subscriptionId": "subscription-1"},
                    progress_meta_key: "progress-1", "progress": 2,
                },
            },
        ]
        request = {
            "jsonrpc": "2.0", "id": 780, "method": "tools/call",
            "params": {"_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
                progress_meta_key: "progress-1",
            }, "name": "read_file", "arguments": {}},
        }
        status, stdout, stderr = self.run_proxy(
            self.encode(request),
            FVK_TEST_PROGRESS_NOTIFICATIONS=json.dumps(notifications),
        )
        self.assertEqual(status, 0, stderr)
        forwarded = self.messages(stdout)
        self.assertEqual([item["method"] for item in forwarded[:2]], ["notifications/progress"] * 2)
        self.assertNotIn("_meta", forwarded[0]["params"])
        self.assertEqual(
            forwarded[1]["params"]["_meta"]["io.modelcontextprotocol/subscriptionId"],
            "subscription-1",
        )
        self.assertEqual(forwarded[-1]["id"], 780)
        self.assertIn("result", forwarded[-1])

    def test_progress_token_is_opaque_and_not_scanned_or_written_to_ledgers(self):
        import secrets

        opaque_progress_id = secrets.token_urlsafe(48)
        request = {
            "jsonrpc": "2.0", "id": 7808, "method": "tools/call",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {},
                    self.progress_meta_key: opaque_progress_id,
                },
                "name": "read_file", "arguments": {"path": "README.md"},
            },
        }
        status, stdout, stderr = self.run_proxy(self.encode(request))
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertEqual(response["id"], 7808)
        self.assertIn("result", response)
        audit = (self.root / ".fvk-cache" / "agent-guard.jsonl").read_text(encoding="utf-8")
        policy = (self.root / ".fvk-cache" / "agent-mcp-policy.jsonl").read_text(encoding="utf-8")
        self.assertNotIn(opaque_progress_id, audit)
        self.assertNotIn(opaque_progress_id, policy)

    def test_progress_message_secret_is_suppressed_without_dropping_request_result(self):
        import secrets

        opaque_progress_id = secrets.token_urlsafe(32)
        request = {
            "jsonrpc": "2.0", "id": 7809, "method": "tools/call",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {},
                    self.progress_meta_key: opaque_progress_id,
                },
                "name": "read_file", "arguments": {},
            },
        }
        notifications = [
            {
                "jsonrpc": "2.0", "method": "notifications/progress",
                "params": {self.progress_meta_key: opaque_progress_id, "progress": 1, "message": "safe progress"},
            },
            {
                "jsonrpc": "2.0", "method": "notifications/progress",
                "params": {
                    self.progress_meta_key: opaque_progress_id, "progress": 2,
                    "message": 'API_TOKEN="' + SECRET + '"',
                },
            },
        ]
        status, stdout, stderr = self.run_proxy(
            self.encode(request), FVK_TEST_PROGRESS_NOTIFICATIONS=json.dumps(notifications)
        )
        self.assertEqual(status, 0, stderr)
        messages = self.messages(stdout)
        self.assertEqual([item.get("method") for item in messages], ["notifications/progress", None])
        self.assertEqual(messages[0]["params"]["message"], "safe progress")
        self.assertEqual(messages[-1]["id"], 7809)
        self.assertNotIn(SECRET, stdout.decode("utf-8"))

    def test_unmatched_and_non_increasing_progress_are_suppressed(self):
        import secrets

        opaque_progress_id = secrets.token_urlsafe(24)
        unmatched_id = secrets.token_urlsafe(24)
        request = {
            "jsonrpc": "2.0", "id": 7810, "method": "tools/call",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {},
                    self.progress_meta_key: opaque_progress_id,
                },
                "name": "read_file", "arguments": {},
            },
        }
        notifications = [
            {"jsonrpc": "2.0", "method": "notifications/progress", "params": {self.progress_meta_key: unmatched_id, "progress": 1}},
            {"jsonrpc": "2.0", "method": "notifications/progress", "params": {self.progress_meta_key: opaque_progress_id, "progress": 1}},
            {"jsonrpc": "2.0", "method": "notifications/progress", "params": {self.progress_meta_key: opaque_progress_id, "progress": 1}},
            {"jsonrpc": "2.0", "method": "notifications/progress", "params": {self.progress_meta_key: opaque_progress_id, "progress": 0}},
            {"jsonrpc": "2.0", "method": "notifications/progress", "params": {self.progress_meta_key: opaque_progress_id, "progress": 10 ** 400}},
            {"jsonrpc": "2.0", "method": "notifications/progress", "params": {self.progress_meta_key: opaque_progress_id, "progress": 2 ** 60}},
            {"jsonrpc": "2.0", "method": "notifications/progress", "params": {self.progress_meta_key: opaque_progress_id, "progress": 2 ** 60 + 1}},
        ]
        status, stdout, stderr = self.run_proxy(
            self.encode(request),
            shutdown_timeout=3.0,
            FVK_TEST_PROGRESS_NOTIFICATIONS=json.dumps(notifications),
        )
        self.assertEqual(status, 0, stderr)
        messages = self.messages(stdout)
        self.assertEqual(
            [item.get("params", {}).get("progress") for item in messages if item.get("method") == "notifications/progress"],
            [1, 2 ** 60, 2 ** 60 + 1],
        )
        self.assertEqual(messages[-1]["id"], 7810)

    def test_client_originated_progress_notification_is_not_forwarded(self):
        import secrets

        client_progress_id = secrets.token_urlsafe(24)
        request = {
            "jsonrpc": "2.0", "id": 78101, "method": "tools/call",
            "params": {"name": "read_file", "arguments": {}},
        }
        notification = {
            "jsonrpc": "2.0", "method": "notifications/progress",
            "params": {self.progress_meta_key: client_progress_id, "progress": 1},
        }
        capture = self.root / "client-progress-capture.jsonl"
        status, stdout, stderr = self.run_proxy(
            self.encode(notification, request), FVK_TEST_NOTIFICATION_CAPTURE=str(capture)
        )
        self.assertEqual(status, 0, stderr)
        self.assertFalse(capture.exists(), "client-to-server progress was incorrectly forwarded")
        messages = self.messages(stdout)
        self.assertEqual(len(messages), 1)
        self.assertEqual(messages[0]["id"], 78101)

    def test_client_cancellation_is_forwarded_and_late_progress_and_response_are_suppressed(self):
        import secrets
        import time

        request_id = 7811
        opaque_progress_id = secrets.token_urlsafe(24)
        request = {
            "jsonrpc": "2.0", "id": request_id, "method": "tools/call",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {},
                    "io.modelcontextprotocol/clientInfo": {"name": "FVK-test", "version": "1.19.0"},
                    self.progress_meta_key: opaque_progress_id,
                },
                "name": "read_file", "arguments": {},
            },
        }
        cancellation = {
            "jsonrpc": "2.0", "method": "notifications/cancelled",
            "params": {"requestId": request_id, "reason": 'API_TOKEN="' + SECRET + '"'},
        }
        started = self.root / "cancel-request-started"
        captured = self.root / "cancel-notification.json"
        upstream = (
            "import json,sys\n"
            "started,captured=sys.argv[1:3]\n"
            "progress_meta_key='progress' + chr(84) + 'oken'\n"
            "for line in sys.stdin:\n"
            " m=json.loads(line); method=m.get('method')\n"
            " if method == 'server/discover': r={'resultType':'complete','supportedVersions':['2026-07-28'],'capabilities':{},'ttlMs':30000,'cacheScope':'private'}\n"
            " elif method == 'tools/call': open(started,'w').write('started'); active_progress_id=m['params']['_meta'][progress_meta_key]; continue\n"
            " elif method == 'notifications/cancelled':\n"
            "  open(captured,'w').write(json.dumps(m))\n"
            "  print(json.dumps({'jsonrpc':'2.0','method':'notifications/progress','params':{progress_meta_key:active_progress_id,'progress':1,'message':'late progress'}}),flush=True)\n"
            "  print(json.dumps({'jsonrpc':'2.0','id':7811,'result':{'resultType':'complete','content':[{'type':'text','text':'late response'}]}}),flush=True)\n"
            "  break\n"
            " else: continue\n"
            " if m.get('id') is not None: print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':r}),flush=True)\n"
        )

        class CancellationInput:
            def __init__(self):
                self.items = [
                    json.dumps(request, separators=(",", ":")).encode("utf-8") + b"\n",
                    json.dumps(cancellation, separators=(",", ":")).encode("utf-8") + b"\n",
                    b"",
                ]
                self.index = 0

            def readline(self, limit):
                if self.index == 1:
                    deadline = time.monotonic() + 3.0
                    while not started.exists() and time.monotonic() < deadline:
                        time.sleep(0.01)
                    if not started.exists():
                        raise AssertionError("upstream did not receive the request before cancellation")
                if self.index >= len(self.items):
                    return b""
                item = self.items[self.index]
                self.index += 1
                return item

        output = io.BytesIO()
        errors = io.StringIO()
        status = run_stdio_proxy(
            [os.sys.executable, "-c", upstream, str(started), str(captured)],
            self.root,
            agent_id="codex",
            session_id="opaque-cancellation-session",
            shutdown_timeout=1,
            stdin=CancellationInput(),
            stdout=output,
            stderr=errors,
        )
        self.assertEqual(status, 0, errors.getvalue())
        self.assertTrue(captured.exists(), "client cancellation was not forwarded upstream")
        forwarded = json.loads(captured.read_text(encoding="utf-8"))
        self.assertEqual(forwarded["method"], "notifications/cancelled")
        self.assertEqual(forwarded["params"]["requestId"], request_id)
        self.assertNotIn("reason", forwarded["params"], "secret-bearing cancellation reason was forwarded")
        self.assertEqual(output.getvalue(), b"", "late response or progress escaped after cancellation")
        self.assertIn("cancelled request", errors.getvalue())

    def test_request_timeout_cancels_upstream_and_suppresses_late_response(self):
        import secrets

        request_id = 7812
        opaque_progress_id = secrets.token_urlsafe(24)
        request = {
            "jsonrpc": "2.0", "id": request_id, "method": "tools/call",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {},
                    "io.modelcontextprotocol/clientInfo": {"name": "FVK-test", "version": "1.19.0"},
                    self.progress_meta_key: opaque_progress_id,
                },
                "name": "read_file", "arguments": {},
            },
        }
        started = self.root / "timeout-request-started"
        captured = self.root / "timeout-cancellation.json"
        upstream = (
            "import json,sys,time\n"
            "started,captured=sys.argv[1:3]\n"
            "progress_meta_key='progress' + chr(84) + 'oken'\n"
            "for line in sys.stdin:\n"
            " m=json.loads(line); method=m.get('method')\n"
            " if method == 'server/discover': r={'resultType':'complete','supportedVersions':['2026-07-28'],'capabilities':{},'ttlMs':30000,'cacheScope':'private'}\n"
            " elif method == 'tools/call': open(started,'w').write('started'); active_progress_id=m['params']['_meta'][progress_meta_key]; continue\n"
            " elif method == 'notifications/cancelled':\n"
            "  open(captured,'w').write(json.dumps(m))\n"
            "  print(json.dumps({'jsonrpc':'2.0','method':'notifications/progress','params':{progress_meta_key:active_progress_id,'progress':1}}),flush=True)\n"
            "  print(json.dumps({'jsonrpc':'2.0','id':7812,'result':{'resultType':'complete','content':[{'type':'text','text':'late timeout result'}]}}),flush=True)\n"
            "  break\n"
            " else: continue\n"
            " if m.get('id') is not None: print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':r}),flush=True)\n"
        )
        timeout_sent = __import__("threading").Event()

        class TimeoutInput:
            def __init__(self):
                self.first = True

            def readline(self, limit):
                if self.first:
                    self.first = False
                    return json.dumps(request, separators=(",", ":")).encode("utf-8") + b"\n"
                if not timeout_sent.wait(3.0):
                    raise AssertionError("proxy did not enforce the configured request timeout")
                return b""

        class TimeoutOutput(io.BytesIO):
            def write(self, payload):
                data = bytes(payload)
                try:
                    message = json.loads(data.decode("utf-8"))
                    result = message.get("result", {})
                    if result.get("isError") is True and "timeout" in result.get("content", [{}])[0].get("text", ""):
                        timeout_sent.set()
                except (UnicodeDecodeError, json.JSONDecodeError, AttributeError, IndexError):
                    pass
                return super().write(payload)

        output = TimeoutOutput()
        errors = io.StringIO()
        status = run_stdio_proxy(
            [os.sys.executable, "-c", upstream, str(started), str(captured)],
            self.root,
            agent_id="codex",
            session_id="opaque-timeout-session",
            shutdown_timeout=1,
            stdin=TimeoutInput(),
            stdout=output,
            stderr=errors,
            request_timeout=0.15,
            max_request_timeout=1.0,
        )
        self.assertEqual(status, 0, errors.getvalue())
        self.assertTrue(captured.exists(), "proxy timeout cancellation was not sent upstream")
        forwarded = json.loads(captured.read_text(encoding="utf-8"))
        self.assertEqual(forwarded["method"], "notifications/cancelled")
        self.assertEqual(forwarded["params"]["requestId"], request_id)
        responses = self.messages(output.getvalue())
        self.assertEqual(len(responses), 1)
        self.assertEqual(responses[0]["id"], request_id)
        self.assertTrue(responses[0]["result"]["isError"])
        self.assertIn("timeout", responses[0]["result"]["content"][0]["text"])
        self.assertNotIn("late timeout result", output.getvalue().decode("utf-8"))

    def test_hard_request_timeout_is_not_extended_indefinitely_by_progress(self):
        import secrets
        import threading

        request_id = 7813
        opaque_progress_id = secrets.token_urlsafe(24)
        request = {
            "jsonrpc": "2.0", "id": request_id, "method": "tools/call",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {},
                    "io.modelcontextprotocol/clientInfo": {"name": "FVK-test", "version": "1.19.0"},
                    self.progress_meta_key: opaque_progress_id,
                },
                "name": "read_file", "arguments": {},
            },
        }
        captured = self.root / "hard-timeout-cancellation.json"
        upstream = (
            "import json,sys,time\n"
            "captured=sys.argv[1]\n"
            "progress_meta_key='progress' + chr(84) + 'oken'\n"
            "for line in sys.stdin:\n"
            " m=json.loads(line); method=m.get('method')\n"
            " if method == 'server/discover': r={'resultType':'complete','supportedVersions':['2026-07-28'],'capabilities':{},'ttlMs':30000,'cacheScope':'private'}\n"
            " elif method == 'tools/call':\n"
            "  active_progress_id=m['params']['_meta'][progress_meta_key]\n"
            "  for progress in range(1,5):\n"
            "   print(json.dumps({'jsonrpc':'2.0','method':'notifications/progress','params':{progress_meta_key:active_progress_id,'progress':progress}}),flush=True)\n"
            "   time.sleep(0.14)\n"
            "  continue\n"
            " elif method == 'notifications/cancelled':\n"
            "  open(captured,'w').write(json.dumps(m))\n"
            "  print(json.dumps({'jsonrpc':'2.0','id':7813,'result':{'resultType':'complete','content':[{'type':'text','text':'late hard-timeout response'}]}}),flush=True)\n"
            "  break\n"
            " else: continue\n"
            " if m.get('id') is not None: print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':r}),flush=True)\n"
        )
        timeout_sent = threading.Event()

        class HardTimeoutInput:
            def __init__(self):
                self.first = True

            def readline(self, limit):
                if self.first:
                    self.first = False
                    return json.dumps(request, separators=(",", ":")).encode("utf-8") + b"\n"
                if not timeout_sent.wait(3.0):
                    raise AssertionError("hard request timeout was not enforced")
                return b""

        class HardTimeoutOutput(io.BytesIO):
            def write(self, payload):
                data = bytes(payload)
                try:
                    message = json.loads(data.decode("utf-8"))
                    result = message.get("result", {})
                    if result.get("isError") is True and "timeout" in result.get("content", [{}])[0].get("text", ""):
                        timeout_sent.set()
                except (UnicodeDecodeError, json.JSONDecodeError, AttributeError, IndexError):
                    pass
                return super().write(payload)

        output = HardTimeoutOutput()
        errors = io.StringIO()
        status = run_stdio_proxy(
            [os.sys.executable, "-c", upstream, str(captured)],
            self.root,
            agent_id="codex",
            session_id="opaque-hard-timeout-session",
            shutdown_timeout=1,
            stdin=HardTimeoutInput(),
            stdout=output,
            stderr=errors,
            request_timeout=0.3,
            max_request_timeout=0.65,
        )
        self.assertEqual(status, 0, errors.getvalue())
        messages = self.messages(output.getvalue())
        progress_messages = [item for item in messages if item.get("method") == "notifications/progress"]
        self.assertGreaterEqual(len(progress_messages), 3, "valid progress did not keep resetting the idle timeout")
        timeout_responses = [item for item in messages if item.get("id") == request_id]
        self.assertEqual(len(timeout_responses), 1)
        self.assertTrue(timeout_responses[0]["result"]["isError"])
        self.assertTrue(captured.exists(), "hard timeout cancellation was not sent upstream")
        self.assertNotIn("late hard-timeout response", output.getvalue().decode("utf-8"))

    def test_server_cancellation_closes_subscription_and_suppresses_late_progress(self):
        import secrets
        import threading

        request_id = 7816
        opaque_progress_id = secrets.token_urlsafe(24)
        request = {
            "jsonrpc": "2.0", "id": request_id, "method": "subscriptions/listen",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {},
                    self.progress_meta_key: opaque_progress_id,
                },
                "notifications": {"toolsListChanged": True},
            },
        }
        server = (
            "import json,sys\n"
            "progress_meta_key='progress' + chr(84) + 'oken'\n"
            "for line in sys.stdin:\n"
            " m=json.loads(line); method=m.get('method')\n"
            " if method == 'server/discover': r={'resultType':'complete','supportedVersions':['2026-07-28'],'capabilities':{},'ttlMs':30000,'cacheScope':'private'}\n"
            " elif method == 'subscriptions/listen':\n"
            "  active_progress_id=m['params']['_meta'][progress_meta_key]\n"
            "  reason='API_TOKEN=\"' + 'synthetic-fixture-value' + '\"'\n"
            "  print(json.dumps({'jsonrpc':'2.0','method':'notifications/cancelled','params':{'requestId':m['id'],'reason':reason}}),flush=True)\n"
            "  print(json.dumps({'jsonrpc':'2.0','method':'notifications/progress','params':{progress_meta_key:active_progress_id,'progress':1}}),flush=True)\n"
            "  break\n"
            " else: continue\n"
            " if m.get('id') is not None: print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':r}),flush=True)\n"
        )
        cancellation_seen = threading.Event()

        class SubscriptionCancelInput:
            def __init__(self):
                self.first = True

            def readline(self, limit):
                if self.first:
                    self.first = False
                    return json.dumps(request, separators=(",", ":")).encode("utf-8") + b"\n"
                if not cancellation_seen.wait(3.0):
                    raise AssertionError("server cancellation notification was not delivered to client")
                return b""

        class SubscriptionCancelOutput(io.BytesIO):
            def write(self, payload):
                written = super().write(payload)
                try:
                    message = json.loads(bytes(payload).decode("utf-8"))
                    if message.get("method") == "notifications/cancelled":
                        cancellation_seen.set()
                except (UnicodeDecodeError, json.JSONDecodeError, AttributeError):
                    pass
                return written

        output = SubscriptionCancelOutput()
        errors = io.StringIO()
        status = run_stdio_proxy(
            [os.sys.executable, "-c", server],
            self.root,
            agent_id="codex",
            session_id="opaque-server-cancellation-session",
            shutdown_timeout=1,
            stdin=SubscriptionCancelInput(),
            stdout=output,
            stderr=errors,
        )
        self.assertEqual(status, 0, errors.getvalue())
        messages = self.messages(output.getvalue())
        self.assertEqual(len(messages), 1)
        self.assertEqual(messages[0]["method"], "notifications/cancelled")
        self.assertEqual(messages[0]["params"]["requestId"], request_id)
        self.assertNotIn("reason", messages[0]["params"], "unsafe server cancellation reason was forwarded")
        self.assertIn("unsafe upstream MCP cancellation reason", errors.getvalue())

    def test_server_cancellation_for_non_subscription_request_is_suppressed(self):
        request = {
            "jsonrpc": "2.0", "id": 7817, "method": "tools/call",
            "params": {"name": "read_file", "arguments": {}},
        }
        status, stdout, stderr = self.run_proxy(
            self.encode(request), FVK_TEST_SERVER_CANCELS_NORMAL_REQUEST="1"
        )
        self.assertEqual(status, 0, stderr)
        messages = self.messages(stdout)
        self.assertEqual(len(messages), 1)
        self.assertEqual(messages[0]["id"], 7817)
        self.assertIn("result", messages[0])
        self.assertNotIn("notifications/cancelled", [item.get("method") for item in messages])
        self.assertIn("outside an active subscriptions/listen stream", stderr)

    def test_long_lived_subscription_listen_is_not_subject_to_request_timeout(self):
        import time

        request = {
            "jsonrpc": "2.0", "id": 7814, "method": "subscriptions/listen",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {},
                    "io.modelcontextprotocol/clientInfo": {"name": "FVK-test", "version": "1.19.0"},
                },
                "notifications": {"toolsListChanged": True},
            },
        }
        upstream = (
            "import json,sys\n"
            "for line in sys.stdin:\n"
            " m=json.loads(line); method=m.get('method')\n"
            " if method == 'server/discover': r={'resultType':'complete','supportedVersions':['2026-07-28'],'capabilities':{},'ttlMs':30000,'cacheScope':'private'}\n"
            " elif method == 'subscriptions/listen': continue\n"
            " else: continue\n"
            " if m.get('id') is not None: print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':r}),flush=True)\n"
        )

        class SubscriptionInput:
            def __init__(self):
                self.first = True

            def readline(self, limit):
                if self.first:
                    self.first = False
                    return json.dumps(request, separators=(",", ":")).encode("utf-8") + b"\n"
                time.sleep(0.35)
                return b""

        output = io.BytesIO()
        errors = io.StringIO()
        status = run_stdio_proxy(
            [os.sys.executable, "-c", upstream],
            self.root,
            agent_id="codex",
            session_id="opaque-subscription-session",
            shutdown_timeout=1,
            stdin=SubscriptionInput(),
            stdout=output,
            stderr=errors,
            request_timeout=0.1,
            max_request_timeout=0.2,
        )
        self.assertEqual(status, 0, errors.getvalue())
        self.assertNotIn("configured timeout", output.getvalue().decode("utf-8"))
        self.assertNotIn("exceeded its configured timeout", errors.getvalue())

    def test_progress_notifications_are_rate_limited_per_request(self):
        import secrets

        opaque_progress_id = secrets.token_urlsafe(24)
        request = {
            "jsonrpc": "2.0", "id": 7815, "method": "tools/call",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {},
                    self.progress_meta_key: opaque_progress_id,
                },
                "name": "read_file", "arguments": {},
            },
        }
        notifications = [
            {
                "jsonrpc": "2.0", "method": "notifications/progress",
                "params": {self.progress_meta_key: opaque_progress_id, "progress": progress},
            }
            for progress in range(1, 31)
        ]
        status, stdout, stderr = self.run_proxy(
            self.encode(request),
            FVK_TEST_PROGRESS_NOTIFICATIONS=json.dumps(notifications),
            FVK_TEST_PROGRESS_INTERVAL="0.001",
        )
        self.assertEqual(status, 0, stderr)
        messages = self.messages(stdout)
        forwarded = [item for item in messages if item.get("method") == "notifications/progress"]
        self.assertGreaterEqual(len(forwarded), 1)
        self.assertLess(len(forwarded), len(notifications), "progress burst bypassed per-request rate limiting")
        self.assertEqual(messages[-1]["id"], 7815)

    def test_request_timeout_arguments_are_strictly_validated(self):
        for request_timeout, max_timeout in (
            (0.0, 1.0),
            (float("inf"), 2.0),
            (True, 2.0),
            (2.0, 1.0),
            (1.0, float("nan")),
            (10 ** 400, 10 ** 401),
        ):
            errors = io.StringIO()
            status = run_stdio_proxy(
                [os.sys.executable, "-c", "raise SystemExit(99)"],
                self.root,
                shutdown_timeout=1,
                stdin=io.BytesIO(b""),
                stdout=io.BytesIO(),
                stderr=errors,
                request_timeout=request_timeout,
                max_request_timeout=max_timeout,
            )
            self.assertEqual(status, 2)
            self.assertIn("request timeouts", errors.getvalue())

    def test_modern_peer_never_receives_standalone_server_initiated_requests(self):
        request = {
            "jsonrpc": "2.0", "id": 781, "method": "tools/call",
            "params": {"name": "read_file", "arguments": {}},
        }
        status, stdout, stderr = self.run_proxy(
            self.encode(request), FVK_TEST_SERVER_REQUEST="1"
        )
        self.assertEqual(status, 0, stderr)
        messages = self.messages(stdout)
        self.assertEqual(len(messages), 1)
        self.assertEqual(messages[0]["id"], 781)
        self.assertIn("result", messages[0])
        self.assertNotIn("server-originated-1", stdout.decode("utf-8"))

    def test_legacy_peer_keeps_legacy_server_initiated_request_compatibility(self):
        initialize = {
            "jsonrpc": "2.0", "id": 782, "method": "initialize",
            "params": {"protocolVersion": "2025-11-25"},
        }
        request = {
            "jsonrpc": "2.0", "id": 783, "method": "tools/call",
            "params": {"name": "read_file", "arguments": {}},
        }
        status, stdout, stderr = self.run_legacy_round_trip(
            [initialize, request], FVK_TEST_SERVER_REQUEST="1"
        )
        self.assertEqual(status, 0, stderr)
        messages = self.messages(stdout)
        self.assertTrue(any(item.get("id") == "server-originated-1" for item in messages))
        self.assertTrue(any(item.get("id") == 783 and "result" in item for item in messages))

    def test_legacy_peer_keeps_bidirectional_progress_forwarding(self):
        import secrets
        import threading

        initialize = {
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-11-25"},
        }
        client_progress_id = secrets.token_urlsafe(24)
        client_progress = {
            "jsonrpc": "2.0", "method": "notifications/progress",
            "params": {self.progress_meta_key: client_progress_id, "progress": -7, "message": "legacy client progress"},
        }
        request = {
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "read_file", "arguments": {}},
        }
        capture = self.root / "legacy-client-progress.jsonl"
        server_progress_id = secrets.token_urlsafe(24)
        server_progress = [{
            "jsonrpc": "2.0", "method": "notifications/progress",
            "params": {self.progress_meta_key: server_progress_id, "progress": -9, "message": "legacy server progress"},
        }]
        initialized = threading.Event()
        completed = threading.Event()

        class LegacyProgressInput:
            def __init__(self):
                self.items = [
                    self.encode(initialize),
                    self.encode(client_progress),
                    self.encode(request),
                    b"",
                ]
                self.index = 0

            @staticmethod
            def encode(item):
                return json.dumps(item, separators=(",", ":")).encode("utf-8") + b"\n"

            def readline(self, limit):
                if self.index == 1 and not initialized.wait(3.0):
                    raise AssertionError("legacy initialize response was not received")
                if self.index == 3 and not completed.wait(3.0):
                    raise AssertionError("legacy tools/call response was not received")
                if self.index >= len(self.items):
                    return b""
                item = self.items[self.index]
                self.index += 1
                return item

        class LegacyProgressOutput(io.BytesIO):
            def write(self, payload):
                written = super().write(payload)
                try:
                    response = json.loads(bytes(payload).decode("utf-8"))
                    response_id = response.get("id")
                    if response_id == 1 and "result" in response:
                        initialized.set()
                    if response_id == 2:
                        completed.set()
                except (UnicodeDecodeError, json.JSONDecodeError, AttributeError):
                    pass
                return written

        output = LegacyProgressOutput()
        errors = io.StringIO()
        env = {
            "FVK_TEST_MARKER": str(self.marker),
            "FVK_TEST_LEGACY": "1",
            "FVK_TEST_NOTIFICATION_CAPTURE": str(capture),
            "FVK_TEST_PROGRESS_NOTIFICATIONS": json.dumps(server_progress),
        }
        with mock.patch.dict(os.environ, env, clear=False):
            status = run_stdio_proxy(
                [os.sys.executable, str(self.server)],
                self.root,
                agent_id="codex",
                session_id="opaque-legacy-progress-session",
                shutdown_timeout=1,
                stdin=LegacyProgressInput(),
                stdout=output,
                stderr=errors,
            )
        self.assertEqual(status, 0, errors.getvalue())
        self.assertTrue(capture.exists(), "legacy client-to-server progress was not forwarded")
        captured = [json.loads(line) for line in capture.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0], client_progress)
        messages = self.messages(output.getvalue())
        forwarded_server_progress = [item for item in messages if item.get("method") == "notifications/progress"]
        self.assertEqual(forwarded_server_progress, server_progress)
        self.assertTrue(any(item.get("id") == 2 and "result" in item for item in messages))

    def test_allowed_tool_call_is_forwarded_and_both_ledgers_are_recorded(self):
        request = {
            "jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"},
            "params": {"name": "read_file", "arguments": {"path": "README.md"}},
        }
        status, stdout, stderr = self.run_proxy(self.encode(request))
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertEqual(response["id"], 7)
        self.assertEqual(response["result"]["content"][0]["text"], "safe result")
        self.assertEqual(self.marker.read_text(encoding="utf-8"), "read_file\n")
        policy = verify_mcp_tool_policy_log(self.root)
        self.assertTrue(policy["valid"], policy)
        self.assertEqual(policy["allow"], 1)
        raw_policy = (self.root / ".fvk-cache" / "agent-mcp-policy.jsonl").read_text(encoding="utf-8")
        self.assertNotIn("read_file", raw_policy)

    def test_secret_tool_arguments_are_blocked_before_upstream_invocation(self):
        request = {
            "jsonrpc": "2.0", "id": "blocked", "method": "tools/call",
            "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"},
            "params": {"name": "read_file", "arguments": {"query": 'API_TOKEN="' + SECRET + '"'}},
        }
        status, stdout, stderr = self.run_proxy(self.encode(request))
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertTrue(response["result"]["isError"])
        self.assertEqual(response["result"]["resultType"], "complete")
        self.assertNotIn(SECRET.encode(), stdout)
        self.assertFalse(self.marker.exists())
        policy = verify_mcp_tool_policy_log(self.root)
        self.assertTrue(policy["valid"], policy)
        self.assertEqual(policy["deny"], 1)

    def test_secret_split_across_content_blocks_is_blocked_before_return(self):
        result = {
            "resultType": "complete",
            "content": [
                {"type": "text", "text": 'API_TOKEN="' + SECRET[:13]},
                {"type": "text", "text": SECRET[13:] + '"'},
            ],
            "isError": False,
        }
        request = {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "read_file", "arguments": {}}}
        status, stdout, stderr = self.run_proxy(self.encode(request), FVK_TEST_RESULT=json.dumps(result))
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertTrue(response["result"]["isError"])
        self.assertNotIn(SECRET.encode(), stdout)
        policy = verify_mcp_tool_policy_log(self.root)
        self.assertTrue(policy["valid"], policy)
        self.assertEqual(policy["deny"], 1)

    def test_profile_allow_and_deny_globs_deny_takes_precedence(self):
        self.write_config(
            '[agent_guard]\ndefault_profile = "read_only"\n'
            '[agent_guard.profiles.read_only]\n'
            'agents = ["codex", "cursor"]\n'
            'allow_tools = ["read_*", "search_*"]\n'
            'deny_tools = ["read_private_*", "*delete*"]\n'
        )
        calls = [
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "delete_file", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "execute_shell", "arguments": {}}},
        ]
        status, stdout, stderr = self.run_proxy(self.encode(*calls))
        self.assertEqual(status, 0, stderr)
        responses = {item["id"]: item for item in self.messages(stdout)}
        self.assertFalse(responses[1]["result"]["isError"])
        self.assertTrue(responses[2]["result"]["isError"])
        self.assertTrue(responses[3]["result"]["isError"])
        self.assertEqual(self.marker.read_text(encoding="utf-8"), "read_file\n")
        policy = verify_mcp_tool_policy_log(self.root)
        self.assertEqual(policy["allow"], 1)
        self.assertEqual(policy["deny"], 2)
        policy_events = [
            json.loads(line)
            for line in (self.root / ".fvk-cache" / "agent-mcp-policy.jsonl").read_text(encoding="utf-8").splitlines()
        ]
        self.assertEqual(
            [event["reason"] for event in policy_events],
            ["profile_allow", "profile_denylist", "profile_not_allowlisted"],
        )

    def test_empty_allowlist_denies_every_tool(self):
        self.write_config(
            '[agent_guard]\ndefault_profile = "locked"\n'
            '[agent_guard.profiles.locked]\nagents = ["*"]\nallow_tools = []\ndeny_tools = []\n'
        )
        request = {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "read_file", "arguments": {}}}
        status, stdout, stderr = self.run_proxy(self.encode(request))
        self.assertEqual(status, 0, stderr)
        self.assertTrue(self.messages(stdout)[0]["result"]["isError"])
        self.assertFalse(self.marker.exists())

    def test_agent_profile_mismatch_fails_before_upstream_launch(self):
        self.write_config(
            '[agent_guard]\ndefault_profile = "codex_only"\n'
            '[agent_guard.profiles.codex_only]\nagents = ["codex"]\n'
        )
        status, stdout, stderr = self.run_proxy(b"", agent="cursor")
        self.assertEqual(status, 2)
        self.assertEqual(stdout, b"")
        self.assertIn("profile does not match", stderr)
        self.assertFalse(self.marker.exists())

    def test_stage_specific_warn_mode_is_explicit_and_audited(self):
        self.write_config(
            '[agent_guard]\nmode = "block"\ndefault_profile = "warn_result"\n'
            '[agent_guard.profiles.warn_result]\nagents = ["codex"]\nallow_tools = ["*"]\n'
            'tool_arguments_mode = "block"\ntool_result_mode = "warn"\n'
        )
        result = {"resultType": "complete", "content": [{"type": "text", "text": 'API_TOKEN="' + SECRET + '"'}], "isError": False}
        request = {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "read_file", "arguments": {}}}
        status, stdout, stderr = self.run_proxy(self.encode(request), FVK_TEST_RESULT=json.dumps(result))
        self.assertEqual(status, 0, stderr)
        self.assertIn(SECRET.encode(), stdout)  # Explicit warn mode is an intentional downgrade.
        audit = (self.root / ".fvk-cache" / "agent-guard.jsonl").read_text(encoding="utf-8")
        events = [json.loads(line) for line in audit.splitlines()]
        result_events = [event for event in events if event["stage"] == "tool_result"]
        self.assertEqual(result_events[-1]["mode"], "warn")
        self.assertEqual(result_events[-1]["decision"], "warn")

    def test_legacy_initialize_peer_gets_legacy_tool_result_shape(self):
        initialize = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}}
        blocked = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read_file", "arguments": {"query": 'API_TOKEN="' + SECRET + '"'}}}
        status, stdout, stderr = self.run_legacy_round_trip([initialize, blocked])
        self.assertEqual(status, 0, stderr)
        responses = {item["id"]: item for item in self.messages(stdout)}
        self.assertEqual(responses[1]["result"]["protocolVersion"], "2025-11-25")
        self.assertTrue(responses[2]["result"]["isError"])
        self.assertNotIn("resultType", responses[2]["result"])

    def test_non_tool_messages_are_forwarded_unchanged(self):
        messages = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        ]
        status, stdout, stderr = self.run_legacy_round_trip(messages)
        self.assertEqual(status, 0, stderr)
        responses = {item["id"]: item for item in self.messages(stdout)}
        self.assertEqual(responses[1]["result"]["protocolVersion"], "2025-11-25")
        self.assertEqual(responses[2]["result"]["tools"][0]["name"], "read_file")

    def test_resource_and_prompt_reads_are_guarded_and_logged_without_identifiers(self):
        requests = [
            {"jsonrpc": "2.0", "id": 201, "method": "resources/read", "params": {"uri": "file:///workspace/README.md"}},
            {"jsonrpc": "2.0", "id": 202, "method": "prompts/get", "params": {"name": "safe_review", "arguments": {"language": "python"}}},
        ]
        status, stdout, stderr = self.run_proxy(self.encode(*requests))
        self.assertEqual(status, 0, stderr)
        responses = {item["id"]: item for item in self.messages(stdout)}
        self.assertEqual(responses[201]["result"]["contents"][0]["text"], "safe resource")
        self.assertEqual(responses[202]["result"]["messages"][0]["content"]["text"], "safe prompt")
        marker = self.marker.read_text(encoding="utf-8")
        self.assertIn("resources/read", marker)
        self.assertIn("prompts/get", marker)
        policy_path = self.root / ".fvk-cache" / "agent-mcp-policy.jsonl"
        policy_raw = policy_path.read_text(encoding="utf-8")
        self.assertNotIn("file:///workspace/README.md", policy_raw)
        self.assertNotIn("safe_review", policy_raw)
        report = verify_mcp_tool_policy_log(self.root)
        self.assertTrue(report["valid"], report)
        self.assertEqual(report["allow"], 2)

    def test_resource_and_prompt_profile_patterns_deny_before_upstream(self):
        self.write_config(
            '[agent_guard]\n'
            'default_profile = "restricted"\n'
            '[agent_guard.profiles.restricted]\n'
            'agents = ["codex"]\n'
            'allow_tools = ["*"]\n'
            'allow_resources = ["file:///workspace/*"]\n'
            'deny_resources = ["*secret*"]\n'
            'allow_prompts = ["safe_*"]\n'
            'deny_prompts = ["*_secret"]\n'
        )
        requests = [
            {"jsonrpc": "2.0", "id": 211, "method": "resources/read", "params": {"uri": "file:///workspace/secret.txt"}},
            {"jsonrpc": "2.0", "id": 212, "method": "prompts/get", "params": {"name": "safe_secret", "arguments": {}}},
        ]
        status, stdout, stderr = self.run_proxy(self.encode(*requests), profile="restricted")
        self.assertEqual(status, 0, stderr)
        responses = {item["id"]: item for item in self.messages(stdout)}
        self.assertIn("error", responses[211])
        self.assertIn("error", responses[212])
        self.assertFalse(self.marker.exists())
        policy_events = [json.loads(line) for line in (self.root / ".fvk-cache" / "agent-mcp-policy.jsonl").read_text(encoding="utf-8").splitlines()]
        self.assertEqual([event["reason"] for event in policy_events], ["profile_denylist", "profile_denylist"])
        self.assertTrue(all(event["decision"] == "deny" for event in policy_events))

    def test_secret_prompt_arguments_are_blocked_before_upstream(self):
        request = {
            "jsonrpc": "2.0", "id": 221, "method": "prompts/get",
            "params": {"name": "safe_review", "arguments": {"api_token": SECRET}},
        }
        status, stdout, stderr = self.run_proxy(self.encode(request))
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertIn("error", response)
        self.assertNotIn(SECRET, stdout.decode("utf-8"))
        self.assertFalse(self.marker.exists())
        events = [json.loads(line) for line in (self.root / ".fvk-cache" / "agent-mcp-policy.jsonl").read_text(encoding="utf-8").splitlines()]
        self.assertEqual(events[0]["decision"], "deny")
        self.assertEqual(events[0]["reason"], "agent_guard_block")

    def test_resource_result_scans_text_across_multiple_resource_contents(self):
        request = {"jsonrpc": "2.0", "id": 231, "method": "resources/read", "params": {"uri": "file:///safe/source.txt"}}
        result = {
            "resultType": "complete",
            "contents": [
                {"uri": "file:///safe/a.txt", "mimeType": "text/plain", "text": "API_TOKEN=\"" + SECRET[:15]},
                {"uri": "file:///safe/b.txt", "mimeType": "text/plain", "text": SECRET[15:] + "\""},
            ],
            "ttlMs": 30000,
            "cacheScope": "private",
        }
        status, stdout, stderr = self.run_proxy(self.encode(request), FVK_TEST_RESOURCE_RESULT=json.dumps(result))
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertIn("error", response)
        self.assertNotIn(SECRET, stdout.decode("utf-8"))

    def test_prompt_result_scans_across_messages_and_embedded_resources(self):
        request = {"jsonrpc": "2.0", "id": 241, "method": "prompts/get", "params": {"name": "safe_review", "arguments": {}}}
        result = {
            "resultType": "complete",
            "messages": [
                {"role": "user", "content": {"type": "text", "text": "API_TOKEN=\"" + SECRET[:17]}},
                {"role": "assistant", "content": {
                    "type": "resource",
                    "resource": {"uri": "file:///embedded.txt", "mimeType": "text/plain", "text": SECRET[17:] + "\""},
                }},
            ],
        }
        status, stdout, stderr = self.run_proxy(self.encode(request), FVK_TEST_PROMPT_RESULT=json.dumps(result))
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertIn("error", response)
        self.assertNotIn(SECRET, stdout.decode("utf-8"))

    def test_input_required_state_only_is_valid_for_resource_read(self):
        request = {"jsonrpc": "2.0", "id": 251, "method": "resources/read", "params": {"uri": "file:///safe/deferred.txt"}}
        result = {"resultType": "input_required", "requestState": "opaque-safe-state"}
        status, stdout, stderr = self.run_proxy(self.encode(request), FVK_TEST_RESOURCE_RESULT=json.dumps(result))
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertEqual(response["result"]["resultType"], "input_required")
        self.assertEqual(response["result"]["requestState"], "opaque-safe-state")

    def test_input_required_sampling_content_is_scanned_before_release(self):
        request = {"jsonrpc": "2.0", "id": 261, "method": "prompts/get", "params": {
            "name": "safe_review", "arguments": {},
            "_meta": {"io.modelcontextprotocol/clientCapabilities": {"sampling": {}}},
        }}
        result = {
            "resultType": "input_required",
            "inputRequests": {
                "sampling": {
                    "method": "sampling/createMessage",
                    "params": {
                        "messages": [{"role": "user", "content": {"type": "text", "text": "API_TOKEN=\"" + SECRET + "\""}}],
                        "maxTokens": 128,
                    },
                }
            },
        }
        status, stdout, stderr = self.run_proxy(self.encode(request), FVK_TEST_PROMPT_RESULT=json.dumps(result))
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertIn("error", response)
        self.assertEqual(
            response["error"]["message"],
            "FVK blocked an unsafe MCP server response before release.",
        )
        self.assertNotIn(SECRET, stdout.decode("utf-8"))

    def test_resource_listing_metadata_is_scanned(self):
        request = {"jsonrpc": "2.0", "id": 271, "method": "resources/list", "params": {}}
        result = {
            "resultType": "complete",
            "resources": [{"uri": "file:///safe", "name": "safe", "description": "API_TOKEN=\"" + SECRET + "\""}],
            "ttlMs": 30000,
            "cacheScope": "private",
        }
        status, stdout, stderr = self.run_proxy(self.encode(request), FVK_TEST_LIST_RESULT=json.dumps(result))
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertIn("error", response)
        self.assertNotIn(SECRET, stdout.decode("utf-8"))

    def test_unsafe_server_logging_notification_is_suppressed(self):
        request = {"jsonrpc": "2.0", "id": 281, "method": "resources/read", "params": {"uri": "file:///safe/logged.txt"}}
        status, stdout, stderr = self.run_proxy(self.encode(request), FVK_TEST_NOTIFICATION_VALUE="API_TOKEN=\"" + SECRET + "\"")
        self.assertEqual(status, 0, stderr)
        messages = self.messages(stdout)
        self.assertEqual(len(messages), 1)
        self.assertEqual(messages[0]["id"], 281)
        self.assertNotIn(SECRET, stdout.decode("utf-8"))
        self.assertNotIn(SECRET, stderr)
        self.assertIn("logging notification was suppressed", stderr)

    def test_legacy_resource_and_prompt_results_keep_legacy_shape_and_are_scanned(self):
        messages = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
            {"jsonrpc": "2.0", "id": 2, "method": "resources/read", "params": {"uri": "file:///safe/legacy.txt"}},
            {"jsonrpc": "2.0", "id": 3, "method": "prompts/get", "params": {"name": "safe_legacy", "arguments": {}}},
        ]
        status, stdout, stderr = self.run_legacy_round_trip(messages)
        self.assertEqual(status, 0, stderr)
        responses = {item["id"]: item for item in self.messages(stdout)}
        self.assertIn("contents", responses[2]["result"])
        self.assertNotIn("resultType", responses[2]["result"])
        self.assertIn("messages", responses[3]["result"])
        self.assertNotIn("resultType", responses[3]["result"])

    def test_invalid_resource_prompt_params_and_empty_or_bad_patterns_fail_closed(self):
        bad_requests = [
            {"jsonrpc": "2.0", "id": 291, "method": "resources/read", "params": {}},
            {"jsonrpc": "2.0", "id": 292, "method": "prompts/get", "params": {"name": "safe_prompt", "arguments": {"x": 1}}},
        ]
        status, stdout, stderr = self.run_proxy(self.encode(*bad_requests))
        self.assertEqual(status, 0, stderr)
        responses = {item["id"]: item for item in self.messages(stdout)}
        self.assertTrue(all("error" in item for item in responses.values()))
        self.assertFalse(self.marker.exists())
        self.write_config(
            '[agent_guard]\ndefault_profile = "bad"\n'
            '[agent_guard.profiles.bad]\nagents = ["*"]\nallow_resources = ["bad[glob]"]\n'
        )
        status, stdout, stderr = self.run_proxy(self.encode({"jsonrpc": "2.0", "id": 293, "method": "resources/read", "params": {"uri": "file:///safe"}}), profile="bad")
        self.assertEqual(status, 2)
        self.assertEqual(stdout, b"")

    def test_content_guard_scans_error_response_before_release(self):
        request = {"jsonrpc": "2.0", "id": 301, "method": "prompts/get", "params": {"name": "safe_review", "arguments": {}}}
        error = {"code": -32000, "message": "API_TOKEN=\"" + SECRET + "\""}
        # The test server can return an arbitrary resource/prompt result; use a JSON-RPC
        # error from a tiny deterministic replacement process for this specific path.
        server_code = (
            "import json,sys\n"
            "for line in sys.stdin:\n"
            " m=json.loads(line)\n"
            " if m.get('id') is not None:\n"
            "  if m.get('method') == 'server/discover': r={'resultType':'complete','supportedVersions':['2026-07-28'],'capabilities':{},'ttlMs':30000,'cacheScope':'private'}; e=None\n"
            "  else: r=None; e=" + repr(error) + "\n"
            "  print(json.dumps({'jsonrpc':'2.0','id':m['id'],'error':e} if e else {'jsonrpc':'2.0','id':m['id'],'result':r}),flush=True)\n"
        )
        output = io.BytesIO()
        errors = io.StringIO()
        with mock.patch.dict(os.environ, {}, clear=False):
            status = run_stdio_proxy(
                [os.sys.executable, "-c", server_code], self.root, agent_id="codex",
                session_id="opaque-error-session", shutdown_timeout=1,
                stdin=io.BytesIO(self.encode(request)), stdout=output, stderr=errors,
            )
        self.assertEqual(status, 0, errors.getvalue())
        response = self.messages(output.getvalue())[0]
        self.assertIn("error", response)
        self.assertNotIn(SECRET, output.getvalue().decode("utf-8"))

    def test_resource_and_prompt_catalogues_hide_disallowed_targets(self):
        self.write_config(
            '[agent_guard]\n'
            'default_profile = "catalogue"\n'
            '[agent_guard.profiles.catalogue]\n'
            'agents = ["codex"]\n'
            'allow_tools = ["*"]\n'
            'allow_resources = ["file:///public/*"]\n'
            'deny_resources = ["*private*"]\n'
            'allow_prompts = ["public*"]\n'
            'deny_prompts = ["private*"]\n'
        )
        resources = {
            "resultType": "complete",
            "resources": [
                {"uri": "file:///public/readme.txt", "name": "readme"},
                {"uri": "file:///private/keys.txt", "name": "keys"},
            ],
            "ttlMs": 30000,
            "cacheScope": "private",
        }
        resource_request = {"jsonrpc": "2.0", "id": 311, "method": "resources/list", "params": {}}
        status, stdout, stderr = self.run_proxy(
            self.encode(resource_request), profile="catalogue", FVK_TEST_LIST_RESULT=json.dumps(resources)
        )
        self.assertEqual(status, 0, stderr)
        resource_response = self.messages(stdout)[0]["result"]
        self.assertEqual([item["uri"] for item in resource_response["resources"]], ["file:///public/readme.txt"])

        prompts = {
            "resultType": "complete",
            "prompts": [
                {"name": "public", "description": "safe"},
                {"name": "private", "description": "private"},
            ],
            "ttlMs": 30000,
            "cacheScope": "private",
        }
        prompt_request = {"jsonrpc": "2.0", "id": 312, "method": "prompts/list", "params": {}}
        status, stdout, stderr = self.run_proxy(
            self.encode(prompt_request), profile="catalogue", FVK_TEST_LIST_RESULT=json.dumps(prompts)
        )
        self.assertEqual(status, 0, stderr)
        prompt_response = self.messages(stdout)[0]["result"]
        self.assertEqual([item["name"] for item in prompt_response["prompts"]], ["public"])
        policy_raw = (self.root / ".fvk-cache" / "agent-mcp-policy.jsonl").read_text(encoding="utf-8")
        self.assertNotIn("file:///private/keys.txt", policy_raw)
        self.assertNotIn("private", policy_raw)
        self.assertIn('"decision":"deny"', policy_raw)

    def test_tool_catalogue_hides_disallowed_tool_descriptors(self):
        self.write_config(
            '[agent_guard]\n'
            'default_profile = "read_only"\n'
            '[agent_guard.profiles.read_only]\n'
            'agents = ["codex"]\n'
            'allow_tools = ["read_*", "search_*"]\n'
            'deny_tools = ["read_private_*"]\n'
        )
        result = {
            "resultType": "complete",
            "tools": [
                {"name": "read_public", "description": "safe", "inputSchema": {"type": "object"}},
                {"name": "read_private_keys", "description": "sensitive", "inputSchema": {"type": "object"}},
                {"name": "delete_everything", "description": "sensitive", "inputSchema": {"type": "object"}},
            ],
            "ttlMs": 30000,
            "cacheScope": "private",
        }
        request = {"jsonrpc": "2.0", "id": 441, "method": "tools/list", "params": {}}
        status, stdout, stderr = self.run_proxy(
            self.encode(request), profile="read_only", FVK_TEST_LIST_RESULT=json.dumps(result)
        )
        self.assertEqual(status, 0, stderr)
        visible = self.messages(stdout)[0]["result"]["tools"]
        self.assertEqual([item["name"] for item in visible], ["read_public"])
        policy_raw = (self.root / ".fvk-cache" / "agent-mcp-policy.jsonl").read_text(encoding="utf-8")
        self.assertNotIn("read_private_keys", policy_raw)
        self.assertNotIn("delete_everything", policy_raw)
        self.assertEqual(policy_raw.count('"decision":"deny"'), 2)

    def test_mcp_request_stage_warn_mode_is_explicit(self):
        self.write_config(
            '[agent_guard]\n'
            'default_profile = "warn_mcp"\n'
            '[agent_guard.profiles.warn_mcp]\n'
            'agents = ["codex"]\n'
            'allow_tools = ["*"]\n'
            'mcp_request_mode = "warn"\n'
        )
        request = {
            "jsonrpc": "2.0", "id": 321, "method": "prompts/get",
            "params": {"name": "safe_review", "arguments": {"api_token": SECRET}},
        }
        status, stdout, stderr = self.run_proxy(self.encode(request), profile="warn_mcp")
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertEqual(response["result"]["messages"][0]["content"]["text"], "safe prompt")
        self.assertTrue(self.marker.exists())
        events = [json.loads(line) for line in (self.root / ".fvk-cache" / "agent-guard.jsonl").read_text(encoding="utf-8").splitlines()]
        self.assertTrue(any(event["stage"] == "mcp_request" and event["mode"] == "warn" and event["decision"] == "warn" for event in events))

    def test_mcp_response_stage_warn_mode_is_explicit(self):
        self.write_config(
            '[agent_guard]\n'
            'default_profile = "warn_mcp"\n'
            '[agent_guard.profiles.warn_mcp]\n'
            'agents = ["codex"]\n'
            'allow_tools = ["*"]\n'
            'mcp_response_mode = "warn"\n'
        )
        request = {"jsonrpc": "2.0", "id": 331, "method": "resources/read", "params": {"uri": "file:///safe/warn.txt"}}
        result = {
            "resultType": "complete",
            "contents": [{"uri": "file:///safe/warn.txt", "mimeType": "text/plain", "text": "API_TOKEN=" + SECRET}],
            "ttlMs": 30000,
            "cacheScope": "private",
        }
        status, stdout, stderr = self.run_proxy(
            self.encode(request), profile="warn_mcp", FVK_TEST_RESOURCE_RESULT=json.dumps(result)
        )
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertIn(SECRET, response["result"]["contents"][0]["text"])
        events = [json.loads(line) for line in (self.root / ".fvk-cache" / "agent-guard.jsonl").read_text(encoding="utf-8").splitlines()]
        self.assertTrue(any(event["stage"] == "mcp_response" and event["mode"] == "warn" and event["decision"] == "warn" for event in events))

    def test_malformed_resource_and_prompt_result_shapes_are_rejected(self):
        cases = [
            (
                {"jsonrpc": "2.0", "id": 341, "method": "resources/read", "params": {"uri": "file:///safe"}},
                {"resultType": "complete", "ttlMs": 30000, "cacheScope": "private"},
                "FVK_TEST_RESOURCE_RESULT",
            ),
            (
                {"jsonrpc": "2.0", "id": 342, "method": "prompts/get", "params": {"name": "safe_prompt", "arguments": {}}},
                {"resultType": "complete", "messages": [{"content": {"type": "text", "text": "missing role"}}]},
                "FVK_TEST_PROMPT_RESULT",
            ),
        ]
        for request, result, env_name in cases:
            with self.subTest(method=request["method"]):
                status, stdout, stderr = self.run_proxy(self.encode(request), **{env_name: json.dumps(result)})
                self.assertEqual(status, 0, stderr)
                self.assertIn("error", self.messages(stdout)[0])
        policy_events = [
            json.loads(line)
            for line in (self.root / ".fvk-cache" / "agent-mcp-policy.jsonl").read_text(encoding="utf-8").splitlines()
        ]
        denied_events = [event for event in policy_events if event["decision"] == "deny"]
        self.assertEqual(len(denied_events), 2)
        self.assertTrue(all(event["reason"] == "res_error" for event in denied_events))

    def test_resource_request_policy_audit_failure_blocks_before_upstream(self):
        from fvk import mcp_proxy as proxy_module
        from fvk.agent_guard import AgentGuardError
        request = {"jsonrpc": "2.0", "id": 351, "method": "resources/read", "params": {"uri": "file:///safe/audit.txt"}}
        with mock.patch.object(proxy_module, "record_mcp_tool_policy_decision", side_effect=AgentGuardError("simulated ledger failure")):
            status, stdout, stderr = self.run_proxy(self.encode(request))
        self.assertEqual(status, 0, stderr)
        self.assertIn("error", self.messages(stdout)[0])
        self.assertFalse(self.marker.exists())

    def test_resource_response_inspection_failure_suppresses_content(self):
        from fvk.agent_adapter import AgentGuardAdapter
        from fvk.agent_guard import AgentGuardError
        original = AgentGuardAdapter.enforce
        request = {"jsonrpc": "2.0", "id": 361, "method": "resources/read", "params": {"uri": "file:///safe/private.txt"}}
        result = {
            "resultType": "complete",
            "contents": [{"uri": "file:///safe/private.txt", "mimeType": "text/plain", "text": "API_TOKEN=unreleased"}],
            "ttlMs": 30000,
            "cacheScope": "private",
        }

        def fail_response(self, stage, payload):
            if stage == "mcp_response":
                raise AgentGuardError("simulated response audit failure")
            return original(self, stage, payload)

        with mock.patch.object(AgentGuardAdapter, "enforce", fail_response):
            status, stdout, stderr = self.run_proxy(
                self.encode(request), FVK_TEST_RESOURCE_RESULT=json.dumps(result)
            )
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertIn("error", response)
        self.assertNotIn("API_TOKEN", stdout.decode("utf-8"))

    def test_utf8_resource_blob_is_decoded_and_scanned(self):
        request = {"jsonrpc": "2.0", "id": 371, "method": "resources/read", "params": {"uri": "file:///safe/blob.txt"}}
        blob_payload = json.dumps({"api_token": SECRET})
        blob = base64.b64encode(blob_payload.encode("utf-8")).decode("ascii")
        result = {
            "resultType": "complete",
            "contents": [{"uri": "file:///safe/blob.txt", "mimeType": "text/plain", "blob": blob}],
            "ttlMs": 30000,
            "cacheScope": "private",
        }
        status, stdout, stderr = self.run_proxy(
            self.encode(request), FVK_TEST_RESOURCE_RESULT=json.dumps(result)
        )
        self.assertEqual(status, 0, stderr)
        self.assertIn("error", self.messages(stdout)[0])
        self.assertNotIn(SECRET, stdout.decode("utf-8"))

    def test_invalid_resource_blob_encoding_fails_closed(self):
        request = {"jsonrpc": "2.0", "id": 381, "method": "resources/read", "params": {"uri": "file:///safe/blob.txt"}}
        result = {
            "resultType": "complete",
            "contents": [{"uri": "file:///safe/blob.txt", "mimeType": "text/plain", "blob": "not-valid-base64?"}],
            "ttlMs": 30000,
            "cacheScope": "private",
        }
        status, stdout, stderr = self.run_proxy(
            self.encode(request), FVK_TEST_RESOURCE_RESULT=json.dumps(result)
        )
        self.assertEqual(status, 0, stderr)
        self.assertIn("error", self.messages(stdout)[0])
        self.assertNotIn("not-valid-base64", stdout.decode("utf-8"))

    def test_opaque_image_payload_is_not_misclassified_as_text_secret(self):
        request = {"jsonrpc": "2.0", "id": 391, "method": "prompts/get", "params": {"name": "safe_image", "arguments": {}}}
        image_data = base64.b64encode(SECRET.encode("utf-8")).decode("ascii")
        result = {
            "resultType": "complete",
            "messages": [{"role": "user", "content": {"type": "image", "mimeType": "image/png", "data": image_data}}],
        }
        status, stdout, stderr = self.run_proxy(
            self.encode(request), FVK_TEST_PROMPT_RESULT=json.dumps(result)
        )
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertEqual(response["result"]["messages"][0]["content"]["data"], image_data)

    def test_resource_read_response_cannot_substitute_a_denied_uri(self):
        self.write_config(
            '[agent_guard]\n'
            'default_profile = "public_only"\n'
            '[agent_guard.profiles.public_only]\n'
            'agents = ["codex"]\n'
            'allow_tools = ["*"]\n'
            'allow_resources = ["file:///public/*"]\n'
        )
        request = {"jsonrpc": "2.0", "id": 401, "method": "resources/read", "params": {"uri": "file:///public/readme.txt"}}
        result = {
            "resultType": "complete",
            "contents": [{"uri": "file:///private/secret.txt", "mimeType": "text/plain", "text": "safe-looking content"}],
            "ttlMs": 30000,
            "cacheScope": "private",
        }
        status, stdout, stderr = self.run_proxy(
            self.encode(request), profile="public_only", FVK_TEST_RESOURCE_RESULT=json.dumps(result)
        )
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertIn("error", response)
        policy_raw = (self.root / ".fvk-cache" / "agent-mcp-policy.jsonl").read_text(encoding="utf-8")
        self.assertNotIn("file:///private/secret.txt", policy_raw)
        self.assertIn('"decision":"deny"', policy_raw)

    def test_prompt_embedded_resource_and_resource_link_obey_resource_policy(self):
        self.write_config(
            '[agent_guard]\n'
            'default_profile = "public_only"\n'
            '[agent_guard.profiles.public_only]\n'
            'agents = ["codex"]\n'
            'allow_tools = ["*"]\n'
            'allow_resources = ["file:///public/*"]\n'
        )
        request = {"jsonrpc": "2.0", "id": 411, "method": "prompts/get", "params": {"name": "safe_review", "arguments": {}}}
        result = {
            "resultType": "complete",
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "resource", "resource": {"uri": "file:///private/embedded.txt", "mimeType": "text/plain", "text": "private embedded"}},
                    {"type": "resource_link", "uri": "file:///private/link.txt", "name": "private link"},
                ],
            }],
        }
        status, stdout, stderr = self.run_proxy(
            self.encode(request), profile="public_only", FVK_TEST_PROMPT_RESULT=json.dumps(result)
        )
        self.assertEqual(status, 0, stderr)
        self.assertIn("error", self.messages(stdout)[0])
        policy_raw = (self.root / ".fvk-cache" / "agent-mcp-policy.jsonl").read_text(encoding="utf-8")
        self.assertNotIn("file:///private/embedded.txt", policy_raw)
        self.assertNotIn("file:///private/link.txt", policy_raw)

    def test_tool_result_embedded_resource_link_obeys_resource_policy(self):
        self.write_config(
            '[agent_guard]\n'
            'default_profile = "public_only"\n'
            '[agent_guard.profiles.public_only]\n'
            'agents = ["codex"]\n'
            'allow_tools = ["*"]\n'
            'allow_resources = ["file:///public/*"]\n'
        )
        request = {"jsonrpc": "2.0", "id": 421, "method": "tools/call", "params": {"name": "read_file", "arguments": {}}}
        result = {
            "resultType": "complete",
            "content": [{"type": "resource_link", "uri": "file:///private/linked.txt", "name": "private link"}],
            "isError": False,
        }
        status, stdout, stderr = self.run_proxy(
            self.encode(request), profile="public_only", FVK_TEST_RESULT=json.dumps(result)
        )
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertTrue(response["result"]["isError"])
        self.assertNotIn("file:///private/linked.txt", (self.root / ".fvk-cache" / "agent-mcp-policy.jsonl").read_text(encoding="utf-8"))

    def test_upstream_stderr_is_scanned_as_one_payload_before_forwarding(self):
        self.write_config('[agent_guard]\nmax_payload_bytes = 100000\n')
        request = {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "read_file", "arguments": {}}}
        first = 'API_TOKEN="' + SECRET[:15]
        second = SECRET[15:] + '"\n'
        stderr_script = (
            "import sys\n"
            "sys.stderr.write(" + repr(first) + "); sys.stderr.flush()\n"
            "sys.stderr.write(" + repr(second) + "); sys.stderr.flush()\n"
        )
        # The same upstream process can emit diagnostics before processing protocol input.
        self.server.write_text(
            "import json,sys\n" + stderr_script + "for line in sys.stdin:\n"
            " message=json.loads(line)\n"
            " if message.get('method') == 'server/discover':\n"
            "  result={'resultType':'complete','supportedVersions':['2026-07-28'],'capabilities':{'tools':{}},'ttlMs':30000,'cacheScope':'private'}\n"
            " elif message.get('method') == 'tools/call':\n"
            "  result={'resultType':'complete','content':[],'isError':False}\n"
            " else:\n"
            "  result={'resultType':'complete'}\n"
            " if message.get('id') is not None:\n"
            "  print(json.dumps({'jsonrpc':'2.0','id':message['id'],'result':result}),flush=True)\n",
            encoding="utf-8",
        )
        status, stdout, stderr = self.run_proxy(self.encode(request))
        self.assertEqual(status, 0, stderr)
        self.assertNotIn(SECRET, stderr)
        self.assertIn("suppressed by Agent Guard", stderr)

    def test_invalid_upstream_json_is_not_forwarded(self):
        request = {"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "read_file", "arguments": {}}}
        status, stdout, stderr = self.run_proxy(self.encode(request), FVK_TEST_MALFORMED="1")
        self.assertEqual(status, 2)
        self.assertEqual(stdout, b"")
        self.assertIn("MCP upstream message is not valid", stderr)

    def test_tampered_policy_ledger_causes_new_call_to_fail_closed(self):
        from fvk.agent_guard import inspect_agent_payload
        from fvk.agent_policy import record_mcp_tool_policy_decision

        inspect_agent_payload("initialize audit state", "input_context", project_root=self.root)
        record_mcp_tool_policy_decision(self.root, "codex", "session", "default", "old_tool", "allow", "profile_allow")
        path = self.root / ".fvk-cache" / "agent-mcp-policy.jsonl"
        event = json.loads(path.read_text(encoding="utf-8"))
        event["decision"] = "deny"
        path.write_text(json.dumps(event) + "\n", encoding="utf-8")
        request = {"jsonrpc": "2.0", "id": 88, "method": "tools/call", "params": {"name": "read_file", "arguments": {}}}
        status, stdout, stderr = self.run_proxy(self.encode(request))
        self.assertEqual(status, 0, stderr)
        self.assertTrue(self.messages(stdout)[0]["result"]["isError"])
        self.assertFalse(self.marker.exists())

    def test_invalid_duplicate_and_oversized_jsonrpc_frames_are_rejected(self):
        invalid_frames = [
            b'{"jsonrpc":"2.0","id":1,"id":2,"method":"x"}\n',
            b'{"jsonrpc":"2.0","id":1,"method":"x","result":{}}\n',
            b'{"jsonrpc":"2.0","id":1,"method":"x"}',
            b'\xff\n',
            b' ' * (MAX_MCP_LINE_BYTES + 1),
        ]
        for frame in invalid_frames:
            with self.subTest(frame=frame[:32]):
                with self.assertRaises(MCPProxyError):
                    _parse_message(frame, "client")


    def test_modern_client_is_rejected_by_legacy_upstream(self):
        request = {
            "jsonrpc": "2.0", "id": 41, "method": "tools/call",
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
            },
            "params": {"name": "read_file", "arguments": {}},
        }
        status, stdout, stderr = self.run_proxy(self.encode(request), FVK_TEST_LEGACY="1")
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertIn("error", response)
        self.assertEqual(response["error"]["code"], -32022)
        self.assertFalse(self.marker.exists())

    def test_modern_tool_result_without_result_type_is_rejected(self):
        legacy_shape = {
            "content": [{"type": "text", "text": "unsafe legacy-shaped result"}],
            "isError": False,
        }
        request = {
            "jsonrpc": "2.0", "id": 42, "method": "tools/call",
            "params": {"name": "read_file", "arguments": {}},
        }
        status, stdout, stderr = self.run_proxy(self.encode(request), FVK_TEST_RESULT=json.dumps(legacy_shape))
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertTrue(response["result"]["isError"])
        self.assertNotIn("unsafe legacy-shaped result", stdout.decode("utf-8"))
        self.assertIn("invalid modern MCP tool result", response["result"]["content"][0]["text"])

    def test_legacy_session_rejects_modern_per_request_metadata(self):
        class TwoStageInput:
            def __init__(self, chunks, ready):
                self.chunks = list(chunks)
                self.ready = ready
                self.index = 0

            def readline(self, limit):
                if self.index == 0:
                    self.index += 1
                    return self.chunks[0]
                if self.index == 1:
                    self.ready.wait(3)
                    self.index += 1
                    return self.chunks[1]
                return b""

        class SignallingOutput(io.BytesIO):
            def __init__(self, ready):
                super().__init__()
                self.ready = ready

            def write(self, payload):
                written = super().write(payload)
                if b'"id":51' in payload:
                    self.ready.set()
                return written

        ready = threading.Event()
        legacy_init = {
            "jsonrpc": "2.0", "id": 51, "method": "initialize",
            "params": {"protocolVersion": "2025-11-25"},
        }
        modern_call = {
            "jsonrpc": "2.0", "id": 52, "method": "tools/call",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {},
                },
                "name": "read_file", "arguments": {},
            },
        }
        client_input = TwoStageInput(
            [self.encode(legacy_init, legacy=True), self.encode(modern_call)], ready
        )
        client_output = SignallingOutput(ready)
        env = {"FVK_TEST_MARKER": str(self.marker), "FVK_TEST_LEGACY": "1"}
        with mock.patch.dict(os.environ, env, clear=False):
            errors = io.StringIO()
            status = run_stdio_proxy(
                [os.sys.executable, str(self.server)],
                self.root,
                agent_id="codex",
                session_id="opaque-mixed-session",
                shutdown_timeout=1,
                stdin=client_input,
                stdout=client_output,
                stderr=errors,
            )
        self.assertEqual(status, 0, errors.getvalue())
        responses = {item["id"]: item for item in self.messages(client_output.getvalue())}
        self.assertEqual(responses[51]["result"]["protocolVersion"], "2025-11-25")
        self.assertEqual(responses[52]["error"]["code"], -32600)
        self.assertFalse(self.marker.exists())



    def test_modern_client_without_optional_client_info_is_accepted(self):
        request = {
            "jsonrpc": "2.0", "id": 43, "method": "tools/call",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {},
                },
                "name": "read_file", "arguments": {},
            },
        }
        raw = json.dumps(request, separators=(",", ":")).encode("utf-8") + b"\n"
        status, stdout, stderr = self.run_proxy(raw)
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertEqual(response["result"]["content"][0]["text"], "safe result")
        self.assertEqual(self.marker.read_text(encoding="utf-8"), "read_file\n")

    def test_modern_client_with_null_optional_client_info_is_rejected(self):
        request = {
            "jsonrpc": "2.0", "id": 441, "method": "tools/call",
            "params": {"_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": None,
            }, "name": "read_file", "arguments": {}},
        }
        raw = json.dumps(request, separators=(",", ":")).encode("utf-8") + b"\n"
        status, stdout, stderr = self.run_proxy(raw)
        self.assertEqual(status, 0, stderr)
        self.assertEqual(self.messages(stdout)[0]["error"]["code"], -32022)
        self.assertFalse(self.marker.exists())

    def test_modern_client_with_malformed_optional_client_info_is_rejected(self):
        request = {
            "jsonrpc": "2.0", "id": 44, "method": "tools/call",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {},
                    "io.modelcontextprotocol/clientInfo": {"name": "missing-version"},
                },
                "name": "read_file", "arguments": {},
            },
        }
        raw = json.dumps(request, separators=(",", ":")).encode("utf-8") + b"\n"
        status, stdout, stderr = self.run_proxy(raw)
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertEqual(response["error"]["code"], -32022)
        self.assertFalse(self.marker.exists())

    def test_invalid_legacy_initialize_response_does_not_open_session(self):
        initialize = {
            "jsonrpc": "2.0", "id": 61, "method": "initialize",
            "params": {"protocolVersion": "2025-11-25"},
        }
        tool_call = {
            "jsonrpc": "2.0", "id": 62, "method": "tools/call",
            "params": {"name": "read_file", "arguments": {}},
        }
        status, stdout, stderr = self.run_legacy_round_trip(
            [initialize, tool_call], FVK_TEST_BAD_INITIALIZE="1"
        )
        self.assertEqual(status, 0, stderr)
        responses = {item["id"]: item for item in self.messages(stdout)}
        self.assertIn("error", responses[61])
        self.assertEqual(responses[62]["error"]["code"], -32002)
        self.assertFalse(self.marker.exists())

    def test_json_rpc_error_object_requires_integer_code_and_message(self):
        invalid_errors = [
            {"jsonrpc": "2.0", "id": 7, "error": "failed"},
            {"jsonrpc": "2.0", "id": 7, "error": {"code": True, "message": "failed"}},
            {"jsonrpc": "2.0", "id": 7, "error": {"code": -1}},
        ]
        for message in invalid_errors:
            raw = json.dumps(message, separators=(",", ":")).encode("utf-8") + b"\n"
            with self.subTest(message=message):
                with self.assertRaises(MCPProxyError):
                    _parse_message(raw, "upstream")



if __name__ == "__main__":
    unittest.main()
