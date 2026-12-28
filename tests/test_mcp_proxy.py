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
from fvk.mcp_proxy import MAX_MCP_LINE_BYTES, MCPProxyError, _parse_message, run_stdio_proxy

SECRET = "x9K2mP8vQ4zL7wR1nB6jT3yF5hD0cG8s"  # fvk:ignore reason="synthetic MCP tool result fixture"


class TestMCPProxy(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="mcp")
        self.root = Path(self.temporary.name)
        self.server = self.root / "fake_mcp_server.py"
        self.marker = self.root / "tool-called.txt"
        self.server.write_text(
            "import json, os, sys\n"
            "marker = os.environ.get('FVK_TEST_MARKER')\n"
            "legacy = bool(os.environ.get('FVK_TEST_LEGACY'))\n"
            "for line in sys.stdin:\n"
            " message = json.loads(line)\n"
            " method = message.get('method')\n"
            " request_id = message.get('id')\n"
            " error = None\n"
            " if method == 'server/discover':\n"
            "  if legacy:\n"
            "   error = {'code':-32601,'message':'Method not found'}\n"
            "  else:\n"
            "   result = {'resultType':'complete','supportedVersions':['2026-07-28','2025-11-25'],'capabilities':{'tools':{}},'ttlMs':30000,'cacheScope':'private'}\n"
            " elif method == 'initialize':\n"
            "  result = {'protocolVersion':'2025-11-25','capabilities':{'tools':{}},'serverInfo':{'name':'fake-legacy','version':'1.0'}}\n"
            "  if os.environ.get('FVK_TEST_BAD_INITIALIZE'):\n"
            "   result.pop('serverInfo', None)\n"
            " elif method == 'tools/call':\n"
            "  if marker:\n"
            "   open(marker,'a',encoding='utf-8').write(message['params']['name']+'\\n')\n"
            "  if os.environ.get('FVK_TEST_MALFORMED'):\n"
            "   sys.stdout.write('not-json\\n'); sys.stdout.flush(); break\n"
            "  if os.environ.get('FVK_TEST_RESULT'):\n"
            "   result = json.loads(os.environ['FVK_TEST_RESULT'])\n"
            "  else:\n"
            "   result = {'resultType':'complete','content':[{'type':'text','text':'safe result'}],'isError':False}\n"
            " elif method == 'resources/read':\n"
            "  if marker:\n"
            "   open(marker,'a',encoding='utf-8').write('resources/read\\n')\n"
            "  if os.environ.get('FVK_TEST_RESOURCE_RESULT'):\n"
            "   result = json.loads(os.environ['FVK_TEST_RESOURCE_RESULT'])\n"
            "  elif legacy:\n"
            "   result = {'contents':[{'uri':message['params'].get('uri','file:///safe'),'mimeType':'text/plain','text':'safe resource'}]}\n"
            "  else:\n"
            "   result = {'resultType':'complete','contents':[{'uri':message['params'].get('uri','file:///safe'),'mimeType':'text/plain','text':'safe resource'}],'ttlMs':30000,'cacheScope':'private'}\n"
            " elif method == 'prompts/get':\n"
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
                metadata = dict(item.get("_meta", {})) if isinstance(item.get("_meta"), dict) else {}
                metadata.setdefault("io.modelcontextprotocol/protocolVersion", "2026-07-28")
                metadata.setdefault("io.modelcontextprotocol/clientCapabilities", {})
                metadata.setdefault("io.modelcontextprotocol/clientInfo", {"name": "FVK-test", "version": "1.7.0"})
                item["_meta"] = metadata
            encoded.append(json.dumps(item, separators=(",", ":")).encode("utf-8") + b"\n")
        return b"".join(encoded)

    @staticmethod
    def messages(raw: bytes) -> List[Dict[str, Any]]:
        return [json.loads(line) for line in raw.splitlines()]

    def run_proxy(self, payload: bytes, profile: str = None, agent: str = "codex", **env_values: str):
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
                shutdown_timeout=1,
                stdin=io.BytesIO(payload),
                stdout=output,
                stderr=errors,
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
        request = {"jsonrpc": "2.0", "id": 261, "method": "prompts/get", "params": {"name": "safe_review", "arguments": {}}}
        result = {
            "resultType": "input_required",
            "inputRequests": {
                "sampling": {
                    "method": "sampling/createMessage",
                    "params": {"messages": [{"role": "user", "content": {"type": "text", "text": "API_TOKEN=\"" + SECRET + "\""}}]},
                }
            },
        }
        status, stdout, stderr = self.run_proxy(self.encode(request), FVK_TEST_PROMPT_RESULT=json.dumps(result))
        self.assertEqual(status, 0, stderr)
        response = self.messages(stdout)[0]
        self.assertIn("error", response)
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
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
            },
            "params": {"name": "read_file", "arguments": {}},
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



    def test_modern_client_without_client_info_is_rejected_before_forwarding(self):
        request = {
            "jsonrpc": "2.0", "id": 43, "method": "tools/call",
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
            },
            "params": {"name": "read_file", "arguments": {}},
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
