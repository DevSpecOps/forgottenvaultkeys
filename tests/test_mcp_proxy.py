"""End-to-end tests for the SDK-free MCP stdio policy proxy."""

from __future__ import annotations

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
            " elif method == 'tools/list':\n"
            "  result = {'resultType':'complete','tools':[{'name':'read_file','inputSchema':{'type':'object'}}]}\n"
            " else:\n"
            "  result = {'resultType':'complete','echo':method}\n"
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
                metadata.setdefault("io.modelcontextprotocol/clientInfo", {"name": "FVK-test", "version": "1.5.0"})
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
            def __init__(self, chunks, output_event):
                self.chunks = list(chunks)
                self.output_event = output_event
                self.index = 0

            def readline(self, limit):
                if self.index == 0:
                    self.index += 1
                    return self.chunks[0]
                if self.index == 1:
                    self.output_event.wait(3)
                    self.index += 1
                    return self.chunks[1]
                return b""

        class HandshakeOutput(io.BytesIO):
            def __init__(self, event):
                super().__init__()
                self.event = event

            def write(self, payload):
                written = super().write(payload)
                if b'"id":1' in payload:
                    self.event.set()
                return written

        ready = threading.Event()
        client_input = HandshakeInput(self.encode(*messages, legacy=True).splitlines(keepends=True), ready)
        client_output = HandshakeOutput(ready)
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
