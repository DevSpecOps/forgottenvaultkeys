"""Tests for framework-neutral synchronous/asynchronous Agent Guard adapters."""

import asyncio
import tempfile
import unittest
from pathlib import Path

from fvk.agent_adapter import AgentGuardAdapter, AgentGuardBlockedError
from fvk.agent_guard import AgentGuardError, verify_agent_audit_log

SYNTHETIC_SECRET = "x9K2mP8vQ4zL7wR1nB6jT3yF5hD0cG8s"  # fvk:ignore reason="synthetic detector fixture"


class TestAgentGuardAdapter(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.guard = AgentGuardAdapter(self.root, agent_id="test-agent", session_id="test-session")

    def tearDown(self):
        self.temp_dir.cleanup()

    def assert_adapter_traceback_redacted(self, error):
        traceback_node = error.__traceback__
        while traceback_node is not None:
            frame = traceback_node.tb_frame
            if frame.f_globals.get("__name__") == "fvk.agent_adapter":
                self.assertNotIn(SYNTHETIC_SECRET, repr(frame.f_locals))
            traceback_node = traceback_node.tb_next

    def test_inspect_and_enforce_all_four_boundary_stages(self):
        stages = (
            "input_context",
            "tool_arguments",
            "tool_result",
            "command_output",
        )
        for stage in stages:
            report = self.guard.enforce(stage, {"message": "harmless payload"})
            self.assertEqual(report["stage"], stage)
            self.assertFalse(report["blocked"])
        audit = verify_agent_audit_log(self.root)
        self.assertTrue(audit["valid"], audit)
        self.assertEqual(audit["events"], len(stages))

    def test_utf8_bytes_and_json_payloads_are_supported(self):
        text_report = self.guard.inspect("input_context", "plain UTF-8 context")
        bytes_report = self.guard.inspect("tool_result", "результат".encode("utf-8"))
        object_report = self.guard.inspect("command_output", {"status": "ok", "items": [1, 2]})
        self.assertEqual(text_report["decision"], "allow")
        self.assertEqual(bytes_report["decision"], "allow")
        self.assertEqual(object_report["decision"], "allow")
        self.assertEqual(verify_agent_audit_log(self.root)["events"], 3)

    def test_blocked_input_raises_without_echoing_payload(self):
        payload = 'API_TOKEN = "' + SYNTHETIC_SECRET + '"'
        with self.assertRaises(AgentGuardBlockedError) as raised:
            self.guard.enforce("input_context", payload)
        self.assertEqual(raised.exception.stage, "input_context")
        self.assertGreater(raised.exception.finding_count, 0)
        self.assertNotIn(SYNTHETIC_SECRET, str(raised.exception))
        self.assertTrue(verify_agent_audit_log(self.root)["valid"])

    def test_blocked_tool_arguments_prevent_function_invocation(self):
        calls = []

        def tool(query):
            calls.append(query)
            return {"ok": True}

        guarded = self.guard.guard_tool(tool)
        with self.assertRaises(AgentGuardBlockedError) as raised:
            guarded('API_TOKEN="' + SYNTHETIC_SECRET + '"')
        self.assertEqual(raised.exception.stage, "tool_arguments")
        self.assert_adapter_traceback_redacted(raised.exception)
        self.assertEqual(calls, [])
        self.assertTrue(verify_agent_audit_log(self.root)["valid"])
        self.assertEqual(verify_agent_audit_log(self.root)["events"], 1)

    def test_blocked_tool_result_is_not_returned_to_caller(self):
        calls = []
        result = {"API_TOKEN": SYNTHETIC_SECRET}

        def tool():
            calls.append("called")
            return result

        guarded = self.guard.guard_tool(tool)
        with self.assertRaises(AgentGuardBlockedError) as raised:
            guarded()
        self.assertEqual(raised.exception.stage, "tool_result")
        self.assert_adapter_traceback_redacted(raised.exception)
        self.assertEqual(calls, ["called"])
        self.assertNotIn(SYNTHETIC_SECRET, str(raised.exception))
        audit = verify_agent_audit_log(self.root)
        self.assertTrue(audit["valid"], audit)
        self.assertEqual(audit["events"], 2)

    def test_clean_tool_preserves_return_value_and_metadata(self):
        def lookup(query, limit=5):
            """Return a harmless search result."""
            return {"query": query, "limit": limit, "items": []}

        guarded = self.guard.guard_tool(lookup)
        self.assertEqual(guarded.__name__, lookup.__name__)
        self.assertEqual(guarded.__doc__, lookup.__doc__)
        self.assertIs(guarded.__wrapped__, lookup)
        self.assertEqual(guarded("docs", limit=2), {"query": "docs", "limit": 2, "items": []})
        audit = verify_agent_audit_log(self.root)
        self.assertTrue(audit["valid"], audit)
        self.assertEqual(audit["events"], 2)

    def test_bound_instance_method_does_not_serialize_the_instance(self):
        class Tool:
            def __init__(self):
                self.internal_state = object()

            def search(self, query):
                return {"query": query}

        instance = Tool()
        guarded = self.guard.guard_tool(instance.search)
        self.assertEqual(guarded("docs"), {"query": "docs"})
        self.assertEqual(verify_agent_audit_log(self.root)["events"], 2)


    def test_tool_argument_binding_includes_defaults_and_parameter_names(self):
        calls = []

        def tool(api_token=SYNTHETIC_SECRET):
            calls.append(api_token)
            return {"ok": True}

        with self.assertRaises(AgentGuardBlockedError) as raised:
            self.guard.guard_tool(tool)()
        self.assertEqual(raised.exception.stage, "tool_arguments")
        self.assertEqual(calls, [])

    def test_invalid_argument_binding_fails_before_tool_invocation(self):
        calls = []

        def tool(required_value):
            calls.append(required_value)
            return "must not execute"

        with self.assertRaises(AgentGuardError):
            self.guard.guard_tool(tool)()
        self.assertEqual(calls, [])

    def test_non_json_tool_payload_fails_closed_before_invocation(self):
        calls = []

        def tool(value):
            calls.append(value)
            return "should not run"

        guarded = self.guard.guard_tool(tool)
        with self.assertRaises(AgentGuardError) as raised:
            guarded(object())
        self.assertEqual(calls, [])
        self.assertNotIn("object at", str(raised.exception))
        self.assertFalse((self.root / ".fvk-cache" / "agent-guard.jsonl").exists())

    def test_nan_and_invalid_utf8_fail_closed(self):
        for payload in ({"value": float("nan")}, b"\xff"):
            with self.subTest(payload_type=type(payload).__name__):
                with self.assertRaises(AgentGuardError):
                    self.guard.inspect("tool_arguments", payload)
        self.assertFalse((self.root / ".fvk-cache" / "agent-guard.jsonl").exists())

    def test_warn_policy_records_finding_but_does_not_block_tool(self):
        (self.root / ".fvk.toml").write_text('[agent_guard]\nmode = "warn"\n', encoding="utf-8")
        calls = []

        def tool(query):
            calls.append(query)
            return {"ok": True}

        guarded = self.guard.guard_tool(tool)
        result = guarded('API_TOKEN="' + SYNTHETIC_SECRET + '"')
        self.assertEqual(result, {"ok": True})
        self.assertEqual(len(calls), 1)
        audit = verify_agent_audit_log(self.root)
        self.assertTrue(audit["valid"], audit)
        self.assertEqual(audit["events"], 2)

    def test_audit_policy_records_findings_but_does_not_block(self):
        (self.root / ".fvk.toml").write_text('[agent_guard]\nmode = "audit"\n', encoding="utf-8")
        report = self.guard.enforce("input_context", 'API_TOKEN="' + SYNTHETIC_SECRET + '"')
        self.assertEqual(report["decision"], "allow")
        self.assertGreater(report["finding_count"], 0)

    def test_async_tool_checks_arguments_and_result(self):
        calls = []

        async def tool(query):
            calls.append(query)
            await asyncio.sleep(0)
            return {"query": query, "status": "ok"}

        guarded = self.guard.guard_tool(tool)
        result = asyncio.run(guarded("safe query"))
        self.assertEqual(result, {"query": "safe query", "status": "ok"})
        self.assertEqual(calls, ["safe query"])
        audit = verify_agent_audit_log(self.root)
        self.assertTrue(audit["valid"], audit)
        self.assertEqual(audit["events"], 2)

    def test_async_tool_is_blocked_before_invocation(self):
        calls = []

        async def tool(query):
            calls.append(query)
            return "never called"

        guarded = self.guard.guard_tool(tool)
        with self.assertRaises(AgentGuardBlockedError) as raised:
            asyncio.run(guarded('API_TOKEN="' + SYNTHETIC_SECRET + '"'))
        self.assertEqual(raised.exception.stage, "tool_arguments")
        self.assertEqual(calls, [])
        self.assertEqual(verify_agent_audit_log(self.root)["events"], 1)

    def test_async_tool_result_is_blocked_before_return(self):
        async def tool():
            return {"API_TOKEN": SYNTHETIC_SECRET}

        guarded = self.guard.guard_tool(tool)
        with self.assertRaises(AgentGuardBlockedError) as raised:
            asyncio.run(guarded())
        self.assertEqual(raised.exception.stage, "tool_result")
        self.assertEqual(verify_agent_audit_log(self.root)["events"], 2)


    def test_tool_exception_with_secret_is_blocked_before_propagation(self):
        def tool():
            raise RuntimeError('API_TOKEN="' + SYNTHETIC_SECRET + '"')

        with self.assertRaises(AgentGuardBlockedError) as raised:
            self.guard.guard_tool(tool)()
        self.assertEqual(raised.exception.stage, "tool_result")
        self.assertNotIn(SYNTHETIC_SECRET, str(raised.exception))
        self.assertIsNone(raised.exception.__context__)
        self.assertIsNone(raised.exception.__cause__)
        self.assert_adapter_traceback_redacted(raised.exception)
        ledger = (self.root / ".fvk-cache" / "agent-guard.jsonl").read_text(encoding="utf-8")
        self.assertNotIn(SYNTHETIC_SECRET, ledger)
        self.assertNotIn("API_TOKEN", ledger)
        audit = verify_agent_audit_log(self.root)
        self.assertTrue(audit["valid"], audit)
        self.assertEqual(audit["events"], 2)


    def test_secret_in_chained_tool_exception_is_blocked_without_context_leak(self):
        def tool():
            try:
                raise RuntimeError("API_TOKEN=" + SYNTHETIC_SECRET)
            except RuntimeError as inner:
                raise ValueError("tool failed") from inner

        with self.assertRaises(AgentGuardBlockedError) as raised:
            self.guard.guard_tool(tool)()
        self.assertEqual(raised.exception.stage, "tool_result")
        self.assertIsNone(raised.exception.__context__)
        self.assertIsNone(raised.exception.__cause__)
        self.assert_adapter_traceback_redacted(raised.exception)
        self.assertNotIn(SYNTHETIC_SECRET, str(raised.exception))
        ledger = (self.root / ".fvk-cache" / "agent-guard.jsonl").read_text(encoding="utf-8")
        self.assertNotIn(SYNTHETIC_SECRET, ledger)

    def test_safe_tool_exception_is_inspected_then_propagated(self):
        def tool():
            raise ValueError("record not found")

        with self.assertRaisesRegex(ValueError, "record not found"):
            self.guard.guard_tool(tool)()
        audit = verify_agent_audit_log(self.root)
        self.assertTrue(audit["valid"], audit)
        self.assertEqual(audit["events"], 2)

    def test_async_tool_exception_with_secret_is_blocked(self):
        async def tool():
            raise RuntimeError('API_TOKEN="' + SYNTHETIC_SECRET + '"')

        with self.assertRaises(AgentGuardBlockedError) as raised:
            asyncio.run(self.guard.guard_tool(tool)())
        self.assertEqual(raised.exception.stage, "tool_result")
        self.assertNotIn(SYNTHETIC_SECRET, str(raised.exception))
        self.assertIsNone(raised.exception.__context__)
        self.assertIsNone(raised.exception.__cause__)
        self.assert_adapter_traceback_redacted(raised.exception)
        ledger = (self.root / ".fvk-cache" / "agent-guard.jsonl").read_text(encoding="utf-8")
        self.assertNotIn(SYNTHETIC_SECRET, ledger)
        self.assertNotIn("API_TOKEN", ledger)
        audit = verify_agent_audit_log(self.root)
        self.assertTrue(audit["valid"], audit)
        self.assertEqual(audit["events"], 2)

    def test_sync_function_returning_awaitable_is_rejected(self):
        calls = []

        async def delayed():
            return "not inspected"

        def tool():
            calls.append("called")
            return delayed()

        guarded = self.guard.guard_tool(tool)
        with self.assertRaises(AgentGuardError) as raised:
            guarded()
        self.assertEqual(calls, ["called"])
        self.assertIn("declare it with async def", str(raised.exception))


    def test_structured_arguments_preserve_unescaped_secret_context(self):
        raw_argument = 'API_TOKEN="' + SYNTHETIC_SECRET + '"'
        with self.assertRaises(AgentGuardBlockedError):
            self.guard.enforce("tool_arguments", {"query": raw_argument})
        logged = (self.root / ".fvk-cache" / "agent-guard.jsonl").read_text(encoding="utf-8")
        self.assertNotIn(SYNTHETIC_SECRET, logged)
        self.assertNotIn("API_TOKEN", logged)


    def test_serialization_failure_has_no_payload_in_error_or_traceback(self):
        class UnsupportedPayload:
            def __str__(self):
                return SYNTHETIC_SECRET

        with self.assertRaises(AgentGuardError) as raised:
            self.guard.inspect("input_context", UnsupportedPayload())
        self.assertNotIn(SYNTHETIC_SECRET, str(raised.exception))
        self.assertIsNone(raised.exception.__context__)
        self.assertIsNone(raised.exception.__cause__)
        self.assert_adapter_traceback_redacted(raised.exception)

    def test_circular_and_non_string_key_payloads_fail_closed(self):
        circular = []
        circular.append(circular)
        for payload in (circular, {1: "value"}):
            with self.subTest(payload_type=type(payload).__name__):
                with self.assertRaises(AgentGuardError):
                    self.guard.inspect("tool_arguments", payload)
        self.assertFalse((self.root / ".fvk-cache" / "agent-guard.jsonl").exists())


    def test_container_and_scalar_subclasses_are_rejected_without_execution(self):
        class HostileDict(dict):
            def __iter__(self):
                raise AssertionError("custom mapping code must not execute")

        class HostileString(str):
            def encode(self, *args, **kwargs):
                raise AssertionError("custom string code must not execute")

        for payload in (
            HostileDict({"safe": "value"}),
            HostileString("safe"),
            {HostileString("key"): "value"},
        ):
            with self.subTest(payload_type=type(payload).__name__):
                with self.assertRaises(AgentGuardError):
                    self.guard.inspect("tool_arguments", payload)
        self.assertFalse((self.root / ".fvk-cache" / "agent-guard.jsonl").exists())

    def test_excessive_nesting_fails_closed(self):
        payload = "leaf"
        for _ in range(66):
            payload = [payload]
        with self.assertRaises(AgentGuardError):
            self.guard.inspect("tool_arguments", payload)
        self.assertFalse((self.root / ".fvk-cache" / "agent-guard.jsonl").exists())

    def test_policy_error_fails_closed_before_tool_invocation(self):
        (self.root / ".fvk.toml").write_text('[agent_guard]\nmode = "pass-through"\n', encoding="utf-8")
        calls = []

        def tool(query):
            calls.append(query)
            return "must not execute"

        with self.assertRaises(AgentGuardError):
            self.guard.guard_tool(tool)("safe query")
        self.assertEqual(calls, [])

    def test_corrupted_audit_ledger_fails_closed_before_tool_invocation(self):
        self.guard.inspect("tool_result", "first event")
        log_path = self.root / ".fvk-cache" / "agent-guard.jsonl"
        log_path.write_text("{}\n", encoding="utf-8")
        calls = []

        def tool(query):
            calls.append(query)
            return "must not execute"

        with self.assertRaises(AgentGuardError) as raised:
            self.guard.guard_tool(tool)('API_TOKEN="' + SYNTHETIC_SECRET + '"')
        self.assertNotIn(SYNTHETIC_SECRET, str(raised.exception))
        self.assertIsNone(raised.exception.__context__)
        self.assertIsNone(raised.exception.__cause__)
        self.assert_adapter_traceback_redacted(raised.exception)
        self.assertEqual(calls, [])


    def test_corrupted_ledger_suppresses_secret_bearing_tool_exception(self):
        self.guard.inspect("tool_result", "initial clean event")
        log_path = self.root / ".fvk-cache" / "agent-guard.jsonl"
        log_path.write_text("{}\n", encoding="utf-8")

        def tool():
            raise RuntimeError("API_TOKEN=" + SYNTHETIC_SECRET)

        with self.assertRaises(AgentGuardError) as raised:
            self.guard.guard_tool(tool)()
        self.assertNotIn(SYNTHETIC_SECRET, str(raised.exception))
        self.assertIsNone(raised.exception.__context__)
        self.assertIsNone(raised.exception.__cause__)
        self.assert_adapter_traceback_redacted(raised.exception)

    def test_string_result_is_inspected_verbatim(self):
        def tool():
            return 'API_TOKEN="' + SYNTHETIC_SECRET + '"'

        with self.assertRaises(AgentGuardBlockedError) as raised:
            self.guard.guard_tool(tool)()
        self.assertEqual(raised.exception.stage, "tool_result")

    def test_bad_tool_input_type_is_rejected_at_registration(self):
        with self.assertRaises(AgentGuardError):
            self.guard.guard_tool(object())


    def test_sync_generator_secret_split_across_chunks_is_blocked_before_release(self):
        calls = []

        def tool():
            calls.append("started")
            yield 'API_TOKEN="' + SYNTHETIC_SECRET[:17]
            calls.append("finished")
            yield SYNTHETIC_SECRET[17:] + '"'

        guarded = self.guard.guard_tool(tool)
        with self.assertRaises(AgentGuardBlockedError) as raised:
            guarded()
        self.assertEqual(raised.exception.stage, "tool_result")
        self.assertIsNone(raised.exception.__context__)
        self.assertIsNone(raised.exception.__cause__)
        self.assert_adapter_traceback_redacted(raised.exception)
        self.assertEqual(calls, ["started", "finished"])
        self.assertEqual(verify_agent_audit_log(self.root)["events"], 2)

    def test_safe_sync_generator_is_buffered_then_replayed_in_order(self):
        yielded = []

        def tool():
            yielded.append("first")
            yield "alpha"
            yielded.append("second")
            yield "beta"

        result = self.guard.guard_tool(tool)()
        self.assertEqual(yielded, ["first", "second"])
        self.assertEqual(list(result), ["alpha", "beta"])
        audit = verify_agent_audit_log(self.root)
        self.assertTrue(audit["valid"], audit)
        self.assertEqual(audit["events"], 2)

    def test_sync_byte_stream_detects_split_secret_across_chunk_boundary(self):
        def tool():
            token = ('API_TOKEN="' + SYNTHETIC_SECRET + '"').encode("utf-8")
            yield token[:19]
            yield token[19:]

        with self.assertRaises(AgentGuardBlockedError) as raised:
            self.guard.guard_tool(tool)()
        self.assert_adapter_traceback_redacted(raised.exception)
        self.assertEqual(verify_agent_audit_log(self.root)["events"], 2)

    def test_async_generator_secret_split_across_chunks_is_blocked(self):
        async def tool():
            yield 'API_TOKEN="' + SYNTHETIC_SECRET[:13]
            await asyncio.sleep(0)
            yield SYNTHETIC_SECRET[13:] + '"'

        async def consume():
            return [item async for item in self.guard.guard_tool(tool)()]

        with self.assertRaises(AgentGuardBlockedError) as raised:
            asyncio.run(consume())
        self.assertEqual(raised.exception.stage, "tool_result")
        self.assertEqual(verify_agent_audit_log(self.root)["events"], 2)

    def test_async_coroutine_returning_async_stream_is_buffered(self):
        async def stream():
            yield "one"
            yield "two"

        async def tool():
            return stream()

        async def consume():
            result = await self.guard.guard_tool(tool)()
            return [item async for item in result]

        self.assertEqual(asyncio.run(consume()), ["one", "two"])
        self.assertEqual(verify_agent_audit_log(self.root)["events"], 2)

    def test_guard_stream_enforces_payload_limit_without_audit_or_release(self):
        (self.root / ".fvk.toml").write_text(
            '[agent_guard]\nmax_payload_bytes = 12\n', encoding="utf-8"
        )
        chunks = iter(("12345678", "90123"))
        with self.assertRaises(AgentGuardError):
            self.guard.guard_stream(chunks)
        self.assertFalse((self.root / ".fvk-cache" / "agent-guard.jsonl").exists())

    def test_stream_exception_is_inspected_before_propagation(self):
        def tool():
            yield "not released"
            raise RuntimeError('API_TOKEN="' + SYNTHETIC_SECRET + '"')

        with self.assertRaises(AgentGuardBlockedError) as raised:
            self.guard.guard_tool(tool)()
        self.assertEqual(raised.exception.stage, "tool_result")
        self.assertIsNone(raised.exception.__context__)
        self.assertIsNone(raised.exception.__cause__)
        self.assert_adapter_traceback_redacted(raised.exception)



    def test_sync_generator_is_closed_when_stream_limit_is_exceeded(self):
        (self.root / ".fvk.toml").write_text(
            '[agent_guard]\nmax_payload_bytes = 12\n', encoding="utf-8"
        )
        closed = []

        def tool():
            try:
                yield "aaaaaaaaaaaaa"
                yield "never reached"
            finally:
                closed.append(True)

        with self.assertRaises(AgentGuardError):
            self.guard.guard_tool(tool)()
        self.assertEqual(closed, [True])

    def test_async_generator_is_closed_when_stream_limit_is_exceeded(self):
        (self.root / ".fvk.toml").write_text(
            '[agent_guard]\nmax_payload_bytes = 12\n', encoding="utf-8"
        )
        closed = []

        async def tool():
            try:
                yield "aaaaaaaaaaaaa"
                yield "never reached"
            finally:
                closed.append(True)

        async def consume():
            try:
                return [item async for item in self.guard.guard_tool(tool)()]
            except AgentGuardError:
                self.assertEqual(closed, [True])
                raise

        with self.assertRaises(AgentGuardError):
            asyncio.run(consume())
        self.assertEqual(closed, [True])

    def test_utf8_character_split_across_byte_chunks_is_supported(self):
        def tool():
            yield b"caf\xc3"
            yield b"\xa9"

        self.assertEqual(list(self.guard.guard_tool(tool)()), [b"caf\xc3", b"\xa9"])
        self.assertEqual(verify_agent_audit_log(self.root)["events"], 2)

    def test_async_generator_secret_exception_is_redacted(self):
        async def tool():
            yield "safe prefix"
            raise RuntimeError('API_TOKEN="' + SYNTHETIC_SECRET + '"')

        async def consume():
            return [item async for item in self.guard.guard_tool(tool)()]

        with self.assertRaises(AgentGuardBlockedError) as raised:
            asyncio.run(consume())
        self.assertEqual(raised.exception.stage, "tool_result")
        self.assertIsNone(raised.exception.__context__)
        self.assertIsNone(raised.exception.__cause__)
        self.assert_adapter_traceback_redacted(raised.exception)
        self.assertNotIn(SYNTHETIC_SECRET, str(raised.exception))



    def test_partial_sync_stream_is_inspected_before_nonsecret_exception(self):
        def tool():
            yield 'API_TOKEN="' + SYNTHETIC_SECRET + '"'
            raise RuntimeError("synthetic producer failure")

        with self.assertRaises(AgentGuardBlockedError) as raised:
            self.guard.guard_tool(tool)()
        self.assertEqual(raised.exception.stage, "tool_result")
        self.assertIsNone(raised.exception.__context__)
        self.assertIsNone(raised.exception.__cause__)
        self.assert_adapter_traceback_redacted(raised.exception)
        self.assertEqual(verify_agent_audit_log(self.root)["events"], 2)

    def test_partial_async_stream_is_inspected_before_nonsecret_exception(self):
        async def tool():
            yield 'API_TOKEN="' + SYNTHETIC_SECRET + '"'
            await asyncio.sleep(0)
            raise RuntimeError("synthetic producer failure")

        async def consume():
            return [item async for item in self.guard.guard_tool(tool)()]

        with self.assertRaises(AgentGuardBlockedError) as raised:
            asyncio.run(consume())
        self.assertEqual(raised.exception.stage, "tool_result")
        self.assertIsNone(raised.exception.__context__)
        self.assertIsNone(raised.exception.__cause__)
        self.assert_adapter_traceback_redacted(raised.exception)
        self.assertEqual(verify_agent_audit_log(self.root)["events"], 2)

    def test_empty_sync_and_async_streams_are_allowed_without_empty_result_events(self):
        def sync_tool():
            if False:
                yield "unreachable"

        async def async_tool():
            if False:
                yield "unreachable"

        self.assertEqual(list(self.guard.guard_tool(sync_tool)()), [])

        async def consume_async():
            return [item async for item in self.guard.guard_tool(async_tool)()]

        self.assertEqual(asyncio.run(consume_async()), [])
        report = verify_agent_audit_log(self.root)
        self.assertTrue(report["valid"], report)
        self.assertEqual(report["events"], 2)  # arguments only; empty results have no payload event



if __name__ == "__main__":
    unittest.main()
