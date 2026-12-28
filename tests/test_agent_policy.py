"""Tests for the payload-free MCP policy decision audit ledger."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fvk.agent_guard import AgentGuardError, inspect_agent_payload, verify_agent_audit_log
from fvk.agent_policy import (
    export_agent_guard_audit,
    record_mcp_tool_policy_decision,
    summarize_agent_guard_audit,
    verify_mcp_tool_policy_log,
)
from fvk.config import FVKConfigError, _validate_config, load_config, parse_toml_fallback
from fvk.mcp_proxy import _resolve_profile
from fvk.scanner import main


class TestAgentPolicyLedger(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="fvk-agent-policy-")
        self.root = Path(self.temporary.name)
        self.export_root = self.root.parent

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def write_config(self, content: str) -> None:
        (self.root / ".fvk.toml").write_text(content, encoding="utf-8")

    def record(self, name: str, decision: str, reason: str):
        if not (self.root / ".fvk-cache" / "agent-guard.jsonl").exists():
            inspect_agent_payload("initialize policy audit", "tool_arguments", project_root=self.root)
        return record_mcp_tool_policy_decision(
            self.root,
            "codex",
            "opaque-session",
            "read_only",
            name,
            decision,
            reason,
        )

    def test_policy_events_are_hmac_chained_and_do_not_store_tool_names(self):
        self.record("read_private_file", "deny", "profile_denylist")
        self.record("read_public_file", "allow", "profile_allow")
        path = self.root / ".fvk-cache" / "agent-mcp-policy.jsonl"
        raw = path.read_text(encoding="utf-8")
        self.assertNotIn("read_private_file", raw)
        self.assertNotIn("read_public_file", raw)
        self.assertNotIn("arguments", raw)
        self.assertNotIn("payload", raw)
        events = [json.loads(line) for line in raw.splitlines()]
        self.assertEqual(len(events), 2)
        self.assertEqual(events[1]["previous_event_hmac_sha256"], events[0]["event_hmac_sha256"])
        self.assertEqual(events[0]["decision"], "deny")
        self.assertEqual(events[1]["decision"], "allow")
        report = verify_mcp_tool_policy_log(self.root)
        self.assertTrue(report["valid"], report)
        self.assertEqual(report["events"], 2)
        self.assertEqual(report["deny"], 1)
        self.assertEqual(report["allow"], 1)
        self.assertEqual(report["reasons"], {"profile_allow": 1, "profile_denylist": 1})

    def test_policy_ledger_tampering_is_rejected_and_append_fails_closed(self):
        self.record("read_file", "allow", "profile_allow")
        path = self.root / ".fvk-cache" / "agent-mcp-policy.jsonl"
        event = json.loads(path.read_text(encoding="utf-8"))
        event["decision"] = "deny"
        path.write_text(json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
        report = verify_mcp_tool_policy_log(self.root)
        self.assertFalse(report["valid"], report)
        with self.assertRaises(AgentGuardError):
            self.record("second_tool", "allow", "profile_allow")

    def test_missing_guard_key_does_not_get_recreated_when_policy_exists(self):
        self.record("read_file", "allow", "profile_allow")
        (self.root / ".fvk-cache" / "agent-guard.key").unlink()
        with self.assertRaises(AgentGuardError):
            self.record("second_tool", "allow", "profile_allow")
        self.assertFalse((self.root / ".fvk-cache" / "agent-guard.key").exists())

    def test_symlinked_policy_ledger_is_rejected(self):
        self.record("read_file", "allow", "profile_allow")
        path = self.root / ".fvk-cache" / "agent-mcp-policy.jsonl"
        target = self.export_root / (self.root.name + "-policy-target.jsonl")
        target.write_text("do not modify", encoding="utf-8")
        path.unlink()
        path.symlink_to(target)
        with self.assertRaises(AgentGuardError):
            self.record("another_tool", "allow", "profile_allow")
        self.assertEqual(target.read_text(encoding="utf-8"), "do not modify")
        path.unlink()
        target.unlink()

    def test_payload_free_summary_combines_guard_and_policy_counts(self):
        inspect_agent_payload("safe prompt metadata", "input_context", project_root=self.root)
        self.record("read_file", "allow", "profile_allow")
        self.record("delete_file", "deny", "profile_denylist")
        report = summarize_agent_guard_audit(self.root)
        self.assertTrue(report["valid"], report)
        self.assertEqual(report["agent_guard"]["events"], 1)
        self.assertEqual(report["agent_guard"]["stages"], {"input_context": 1})
        self.assertEqual(report["mcp_policy"]["events"], 2)
        self.assertEqual(report["mcp_policy"]["decisions"], {"allow": 1, "deny": 1})
        self.assertFalse(report["mcp_policy"]["tool_names_exported"])
        rendered = json.dumps(report)
        self.assertNotIn("safe prompt metadata", rendered)
        self.assertNotIn("read_file", rendered)

    def test_verified_export_contains_only_payload_free_ledgers(self):
        inspect_agent_payload("safe prompt", "input_context", project_root=self.root)
        self.record("search_docs", "allow", "profile_allow")
        audit_out = self.export_root / (self.root.name + "-audit.jsonl")
        policy_out = self.export_root / (self.root.name + "-policy.jsonl")
        result = export_agent_guard_audit(self.root, audit_out, policy_out)
        self.assertTrue(result["valid"], result)
        self.assertEqual(result["agent_guard_events"], 1)
        self.assertEqual(result["policy_events"], 1)
        self.assertNotIn("safe prompt", audit_out.read_text(encoding="utf-8"))
        self.assertNotIn("search_docs", policy_out.read_text(encoding="utf-8"))
        audit_out.unlink()
        policy_out.unlink()

    def test_export_refuses_to_write_anything_when_a_source_ledger_is_tampered(self):
        inspect_agent_payload("safe prompt", "input_context", project_root=self.root)
        self.record("read_file", "allow", "profile_allow")
        path = self.root / ".fvk-cache" / "agent-mcp-policy.jsonl"
        event = json.loads(path.read_text(encoding="utf-8"))
        event["profile"] = "tampered"
        path.write_text(json.dumps(event) + "\n", encoding="utf-8")
        audit_out = self.export_root / (self.root.name + "-tampered-audit.jsonl")
        policy_out = self.export_root / (self.root.name + "-tampered-policy.jsonl")
        with self.assertRaises(AgentGuardError):
            export_agent_guard_audit(self.root, audit_out, policy_out)
        self.assertFalse(audit_out.exists())
        self.assertFalse(policy_out.exists())

    def test_force_export_restores_previous_output_pair_on_second_write_failure(self):
        inspect_agent_payload("safe prompt", "input_context", project_root=self.root)
        self.record("read_file", "allow", "profile_allow")
        audit_out = self.export_root / (self.root.name + "-force-audit.jsonl")
        policy_out = self.export_root / (self.root.name + "-force-policy.jsonl")
        audit_out.write_text("old audit", encoding="utf-8")
        policy_out.write_text("old policy", encoding="utf-8")
        old_audit = audit_out.read_bytes()
        old_policy = policy_out.read_bytes()
        from fvk import agent_guard as agent_guard_module
        original_write = agent_guard_module._atomic_private_write
        failed = [False]

        def fail_policy_once(path, raw, overwrite):
            if path == policy_out and not failed[0]:
                original_write(path, raw, overwrite)
                failed[0] = True
                raise OSError("simulated policy export failure")
            return original_write(path, raw, overwrite)

        with mock.patch("fvk.agent_guard._atomic_private_write", side_effect=fail_policy_once):
            with self.assertRaises(OSError):
                export_agent_guard_audit(self.root, audit_out, policy_out, overwrite=True)
        self.assertEqual(audit_out.read_bytes(), old_audit)
        self.assertEqual(policy_out.read_bytes(), old_policy)
        self.assertTrue(verify_agent_audit_log(self.root)["valid"])
        audit_out.unlink()
        policy_out.unlink()

    def test_invalid_reason_or_decision_is_rejected(self):
        with self.assertRaises(AgentGuardError):
            self.record("read_file", "pass", "profile_allow")
        with self.assertRaises(AgentGuardError):
            self.record("read_file", "allow", "secret_reason")


    def test_cli_report_verify_and_export_include_policy_ledger(self):
        inspect_agent_payload("safe cli prompt", "input_context", project_root=self.root)
        self.record("read_cli_file", "allow", "profile_allow")
        report_out = self.export_root / (self.root.name + "-cli-report.jsonl")
        policy_out = self.export_root / (self.root.name + "-cli-policy.jsonl")
        with mock.patch("sys.stdout"):
            with self.assertRaises(SystemExit) as status:
                main(["agent-guard", "verify", "--root", str(self.root), "--json"])
        self.assertEqual(status.exception.code, 0)
        with mock.patch("sys.stdout"):
            with self.assertRaises(SystemExit) as status:
                main(["agent-guard", "report", "--root", str(self.root), "--json"])
        self.assertEqual(status.exception.code, 0)
        with mock.patch("sys.stdout"):
            with self.assertRaises(SystemExit) as status:
                main([
                    "agent-guard", "export", "--root", str(self.root),
                    "--out", str(report_out), "--policy-out", str(policy_out),
                ])
        self.assertEqual(status.exception.code, 0)
        self.assertTrue(report_out.is_file())
        self.assertTrue(policy_out.is_file())
        report_out.unlink()
        policy_out.unlink()



    def test_nested_profile_tables_are_supported_by_python39_fallback_parser(self):
        text = '''[agent_guard]
mode = "block"
max_payload_bytes = 900000
default_profile = "restricted"
[agent_guard.profiles.restricted]
agents = ["codex", "cursor"]
allow_tools = ["read_*", "search_*"]
deny_tools = ["delete_*", "write_*"]
tool_arguments_mode = "block"
tool_result_mode = "warn"
max_payload_bytes = 400000
'''
        config = _validate_config(parse_toml_fallback(text))
        profile = config["agent_guard"]["profiles"]["restricted"]
        self.assertEqual(config["agent_guard"]["default_profile"], "restricted")
        self.assertEqual(profile["max_payload_bytes"], 400000)
        self.assertEqual(profile["tool_result_mode"], "warn")

    def test_profile_inherits_global_payload_limit_and_cannot_raise_it(self):
        self.write_config(
            '[agent_guard]\n'
            'max_payload_bytes = 500000\n'
            'default_profile = "limited"\n'
            '[agent_guard.profiles.limited]\n'
            'agents = ["*"]\n'
            'allow_tools = ["*"]\n'
        )
        profile_config, profile, _, _ = _resolve_profile(self.root, "codex", None)
        self.assertEqual(profile["max_payload_bytes"], 500000)
        self.assertEqual(profile_config["agent_guard"]["max_payload_bytes"], 500000)
        self.write_config(
            '[agent_guard]\n'
            'max_payload_bytes = 500000\n'
            'default_profile = "too_large"\n'
            '[agent_guard.profiles.too_large]\n'
            'agents = ["*"]\n'
            'allow_tools = ["*"]\n'
            'max_payload_bytes = 500001\n'
        )
        with self.assertRaises(FVKConfigError):
            load_config(self.root)

    def test_invalid_default_profile_mode_and_glob_fail_closed(self):
        invalid_configs = [
            '[agent_guard]\ndefault_profile = "missing"\n',
            '[agent_guard]\ndefault_profile = "strict"\n[agent_guard.profiles.strict]\nagents = ["*"]\nmode = "passthrough"\n',
            '[agent_guard]\ndefault_profile = "strict"\n[agent_guard.profiles.strict]\nagents = ["*"]\nallow_tools = ["bad[glob]"]\n',
        ]
        for config in invalid_configs:
            with self.subTest(config=config):
                self.write_config(config)
                with self.assertRaises(FVKConfigError):
                    load_config(self.root)



    def test_policy_size_limit_fails_closed_before_appending(self):
        from fvk import agent_policy as policy_module

        inspect_agent_payload("initialize bounded policy log", "tool_arguments", project_root=self.root)
        with mock.patch.object(policy_module, "MAX_AUDIT_LOG_BYTES", 1):
            with self.assertRaises(AgentGuardError):
                self.record("read_file", "allow", "profile_allow")
        policy_path = self.root / ".fvk-cache" / "agent-mcp-policy.jsonl"
        self.assertFalse(policy_path.exists())



if __name__ == "__main__":
    unittest.main()
