"""Tests for the payload-free MCP policy decision audit ledger."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fvk.agent_guard import AgentGuardError, inspect_agent_payload, verify_agent_audit_log
from fvk.agent_policy import (
    archive_mcp_policy_log,
    create_mcp_policy_checkpoint,
    export_agent_guard_audit,
    record_mcp_tool_policy_decision,
    summarize_agent_guard_audit,
    verify_mcp_policy_archive_chain,
    verify_mcp_policy_checkpoint,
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
        checkpoint_out = Path(str(policy_out) + ".checkpoint.json")
        self.assertTrue(checkpoint_out.is_file())
        self.assertTrue(verify_mcp_policy_checkpoint(self.root, checkpoint_out, policy_out)["valid"])
        audit_out.unlink()
        policy_out.unlink()
        checkpoint_out.unlink()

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
        from fvk import agent_policy as policy_module
        original_write = policy_module._atomic_private_write
        failed = [False]

        def fail_policy_once(path, raw, overwrite):
            if path == policy_out and not failed[0]:
                original_write(path, raw, overwrite)
                failed[0] = True
                raise OSError("simulated policy export failure")
            return original_write(path, raw, overwrite)

        with mock.patch.object(policy_module, "_atomic_private_write", side_effect=fail_policy_once):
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
        Path(str(policy_out) + ".checkpoint.json").unlink()



    def test_nested_profile_tables_are_supported_by_python39_fallback_parser(self):
        text = '''[agent_guard]
mode = "block"
max_payload_bytes = 900000
default_profile = "restricted"
[agent_guard.profiles.restricted]
agents = ["codex", "cursor"]
allow_tools = ["read_*", "search_*"]
deny_tools = ["delete_*", "write_*"]
allow_resources = ["file:///workspace/{name}"]
deny_resources = ["*secret*"]
allow_prompts = ["review_*"]
deny_prompts = ["*_admin"]
tool_arguments_mode = "block"
tool_result_mode = "warn"
mcp_request_mode = "block"
mcp_response_mode = "audit"
max_payload_bytes = 400000
'''
        config = _validate_config(parse_toml_fallback(text))
        profile = config["agent_guard"]["profiles"]["restricted"]
        self.assertEqual(config["agent_guard"]["default_profile"], "restricted")
        self.assertEqual(profile["max_payload_bytes"], 400000)
        self.assertEqual(profile["tool_result_mode"], "warn")
        self.assertEqual(profile["allow_resources"], ["file:///workspace/{name}"])
        self.assertEqual(profile["deny_resources"], ["*secret*"])
        self.assertEqual(profile["allow_prompts"], ["review_*"])
        self.assertEqual(profile["deny_prompts"], ["*_admin"])
        self.assertEqual(profile["mcp_request_mode"], "block")
        self.assertEqual(profile["mcp_response_mode"], "audit")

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
            '[agent_guard]\ndefault_profile = "strict"\n[agent_guard.profiles.strict]\nagents = ["*"]\nallow_resources = ["bad[glob]"]\n',
            '[agent_guard]\ndefault_profile = "strict"\n[agent_guard.profiles.strict]\nagents = ["*"]\nmcp_response_mode = "passthrough"\n',
        ]
        for config in invalid_configs:
            with self.subTest(config=config):
                self.write_config(config)
                with self.assertRaises(FVKConfigError):
                    load_config(self.root)



    def test_legacy_v15_policy_chain_remains_appendable_without_manual_migration(self):
        self.record("read_legacy_one", "allow", "profile_allow")
        policy_path = self.root / ".fvk-cache" / "agent-mcp-policy.jsonl"
        first = json.loads(policy_path.read_text(encoding="utf-8"))
        self.assertFalse((self.root / ".fvk-cache" / "agent-mcp-policy.anchor.json").exists())
        self.record("read_file", "deny", "profile_denylist")
        events = [json.loads(line) for line in policy_path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(events[1]["previous_event_hmac_sha256"], first["event_hmac_sha256"])
        report = verify_mcp_tool_policy_log(self.root)
        self.assertTrue(report["valid"], report)
        self.assertEqual(report["total_events"], 2)

    def test_signed_policy_checkpoint_tracks_active_prefix(self):
        self.record("read_one", "allow", "profile_allow")
        self.record("read_two", "allow", "profile_allow")
        policy_path = self.root / ".fvk-cache" / "agent-mcp-policy.jsonl"
        checkpoint = self.export_root / (self.root.name + "-policy-active.checkpoint.json")
        first = create_mcp_policy_checkpoint(self.root, checkpoint)
        self.assertTrue(first["valid"], first)
        self.assertTrue(verify_mcp_policy_checkpoint(self.root, checkpoint)["valid"])
        self.record("read_three", "deny", "profile_denylist")
        self.assertTrue(verify_mcp_policy_checkpoint(self.root, checkpoint)["valid"])
        self.assertFalse(verify_mcp_policy_checkpoint(self.root, checkpoint, policy_path)["valid"])
        checkpoint.unlink()

    def test_active_policy_checkpoint_detects_valid_tail_truncation(self):
        self.record("read_checkpoint_one", "allow", "profile_allow")
        self.record("read_checkpoint_two", "deny", "profile_denylist")
        policy_path = self.root / ".fvk-cache" / "agent-mcp-policy.jsonl"
        original_lines = policy_path.read_bytes().splitlines(keepends=True)
        checkpoint = self.export_root / (self.root.name + "-policy-tail-checkpoint.json")
        self.assertTrue(create_mcp_policy_checkpoint(self.root, checkpoint)["valid"])
        self.assertTrue(verify_mcp_policy_checkpoint(self.root, checkpoint)["valid"])
        # Keep a complete, valid first event and remove only the valid trailing second event.
        policy_path.write_bytes(original_lines[0])
        report = verify_mcp_policy_checkpoint(self.root, checkpoint)
        self.assertFalse(report["valid"], report)
        self.assertTrue(verify_mcp_tool_policy_log(self.root)["valid"])
        self.assertEqual(verify_mcp_tool_policy_log(self.root)["active_events"], 1)

    def test_policy_archive_rotation_preserves_chain_and_signed_archive(self):
        self.record("read_one", "allow", "profile_allow")
        self.record("read_two", "deny", "profile_denylist")
        policy_path = self.root / ".fvk-cache" / "agent-mcp-policy.jsonl"
        old_events = [json.loads(line) for line in policy_path.read_text(encoding="utf-8").splitlines()]
        archive = self.export_root / (self.root.name + "-policy-archive.jsonl")
        checkpoint = self.export_root / (self.root.name + "-policy-archive.checkpoint.json")
        result = archive_mcp_policy_log(self.root, archive, checkpoint)
        self.assertTrue(result["valid"], result)
        self.assertEqual(result["archived_events"], 2)
        self.assertEqual(archive.read_bytes(), b"".join(
            (json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
            for event in old_events
        ))
        self.assertEqual(policy_path.read_bytes(), b"")
        self.assertTrue(verify_mcp_policy_checkpoint(self.root, checkpoint, archive)["valid"])
        self.record("read_after_rotation", "allow", "profile_allow")
        active = json.loads(policy_path.read_text(encoding="utf-8"))
        self.assertEqual(active["previous_event_hmac_sha256"], old_events[-1]["event_hmac_sha256"])
        report = verify_mcp_tool_policy_log(self.root)
        self.assertTrue(report["valid"], report)
        self.assertEqual(report["active_events"], 1)
        self.assertEqual(report["total_events"], 3)
        summary = summarize_agent_guard_audit(self.root)
        self.assertTrue(summary["valid"], summary)
        self.assertEqual(summary["mcp_policy"]["total_events"], 3)

    def test_policy_rotation_recovers_after_anchor_write_interruption(self):
        self.record("read_one", "allow", "profile_allow")
        self.record("read_two", "allow", "profile_allow")
        archive = self.export_root / (self.root.name + "-policy-recover.jsonl")
        checkpoint = self.export_root / (self.root.name + "-policy-recover.checkpoint.json")
        from fvk import agent_policy as policy_module
        original = policy_module._write_policy_anchor
        failed = [False]

        def fail_once(root, anchor, key):
            if not failed[0]:
                failed[0] = True
                raise AgentGuardError("simulated process interruption after active ledger truncation")
            return original(root, anchor, key)

        with mock.patch.object(policy_module, "_write_policy_anchor", side_effect=fail_once):
            with self.assertRaises(AgentGuardError):
                archive_mcp_policy_log(self.root, archive, checkpoint)
        self.assertTrue((self.root / ".fvk-cache" / "agent-mcp-policy.rotation.json").exists())
        recovered = verify_mcp_tool_policy_log(self.root)
        self.assertTrue(recovered["valid"], recovered)
        self.assertEqual(recovered["active_events"], 0)
        self.assertEqual(recovered["total_events"], 2)
        self.assertFalse((self.root / ".fvk-cache" / "agent-mcp-policy.rotation.json").exists())
        self.record("read_after_recovery", "allow", "profile_allow")
        self.assertEqual(verify_mcp_tool_policy_log(self.root)["total_events"], 3)

    def test_policy_rotation_restores_backup_when_external_checkpoint_is_lost(self):
        self.record("read_one", "allow", "profile_allow")
        self.record("read_two", "deny", "profile_denylist")
        policy_path = self.root / ".fvk-cache" / "agent-mcp-policy.jsonl"
        original_raw = policy_path.read_bytes()
        archive = self.export_root / (self.root.name + "-policy-rollback.jsonl")
        checkpoint = self.export_root / (self.root.name + "-policy-rollback.checkpoint.json")
        from fvk import agent_policy as policy_module
        def interrupt(root, anchor, key):
            raise AgentGuardError("simulated interruption")

        with mock.patch.object(policy_module, "_write_policy_anchor", side_effect=interrupt):
            with self.assertRaises(AgentGuardError):
                archive_mcp_policy_log(self.root, archive, checkpoint)
        checkpoint.unlink()
        report = verify_mcp_tool_policy_log(self.root)
        self.assertTrue(report["valid"], report)
        self.assertEqual(report["active_events"], 2)
        self.assertEqual(report["total_events"], 2)
        self.assertEqual(policy_path.read_bytes(), original_raw)
        self.assertFalse((self.root / ".fvk-cache" / "agent-mcp-policy.rotation.json").exists())

    def test_missing_policy_anchor_after_rotation_fails_closed(self):
        self.record("read_one", "allow", "profile_allow")
        archive = self.export_root / (self.root.name + "-policy-anchor-loss.jsonl")
        checkpoint = self.export_root / (self.root.name + "-policy-anchor-loss.checkpoint.json")
        archive_mcp_policy_log(self.root, archive, checkpoint)
        anchor = self.root / ".fvk-cache" / "agent-mcp-policy.anchor.json"
        anchor.unlink()
        report = verify_mcp_tool_policy_log(self.root)
        self.assertFalse(report["valid"], report)
        with self.assertRaises(AgentGuardError):
            self.record("read_after_missing_anchor", "allow", "profile_allow")

    def test_configured_archive_directory_rotates_before_limit_and_never_deletes_history(self):
        archive_dir = self.export_root / (self.root.name + "-policy-archives")
        archive_dir.mkdir()
        self.write_config(
            "[agent_guard]\n"
            'policy_archive_dir = "' + str(archive_dir) + '"\n'
        )
        self.record("read_one", "allow", "profile_allow")
        policy_path = self.root / ".fvk-cache" / "agent-mcp-policy.jsonl"
        first_size = policy_path.stat().st_size
        from fvk import agent_policy as policy_module
        with mock.patch.object(policy_module, "MAX_AUDIT_LOG_BYTES", first_size + first_size // 2):
            self.record("read_two", "allow", "profile_allow")
            self.record("read_three", "deny", "profile_denylist")
        archived = sorted(archive_dir.glob("*.jsonl"), key=lambda path: path.name)
        segments = []
        for archive in archived:
            checkpoint = archive.with_name(archive.name[:-6] + ".checkpoint.json")
            self.assertTrue(checkpoint.is_file())
            self.assertTrue(verify_mcp_policy_checkpoint(self.root, checkpoint, archive)["valid"])
            segments.append((archive, checkpoint))
        self.assertEqual(len(segments), 2)
        self.assertTrue(all(archive.exists() and checkpoint.exists() for archive, checkpoint in segments))
        chain = verify_mcp_policy_archive_chain(self.root, tuple(segments))
        self.assertTrue(chain["valid"], chain)
        self.assertEqual(chain["archived_events"], 2)
        self.assertEqual(chain["active_events"], 1)
        self.assertEqual(chain["total_events"], 3)
        reordered = verify_mcp_policy_archive_chain(self.root, tuple(reversed(segments)))
        self.assertFalse(reordered["valid"], reordered)
        report = verify_mcp_tool_policy_log(self.root)
        self.assertTrue(report["valid"], report)
        self.assertEqual(report["active_events"], 1)
        self.assertEqual(report["total_events"], 3)

    def test_automatic_rotation_without_archive_configuration_fails_closed(self):
        self.record("read_one", "allow", "profile_allow")
        from fvk import agent_policy as policy_module
        policy_path = self.root / ".fvk-cache" / "agent-mcp-policy.jsonl"
        raw_before = policy_path.read_bytes()
        with mock.patch.object(policy_module, "MAX_AUDIT_LOG_BYTES", len(raw_before) + 1):
            with self.assertRaises(AgentGuardError):
                self.record("read_two", "allow", "profile_allow")
        self.assertEqual(policy_path.read_bytes(), raw_before)
        self.assertEqual(verify_mcp_tool_policy_log(self.root)["total_events"], 1)

    def test_policy_export_checkpoint_pair_rolls_back_after_checkpoint_write_failure(self):
        self.record("read_file", "allow", "profile_allow")
        audit_out = self.export_root / (self.root.name + "-triplet-audit.jsonl")
        policy_out = self.export_root / (self.root.name + "-triplet-policy.jsonl")
        checkpoint_out = Path(str(policy_out) + ".checkpoint.json")
        audit_out.write_text("old-audit", encoding="utf-8")
        policy_out.write_text("old-policy", encoding="utf-8")
        checkpoint_out.write_text("old-checkpoint", encoding="utf-8")
        old = {path: path.read_bytes() for path in (audit_out, policy_out, checkpoint_out)}
        from fvk import agent_policy as policy_module
        original_write = policy_module._atomic_private_write
        failed = [False]

        def fail_checkpoint_once(path, raw, overwrite):
            if path == checkpoint_out and not failed[0]:
                original_write(path, raw, overwrite)
                failed[0] = True
                raise OSError("simulated checkpoint output failure")
            return original_write(path, raw, overwrite)

        with mock.patch.object(policy_module, "_atomic_private_write", side_effect=fail_checkpoint_once):
            with self.assertRaises(OSError):
                export_agent_guard_audit(self.root, audit_out, policy_out, overwrite=True)
        for path, content in old.items():
            self.assertEqual(path.read_bytes(), content)
        for path in old:
            path.unlink()

    def test_policy_export_rejects_colliding_checkpoint_destinations(self):
        self.record("read_export", "allow", "profile_allow")
        audit_out = self.export_root / (self.root.name + "-collision-audit.jsonl")
        policy_out = self.export_root / (self.root.name + "-collision-policy.jsonl")
        for checkpoint_path in (audit_out, policy_out):
            with self.subTest(checkpoint_path=checkpoint_path):
                with self.assertRaises(AgentGuardError):
                    export_agent_guard_audit(
                        self.root,
                        audit_out,
                        policy_out,
                        policy_checkpoint_output=checkpoint_path,
                    )
                self.assertFalse(audit_out.exists())
                self.assertFalse(policy_out.exists())

    def test_policy_archive_refuses_symlinks_and_existing_destinations(self):
        self.record("read_file", "allow", "profile_allow")
        archive = self.export_root / (self.root.name + "-policy-safe.jsonl")
        checkpoint = self.export_root / (self.root.name + "-policy-safe.checkpoint.json")
        checkpoint.write_text("do not overwrite", encoding="utf-8")
        with self.assertRaises(AgentGuardError):
            archive_mcp_policy_log(self.root, archive, checkpoint)
        self.assertFalse(archive.exists())
        inside_archive = self.root / "inside-policy-archive.jsonl"
        inside_checkpoint = self.root / "inside-policy-archive.checkpoint.json"
        with self.assertRaises(AgentGuardError):
            archive_mcp_policy_log(self.root, inside_archive, inside_checkpoint)
        self.assertFalse(inside_archive.exists())
        self.assertFalse(inside_checkpoint.exists())
        checkpoint.unlink()
        target = self.export_root / (self.root.name + "-policy-symlink-target.json")
        target.write_text("do not modify", encoding="utf-8")
        archive.symlink_to(target)
        with self.assertRaises(AgentGuardError):
            archive_mcp_policy_log(self.root, archive, checkpoint)
        self.assertEqual(target.read_text(encoding="utf-8"), "do not modify")
        archive.unlink()
        target.unlink()

    def test_policy_archive_configuration_requires_absolute_path(self):
        with self.assertRaises(FVKConfigError):
            _validate_config({"agent_guard": {"policy_archive_dir": "relative/audit"}})

    def test_policy_rotation_recovers_when_process_stops_before_backup_write(self):
        self.record("read_before_backup", "allow", "profile_allow")
        policy_path = self.root / ".fvk-cache" / "agent-mcp-policy.jsonl"
        original_raw = policy_path.read_bytes()
        archive = self.export_root / (self.root.name + "-policy-before-backup.jsonl")
        checkpoint = self.export_root / (self.root.name + "-policy-before-backup.checkpoint.json")
        from fvk import agent_policy as policy_module
        original_write = policy_module._atomic_private_write
        backup_path = self.root / ".fvk-cache" / "agent-mcp-policy.rotation.jsonl"

        def fail_before_backup(path, raw, overwrite):
            if path == backup_path:
                raise AgentGuardError("simulated stop before recovery copy write")
            return original_write(path, raw, overwrite)

        with mock.patch.object(policy_module, "_atomic_private_write", side_effect=fail_before_backup):
            with self.assertRaises(AgentGuardError):
                archive_mcp_policy_log(self.root, archive, checkpoint)
        self.assertTrue((self.root / ".fvk-cache" / "agent-mcp-policy.rotation.json").exists())
        self.assertEqual(policy_path.read_bytes(), original_raw)
        recovered = verify_mcp_tool_policy_log(self.root)
        self.assertTrue(recovered["valid"], recovered)
        self.assertEqual(recovered["total_events"], 1)
        self.assertEqual(policy_path.read_bytes(), b"")
        self.assertTrue(backup_path.is_file())

    def test_policy_rotation_rejects_tampered_transaction_journal(self):
        self.record("read_before_journal_tamper", "allow", "profile_allow")
        archive = self.export_root / (self.root.name + "-policy-journal-tamper.jsonl")
        checkpoint = self.export_root / (self.root.name + "-policy-journal-tamper.checkpoint.json")
        from fvk import agent_policy as policy_module

        def interrupt(root, anchor, key):
            raise AgentGuardError("simulated interruption")

        with mock.patch.object(policy_module, "_write_policy_anchor", side_effect=interrupt):
            with self.assertRaises(AgentGuardError):
                archive_mcp_policy_log(self.root, archive, checkpoint)
        journal_path = self.root / ".fvk-cache" / "agent-mcp-policy.rotation.json"
        journal = json.loads(journal_path.read_text(encoding="utf-8"))
        journal["archive_path"] = str(archive) + ".tampered"
        journal_path.write_text(json.dumps(journal), encoding="utf-8")
        report = verify_mcp_tool_policy_log(self.root)
        self.assertFalse(report["valid"], report)
        self.assertTrue(journal_path.exists())

    def test_policy_rotation_rejects_corrupted_recovery_copy(self):
        self.record("read_before_backup_tamper", "allow", "profile_allow")
        archive = self.export_root / (self.root.name + "-policy-backup-tamper.jsonl")
        checkpoint = self.export_root / (self.root.name + "-policy-backup-tamper.checkpoint.json")
        from fvk import agent_policy as policy_module

        def interrupt(root, anchor, key):
            raise AgentGuardError("simulated interruption")

        with mock.patch.object(policy_module, "_write_policy_anchor", side_effect=interrupt):
            with self.assertRaises(AgentGuardError):
                archive_mcp_policy_log(self.root, archive, checkpoint)
        backup = self.root / ".fvk-cache" / "agent-mcp-policy.rotation.jsonl"
        backup.write_bytes(b"corrupt recovery copy")
        policy_path = self.root / ".fvk-cache" / "agent-mcp-policy.jsonl"
        policy_path.write_bytes(b"")
        report = verify_mcp_tool_policy_log(self.root)
        self.assertFalse(report["valid"], report)
        self.assertTrue((self.root / ".fvk-cache" / "agent-mcp-policy.rotation.json").exists())

    def test_multiple_processes_append_to_one_verified_policy_chain(self):
        self.record("initialize_multi_process", "allow", "profile_allow")
        root = str(self.root)
        repository = str(Path(__file__).resolve().parents[1])
        script = (
            "import sys; from pathlib import Path; "
            "from fvk.agent_policy import record_mcp_tool_policy_decision; "
            "record_mcp_tool_policy_decision(Path(sys.argv[1]), 'worker', sys.argv[2], 'default', "
            "'read_item', 'allow', 'profile_allow')"
        )
        processes = [
            subprocess.Popen(
                [sys.executable, "-c", script, root, str(index)],
                cwd=repository,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            for index in range(4)
        ]
        failures = []
        for process in processes:
            stdout, stderr = process.communicate(timeout=30)
            if process.returncode != 0:
                failures.append((process.returncode, stdout, stderr))
        self.assertEqual(failures, [])
        report = verify_mcp_tool_policy_log(self.root)
        self.assertTrue(report["valid"], report)
        self.assertEqual(report["active_events"], 5)
        self.assertEqual(report["total_events"], 5)

    def test_cli_policy_checkpoint_archive_and_verify_commands(self):
        self.record("read_cli_policy", "allow", "profile_allow")
        archive = self.export_root / (self.root.name + "-cli-policy-archive.jsonl")
        checkpoint = self.export_root / (self.root.name + "-cli-policy-checkpoint.json")
        archive_checkpoint = self.export_root / (self.root.name + "-cli-policy-archive.checkpoint.json")
        commands = [
            ["agent-guard", "policy-checkpoint", "--root", str(self.root), "--out", str(checkpoint), "--json"],
            ["agent-guard", "policy-archive", "--root", str(self.root), "--out", str(archive), "--checkpoint", str(archive_checkpoint), "--json"],
            ["agent-guard", "policy-verify-checkpoint", "--root", str(self.root), "--checkpoint", str(archive_checkpoint), "--ledger", str(archive), "--json"],
            ["agent-guard", "policy-verify-chain", "--root", str(self.root), "--segment", str(archive), str(archive_checkpoint), "--json"],
            ["agent-guard", "verify", "--root", str(self.root), "--json"],
        ]
        for arguments in commands:
            with self.subTest(arguments=arguments), mock.patch("sys.stdout"):
                with self.assertRaises(SystemExit) as status:
                    main(arguments)
            self.assertEqual(status.exception.code, 0)
        self.assertTrue(archive.is_file())
        self.assertTrue(checkpoint.is_file())
        self.assertTrue(archive_checkpoint.is_file())
        archive.unlink()
        checkpoint.unlink()
        archive_checkpoint.unlink()

    def test_policy_lifecycle_metadata_schemas_are_packaged_and_strict(self):
        schema_dir = Path(__file__).resolve().parents[1] / "fvk" / "schemas"
        expected = {
            "fvk.agent-mcp-policy.anchor.v1.schema.json": {
                "schema", "schema_version", "event_count", "last_event_id",
                "last_event_hmac_sha256", "anchor_hmac_sha256",
            },
            "fvk.agent-mcp-policy.checkpoint.v1.schema.json": {
                "schema", "schema_version", "created_at_utc", "event_count",
                "segment_start_event_count", "segment_start_event_id",
                "segment_start_event_hmac_sha256", "segment_event_count", "last_event_id",
                "last_event_hmac_sha256", "ledger_size_bytes", "ledger_sha256",
                "key_verifier", "checkpoint_hmac_sha256",
            },
            "fvk.agent-mcp-policy.rotation.v1.schema.json": {
                "schema", "schema_version", "old_ledger_sha256", "old_anchor",
                "new_anchor", "archive_path", "checkpoint_path", "transaction_hmac_sha256",
            },
        }
        for filename, required in expected.items():
            with self.subTest(schema=filename):
                document = json.loads((schema_dir / filename).read_text(encoding="utf-8"))
                self.assertEqual(document["$schema"], "https://json-schema.org/draft/2020-12/schema")
                self.assertEqual(set(document["required"]), required)
                self.assertFalse(document["additionalProperties"])

    def test_archive_directory_is_validated_when_configuration_loads(self):
        outside = self.export_root / (self.root.name + "-validated-archive-dir")
        outside.mkdir()
        config_path = self.root / ".fvk.toml"
        config_path.write_text(
            "[agent_guard]\npolicy_archive_dir = " + json.dumps(str(outside)) + "\n",
            encoding="utf-8",
        )
        loaded = load_config(self.root)
        self.assertEqual(loaded["agent_guard"]["policy_archive_dir"], str(outside.resolve()))

        inside = self.root / "archive-inside-project"
        inside.mkdir()
        config_path.write_text(
            "[agent_guard]\npolicy_archive_dir = " + json.dumps(str(inside)) + "\n",
            encoding="utf-8",
        )
        with self.assertRaises(FVKConfigError):
            load_config(self.root)

        missing = self.export_root / (self.root.name + "-missing-archive-dir")
        config_path.write_text(
            "[agent_guard]\npolicy_archive_dir = " + json.dumps(str(missing)) + "\n",
            encoding="utf-8",
        )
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
