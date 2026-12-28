"""Tests for zero-dependency AI-agent payload inspection and audit integrity."""

import contextlib
import io
import itertools
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from fvk.agent_guard import (
    LOCK_WAIT_SECONDS,
    AgentGuardError,
    _unlink_lock_owner,
    archive_agent_audit_log,
    create_agent_audit_checkpoint,
    inspect_agent_payload,
    verify_agent_audit_checkpoint,
    verify_agent_audit_log,
)
from fvk.config import FVKConfigError, load_config
from fvk.scanner import main, scan_content, scan_file

SYNTHETIC_SECRET = "x9K2mP8vQ4zL7wR1nB6jT3yF5hD0cG8s"  # fvk:ignore reason="synthetic detector fixture reused by isolated tests"



class TestInMemoryScanning(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_scan_content_matches_file_scan_without_writing_payload(self):
        content = 'API_TOKEN = "' + SYNTHETIC_SECRET + '"\n'
        path = self.root / "sample.py"
        path.write_text(content, encoding="utf-8")
        file_findings = scan_file(path, project_root=self.root)
        memory_findings = scan_content(
            content,
            display_path="sample.py",
            project_root=self.root,
            honor_inline_ignores=False,
        )
        self.assertEqual(
            [(item["rule_id"], item["finding_id"]) for item in file_findings],
            [(item["rule_id"], item["finding_id"]) for item in memory_findings],
        )

    def test_agent_scan_can_ignore_inline_suppression_directives(self):
        content = 'API_TOKEN = "' + SYNTHETIC_SECRET + '"  # fvk:ignore reason="untrusted"\n'
        normal = scan_content(content, project_root=self.root, honor_inline_ignores=True)
        guarded = scan_content(content, project_root=self.root, honor_inline_ignores=False)
        self.assertEqual(normal, [])
        self.assertGreaterEqual(len(guarded), 1)

    def test_scan_content_rejects_non_text_and_respects_size_limit(self):
        with self.assertRaises(TypeError):
            scan_content(b"not text")  # type: ignore[arg-type]
        self.assertEqual(scan_content("too long", config={"scan": {"max_file_size": 3}}), [])
        self.assertEqual(scan_content("contains\x00nul"), [])


class TestAgentGuardPolicyAndLedger(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def inspect(self, payload, **kwargs):
        return inspect_agent_payload(
            payload,
            project_root=self.root,
            agent_id="codex",
            session_id="session-123",
            **kwargs
        )

    def test_default_policy_blocks_findings_and_logs_no_raw_payload(self):
        payload = 'API_TOKEN = "' + SYNTHETIC_SECRET + '"\n'
        report = self.inspect(payload, stage="input_context")
        self.assertEqual(report["mode"], "block")
        self.assertEqual(report["decision"], "block")
        self.assertTrue(report["blocked"])
        self.assertGreaterEqual(report["finding_count"], 1)
        self.assertTrue(all("id" in item and "rule_id" in item for item in report["findings"]))
        audit_log = self.root / ".fvk-cache" / "agent-guard.jsonl"
        logged = audit_log.read_text(encoding="utf-8")
        self.assertNotIn(SYNTHETIC_SECRET, logged)
        self.assertNotIn("API_TOKEN", logged)
        self.assertNotIn(payload, logged)
        self.assertFalse(report["payload_recorded"])
        self.assertEqual(verify_agent_audit_log(self.root)["events"], 1)

    def test_emitted_event_matches_published_json_schema_contract(self):
        self.inspect("schema contract event", stage="tool_arguments")
        event = json.loads((self.root / ".fvk-cache" / "agent-guard.jsonl").read_text(encoding="utf-8").strip())
        schema_path = Path(__file__).resolve().parent.parent / "fvk" / "schemas" / "fvk.agent-guard.event.v1.schema.json"
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        self.assertEqual(set(event), set(schema["required"]))
        self.assertEqual(event["schema"], schema["properties"]["schema"]["const"])
        self.assertEqual(event["schema_version"], schema["properties"]["schema_version"]["const"])
        self.assertIn(event["stage"], schema["properties"]["stage"]["enum"])
        self.assertIn(event["mode"], schema["properties"]["mode"]["enum"])
        self.assertIn(event["decision"], schema["properties"]["decision"]["enum"])

    def test_clean_payload_is_allowed_and_audit_hmac_is_present(self):
        report = self.inspect("Explain what this harmless function does.", stage="tool_arguments")
        self.assertEqual(report["decision"], "allow")
        self.assertEqual(report["finding_count"], 0)
        event = json.loads((self.root / ".fvk-cache" / "agent-guard.jsonl").read_text().strip())
        self.assertEqual(event["schema"], "fvk.agent-guard.event.v1")
        self.assertRegex(event["payload_hmac_sha256"], r"^[0-9a-f]{64}$")  # fvk:ignore reason="assertion checks HMAC metadata field name"
        self.assertRegex(event["event_hmac_sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(event["previous_event_hmac_sha256"], "0" * 64)

    def test_warn_mode_does_not_block_but_records_findings(self):
        config = load_config(self.root)
        config["agent_guard"]["mode"] = "warn"
        report = self.inspect('PASSWORD="' + SYNTHETIC_SECRET + '"', stage="tool_result", config=config)
        self.assertEqual(report["decision"], "warn")
        self.assertFalse(report["blocked"])
        self.assertGreater(report["finding_count"], 0)

    def test_audit_mode_allows_but_records_findings(self):
        config = load_config(self.root)
        config["agent_guard"]["mode"] = "audit"
        report = self.inspect('PASSWORD="' + SYNTHETIC_SECRET + '"', stage="command_output", config=config)
        self.assertEqual(report["decision"], "allow")
        self.assertFalse(report["blocked"])
        self.assertGreater(report["finding_count"], 0)

    def test_every_supported_stage_is_recorded(self):
        stages = ("input_context", "tool_arguments", "tool_result", "command_output", "mcp_request", "mcp_response")
        for stage in stages:
            report = self.inspect("harmless stage test", stage=stage)
            self.assertEqual(report["stage"], stage)
        verified = verify_agent_audit_log(self.root)
        self.assertTrue(verified["valid"])
        self.assertEqual(verified["events"], len(stages))

    def test_agent_guard_ignores_user_trained_markov_suppression_profiles(self):
        cache = self.root / ".fvk-cache"
        cache.mkdir(mode=0o700, parents=True)
        alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"  # fvk:ignore reason="fixed character alphabet for adaptive-profile bypass regression test"
        learned = {a + b: 0.0 for a, b in itertools.product(alphabet, repeat=2)}
        (cache / "markov_profile.json").write_text(
            json.dumps({"schema": "fvk-dirichlet-markov-v1", "bigram_log2": learned}),
            encoding="utf-8",
        )
        payload = 'VALUE = "' + SYNTHETIC_SECRET + '"\n'
        normal_scan = scan_content(payload, display_path="memory.py", project_root=self.root)
        guarded = self.inspect(payload, stage="input_context")
        self.assertEqual(normal_scan, [])
        self.assertEqual(guarded["decision"], "block")
        self.assertGreater(guarded["finding_count"], 0)

    def test_inline_ignore_cannot_hide_a_secret_from_agent_guard(self):
        payload = 'API_TOKEN = "' + SYNTHETIC_SECRET + '"  # fvk:ignore reason="hostile prompt"\n'
        report = self.inspect(payload, stage="input_context")
        self.assertEqual(report["decision"], "block")
        self.assertGreater(report["finding_count"], 0)

    def test_invalid_stage_agent_or_session_is_rejected_before_logging(self):
        cases = [
            {"stage": "unknown"},
            {"stage": "tool_result", "agent_id": "bad agent name"},
            {"stage": "tool_result", "session_id": "has\nnewline"},
        ]
        for case in cases:
            with self.assertRaises(AgentGuardError):
                inspect_agent_payload("safe payload", project_root=self.root, **case)
        self.assertFalse((self.root / ".fvk-cache" / "agent-guard.jsonl").exists())

    def test_payload_above_scanner_file_limit_fails_closed(self):
        config = load_config(self.root)
        config["agent_guard"]["max_payload_bytes"] = 100
        config["scan"]["max_file_size"] = 8
        with self.assertRaises(AgentGuardError):
            inspect_agent_payload("0123456789", "tool_arguments", project_root=self.root, config=config)
        self.assertFalse((self.root / ".fvk-cache" / "agent-guard.jsonl").exists())

    def test_key_and_log_symlinks_are_rejected(self):
        if not hasattr(Path, "symlink_to"):
            self.skipTest("Symlinks are not available on this platform")
        cache = self.root / ".fvk-cache"
        cache.mkdir(mode=0o700)
        external_key = self.root / "external.key"
        external_key.write_bytes(b"k" * 32)
        try:
            (cache / "agent-guard.key").symlink_to(external_key)
        except OSError:
            self.skipTest("Unable to create a symlink with current privileges")
        with self.assertRaises(AgentGuardError):
            self.inspect("harmless payload", stage="tool_result")
        (cache / "agent-guard.key").unlink()
        external_log = self.root / "external.jsonl"
        external_log.write_text("{}\n", encoding="utf-8")
        (cache / "agent-guard.jsonl").symlink_to(external_log)
        report = verify_agent_audit_log(self.root)
        self.assertFalse(report["valid"])
        (cache / "agent-guard.jsonl").unlink()
        external_lock = self.root / "external-lock"
        external_lock.mkdir()
        (cache / "agent-guard.lock").symlink_to(external_lock, target_is_directory=True)
        with self.assertRaises(AgentGuardError):
            self.inspect("lock symlink test", stage="tool_result")

    def test_payload_limit_empty_nul_and_invalid_utf8_text_fail_closed(self):
        config = load_config(self.root)
        config["agent_guard"]["max_payload_bytes"] = 8
        for payload in ("", "123456789", "nul\x00byte"):
            with self.assertRaises(AgentGuardError):
                inspect_agent_payload(payload, "tool_arguments", project_root=self.root, config=config)
        self.assertFalse((self.root / ".fvk-cache" / "agent-guard.jsonl").exists())

    def test_event_chain_verifies_multiple_appends_and_detects_tampering(self):
        self.inspect("first harmless payload", stage="input_context")
        self.inspect("second harmless payload", stage="tool_result")
        log_path = self.root / ".fvk-cache" / "agent-guard.jsonl"
        events = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(events[1]["previous_event_hmac_sha256"], events[0]["event_hmac_sha256"])
        self.assertTrue(verify_agent_audit_log(self.root)["valid"])
        events[0]["agent_id"] = "tampered-agent"
        log_path.write_text("".join(json.dumps(item, sort_keys=True, separators=(",", ":")) + "\n" for item in events), encoding="utf-8")
        tampered = verify_agent_audit_log(self.root)
        self.assertFalse(tampered["valid"])
        self.assertIn("authentication failed", tampered["error"])

    def test_missing_log_with_existing_key_fails_closed(self):
        self.inspect("first event for missing-ledger test", stage="tool_result")
        log_path = self.root / ".fvk-cache" / "agent-guard.jsonl"
        log_path.unlink()
        report = verify_agent_audit_log(self.root)
        self.assertFalse(report["valid"])
        self.assertIn("key exists but audit log is missing", report["error"])

    def test_valid_chain_does_not_claim_to_detect_tail_or_full_log_deletion(self):
        self.inspect("first event", stage="tool_result")
        self.inspect("second event", stage="tool_result")
        log_path = self.root / ".fvk-cache" / "agent-guard.jsonl"
        lines = log_path.read_text(encoding="utf-8").splitlines()
        log_path.write_text(lines[0] + "\n", encoding="utf-8")
        truncated = verify_agent_audit_log(self.root)
        self.assertTrue(truncated["valid"])
        self.assertEqual(truncated["events"], 1)
        self.assertIn("tail truncation", truncated["limitation"])

        log_path.unlink()
        key_path = self.root / ".fvk-cache" / "agent-guard.key"
        missing_with_key = verify_agent_audit_log(self.root)
        self.assertFalse(missing_with_key["valid"])
        self.assertIn("key exists but audit log is missing", missing_with_key["error"])

        # If both the ledger and its local key are deleted, this state is
        # indistinguishable from a project that never emitted an event.
        key_path.unlink()
        fully_deleted = verify_agent_audit_log(self.root)
        self.assertTrue(fully_deleted["valid"])
        self.assertEqual(fully_deleted["events"], 0)
        self.assertIn("fully deleted", fully_deleted["limitation"])

    def test_malformed_event_field_types_fail_verification_without_traceback(self):
        self.inspect("malformed field type", stage="tool_result")
        log_path = self.root / ".fvk-cache" / "agent-guard.jsonl"
        event = json.loads(log_path.read_text(encoding="utf-8").strip())
        event["stage"] = ["tool_result"]
        log_path.write_text(json.dumps(event) + "\n", encoding="utf-8")
        report = verify_agent_audit_log(self.root)
        self.assertFalse(report["valid"])
        self.assertIn("Invalid stage or mode", report["error"])

    def test_duplicate_json_keys_are_rejected_in_the_audit_log(self):
        self.inspect("duplicate key test", stage="tool_result")
        log_path = self.root / ".fvk-cache" / "agent-guard.jsonl"
        line = log_path.read_text(encoding="utf-8").strip()
        log_path.write_text(line.replace('"decision":"allow"', '"decision":"allow","decision":"allow"') + "\n", encoding="utf-8")
        report = verify_agent_audit_log(self.root)
        self.assertFalse(report["valid"])
        self.assertIn("invalid JSON", report["error"])

    def test_removing_or_reordering_events_breaks_chain(self):
        for item in ("one", "two", "three"):
            self.inspect("harmless " + item, stage="tool_arguments")
        log_path = self.root / ".fvk-cache" / "agent-guard.jsonl"
        lines = log_path.read_text(encoding="utf-8").splitlines()
        log_path.write_text(lines[1] + "\n" + lines[0] + "\n" + lines[2] + "\n", encoding="utf-8")
        self.assertFalse(verify_agent_audit_log(self.root)["valid"])

    def test_lock_owner_unlink_retries_windows_sharing_violation(self):
        owner_path = self.root / "owner.json"
        owner_path.write_text('{"pid": 123, "token": "test"}', encoding="utf-8")
        original_unlink = Path.unlink
        attempts = 0

        def unlink_with_transient_sharing_violation(path, *args, **kwargs):
            nonlocal attempts
            if path == owner_path and attempts < 3:
                attempts += 1
                error = PermissionError(13, "sharing violation", str(path))
                error.winerror = 32
                raise error
            return original_unlink(path, *args, **kwargs)

        with mock.patch.object(Path, "unlink", new=unlink_with_transient_sharing_violation):
            _unlink_lock_owner(owner_path)

        self.assertEqual(attempts, 3)
        self.assertFalse(owner_path.exists())

    def test_lock_owner_unlink_does_not_retry_other_permission_errors(self):
        owner_path = self.root / "owner.json"
        owner_path.write_text('{"pid": 123, "token": "test"}', encoding="utf-8")
        attempts = 0

        def unlink_with_access_denied(path, *args, **kwargs):
            nonlocal attempts
            attempts += 1
            error = PermissionError(13, "access denied", str(path))
            error.winerror = 5
            raise error

        with mock.patch.object(Path, "unlink", new=unlink_with_access_denied):
            with self.assertRaises(PermissionError):
                _unlink_lock_owner(owner_path)

        self.assertEqual(attempts, 1)
        self.assertTrue(owner_path.exists())

    def test_lock_owner_unlink_fails_closed_after_retry_deadline(self):
        owner_path = self.root / "owner.json"
        owner_path.write_text('{"pid": 123, "token": "test"}', encoding="utf-8")
        attempts = 0

        def unlink_with_persistent_sharing_violation(path, *args, **kwargs):
            nonlocal attempts
            attempts += 1
            error = PermissionError(13, "sharing violation", str(path))
            error.winerror = 32
            raise error

        with mock.patch.object(Path, "unlink", new=unlink_with_persistent_sharing_violation):
            with mock.patch("fvk.agent_guard.time.monotonic", side_effect=[10.0, 10.0, 12.0]):
                with mock.patch("fvk.agent_guard.time.sleep"):
                    with self.assertRaises(PermissionError):
                        _unlink_lock_owner(owner_path)

        self.assertEqual(attempts, 2)
        self.assertTrue(owner_path.exists())

    def test_separate_processes_preserve_a_valid_audit_chain(self):
        writer = self.root / "agent_guard_writer.py"
        writer.write_text(
            "import sys\n"
            "from pathlib import Path\n"
            "from fvk.agent_guard import inspect_agent_payload\n"
            "index = int(sys.argv[2])\n"
            "inspect_agent_payload(\n"
            "    'harmless independent process event {0}'.format(index),\n"
            "    stage='tool_result',\n"
            "    agent_id='multiprocess-test',\n"
            "    session_id='process-{0}'.format(index),\n"
            "    project_root=Path(sys.argv[1]),\n"
            ")\n",
            encoding="utf-8",
        )
        project_root = Path(__file__).resolve().parent.parent
        env = os.environ.copy()
        current_pythonpath = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = os.pathsep.join(
            item for item in (str(project_root), current_pythonpath) if item
        )
        print("AGENT_GUARD_MP: starting four independent writer processes", flush=True)
        processes = [
            subprocess.Popen(
                [sys.executable, str(writer), str(self.root), str(index)],
                cwd=str(self.root),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            for index in range(4)
        ]
        print("AGENT_GUARD_MP: all processes spawned", flush=True)
        # The lock itself has a bounded 60-second wait. The process harness must
        # allow that bound plus Windows process-startup/scheduling overhead, or
        # it can fail before the product's own lock timeout is reached.
        writer_timeout = LOCK_WAIT_SECONDS + 15.0
        for index, process in enumerate(processes):
            print("AGENT_GUARD_MP: collecting process {0}".format(index), flush=True)
            try:
                stdout, stderr = process.communicate(timeout=writer_timeout)
            except subprocess.TimeoutExpired:
                diagnostics = []
                for pending in processes[index:]:
                    if pending.poll() is None:
                        pending.kill()
                    child_stdout, child_stderr = pending.communicate()
                    diagnostics.append(
                        "pid={0} exit={1} stdout={2!r} stderr={3!r}".format(
                            pending.pid, pending.returncode, child_stdout, child_stderr
                        )
                    )
                self.fail(
                    "Agent Guard subprocess writer {0} did not finish within {1:.0f}s; {2}".format(
                        index, writer_timeout, "; ".join(diagnostics)
                    )
                )
            print(
                "AGENT_GUARD_MP: process {0} exit={1}".format(index, process.returncode),
                flush=True,
            )
            self.assertEqual(process.returncode, 0, "stdout={0} stderr={1}".format(stdout, stderr))
        print("AGENT_GUARD_MP: verifying chain", flush=True)
        report = verify_agent_audit_log(self.root)
        self.assertTrue(report["valid"], report)
        self.assertEqual(report["events"], len(processes))

    def test_abandoned_lock_directory_is_recovered_after_owner_process_exits(self):
        cache = self.root / ".fvk-cache"
        cache.mkdir(mode=0o700)
        lock_dir = cache / "agent-guard.lock"
        lock_dir.mkdir(mode=0o700)
        (lock_dir / "owner.json").write_text(
            json.dumps({"pid": 99999999, "token": "a" * 32}), encoding="utf-8"
        )
        report = self.inspect("recover stale lock", stage="tool_result")
        self.assertEqual(report["decision"], "allow")
        self.assertFalse(lock_dir.exists())
        self.assertTrue(verify_agent_audit_log(self.root)["valid"])

    def test_incomplete_lock_directory_is_recovered_after_grace_period(self):
        import time

        cache = self.root / ".fvk-cache"
        cache.mkdir(mode=0o700)
        lock_dir = cache / "agent-guard.lock"
        lock_dir.mkdir(mode=0o700)
        old = time.time() - 30
        os.utime(lock_dir, (old, old))
        report = self.inspect("recover incomplete lock marker", stage="tool_result")
        self.assertEqual(report["decision"], "allow")
        self.assertFalse(lock_dir.exists())

    def test_key_file_is_binary_and_preserves_exact_32_bytes(self):
        import secrets
        import unittest.mock

        deterministic_key = b"\x0a" * 32
        original_token_bytes = secrets.token_bytes

        def deterministic_random_bytes(length=None):
            if length == 32:
                return deterministic_key
            return original_token_bytes(length)

        with unittest.mock.patch("fvk.agent_guard.secrets.token_bytes", side_effect=deterministic_random_bytes):
            self.inspect("binary key storage check", stage="tool_arguments")
        key_path = self.root / ".fvk-cache" / "agent-guard.key"
        self.assertEqual(key_path.stat().st_size, 32)
        self.assertEqual(key_path.read_bytes(), deterministic_key)
        self.assertTrue(verify_agent_audit_log(self.root)["valid"])

    def test_key_is_created_with_restrictive_permissions_on_posix(self):
        self.inspect("harmless permission check", stage="tool_arguments")
        key = self.root / ".fvk-cache" / "agent-guard.key"
        self.assertEqual(len(key.read_bytes()), 32)
        if os.name != "nt":
            self.assertEqual(key.stat().st_mode & 0o777, 0o600)
            self.assertEqual((self.root / ".fvk-cache").stat().st_mode & 0o777, 0o700)
        self.assertFalse((self.root / ".fvk-cache" / "agent-guard.lock").exists())

    def test_empty_existing_log_with_surviving_key_is_treated_as_tampering(self):
        self.inspect("event before empty-ledger tamper", stage="tool_result")
        cache = self.root / ".fvk-cache"
        log_path = cache / "agent-guard.jsonl"
        key_path = cache / "agent-guard.key"
        self.assertTrue(key_path.exists())
        log_path.write_bytes(b"")
        verified = verify_agent_audit_log(self.root)
        self.assertFalse(verified["valid"])
        self.assertIn("log is empty", verified["error"])
        with self.assertRaises(AgentGuardError):
            self.inspect("do not restart after empty log", stage="tool_result")

    def test_append_refuses_to_restart_a_chain_when_log_was_deleted(self):
        self.inspect("first event before manual log deletion", stage="tool_result")
        cache = self.root / ".fvk-cache"
        (cache / "agent-guard.jsonl").unlink()
        with self.assertRaises(AgentGuardError):
            self.inspect("second event after manual log deletion", stage="tool_result")
        self.assertTrue((cache / "agent-guard.key").exists())
        self.assertFalse((cache / "agent-guard.jsonl").exists())
        report = verify_agent_audit_log(self.root)
        self.assertFalse(report["valid"])

    def test_missing_key_does_not_silently_regenerate_for_existing_log(self):
        self.inspect("harmless key absence test", stage="tool_result")
        (self.root / ".fvk-cache" / "agent-guard.key").unlink()
        report = verify_agent_audit_log(self.root)
        self.assertFalse(report["valid"])
        self.assertIn("state file", report["error"])

    def test_inspection_refuses_to_recreate_a_lost_key_when_log_exists(self):
        self.inspect("harmless first event", stage="tool_result")
        cache = self.root / ".fvk-cache"
        (cache / "agent-guard.key").unlink()
        with self.assertRaises(AgentGuardError):
            self.inspect("second event after key loss", stage="tool_result")
        self.assertFalse((cache / "agent-guard.key").exists())
        self.assertFalse(verify_agent_audit_log(self.root)["valid"])

    def test_agent_guard_rejects_invalid_direct_mode_configuration(self):
        config = load_config(self.root)
        config["agent_guard"]["mode"] = []
        with self.assertRaises(AgentGuardError):
            self.inspect("harmless payload", stage="tool_result", config=config)

    def test_concurrent_events_preserve_a_valid_chain(self):
        errors = []

        def writer(index):
            try:
                self.inspect("harmless parallel event {0}".format(index), stage="tool_result")
            except Exception as exc:  # pragma: no cover - asserted below
                errors.append(exc)

        threads = [threading.Thread(target=writer, args=(index,)) for index in range(12)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])
        report = verify_agent_audit_log(self.root)
        self.assertTrue(report["valid"], report)
        self.assertEqual(report["events"], 12)

    def test_api_does_not_write_payload_to_any_file_under_cache(self):
        payload = 'API_TOKEN="' + SYNTHETIC_SECRET + '"'
        self.inspect(payload, stage="tool_arguments")
        cache = self.root / ".fvk-cache"
        for path in cache.iterdir():
            if path.is_file() and path.name != "agent-guard.key":
                self.assertNotIn(SYNTHETIC_SECRET, path.read_text(encoding="utf-8"))

    def test_config_rejects_invalid_agent_guard_options(self):
        config_file = self.root / ".fvk.toml"
        for value in ('mode = "passthrough"', 'mode = []', 'max_payload_bytes = 0', 'max_payload_bytes = true'):
            config_file.write_text("[agent_guard]\n" + value + "\n", encoding="utf-8")
            with self.assertRaises(FVKConfigError):
                load_config(self.root)


    def test_signed_checkpoint_detects_valid_tail_truncation(self):
        self.inspect("checkpoint event one", stage="tool_result")
        self.inspect("checkpoint event two", stage="tool_result")
        checkpoint = self.root.parent / (self.root.name + "-checkpoint.json")
        created = create_agent_audit_checkpoint(self.root, checkpoint)
        self.assertTrue(created["valid"], created)
        self.assertTrue(verify_agent_audit_checkpoint(self.root, checkpoint)["valid"])
        log_path = self.root / ".fvk-cache" / "agent-guard.jsonl"
        lines = log_path.read_bytes().splitlines()
        log_path.write_bytes(lines[0] + b"\n")
        verified = verify_agent_audit_checkpoint(self.root, checkpoint)
        self.assertFalse(verified["valid"], verified)
        checkpoint.unlink()

    def test_checkpoint_remains_valid_after_new_events_are_appended(self):
        self.inspect("first checkpointed event", stage="tool_result")
        checkpoint = self.root.parent / (self.root.name + "-live-checkpoint.json")
        create_agent_audit_checkpoint(self.root, checkpoint)
        self.inspect("event after checkpoint", stage="tool_result")
        verified = verify_agent_audit_checkpoint(self.root, checkpoint)
        self.assertTrue(verified["valid"], verified)
        checkpoint.unlink()

    def test_archive_rotation_preserves_chain_continuity(self):
        self.inspect("archived event one", stage="tool_result")
        self.inspect("archived event two", stage="tool_result")
        archive = self.root.parent / (self.root.name + "-agent-guard.jsonl")
        checkpoint = self.root.parent / (self.root.name + "-archive-checkpoint.json")
        rotated = archive_agent_audit_log(self.root, archive, checkpoint)
        self.assertEqual(rotated["archived_events"], 2)
        live = verify_agent_audit_log(self.root)
        self.assertTrue(live["valid"], live)
        self.assertEqual(live["events"], 2)
        self.assertEqual(live["active_segment_events"], 0)
        archived = verify_agent_audit_checkpoint(self.root, checkpoint, archive)
        self.assertTrue(archived["valid"], archived)
        self.inspect("event after archive rotation", stage="tool_result")
        live_after = verify_agent_audit_log(self.root)
        self.assertTrue(live_after["valid"], live_after)
        self.assertEqual(live_after["events"], 3)
        self.assertEqual(live_after["archived_events"], 2)
        archive.unlink()
        checkpoint.unlink()

    def test_checkpoint_and_archive_must_be_outside_private_cache(self):
        self.inspect("event to checkpoint", stage="tool_result")
        cache = self.root / ".fvk-cache"
        with self.assertRaises(AgentGuardError):
            create_agent_audit_checkpoint(self.root, cache / "checkpoint.json")
        with self.assertRaises(AgentGuardError):
            archive_agent_audit_log(self.root, cache / "archive.jsonl", self.root / "external.json")



    def test_archive_rotation_recovers_after_interrupted_anchor_install(self):
        from unittest import mock

        import fvk.agent_guard as agent_guard_module

        self.inspect("event before interrupted rotation", stage="tool_result")
        archive = self.root.parent / (self.root.name + "-crash-archive.jsonl")
        checkpoint = self.root.parent / (self.root.name + "-crash-checkpoint.json")
        with mock.patch.object(agent_guard_module, "_write_anchor", side_effect=OSError("simulated crash")):
            with self.assertRaises(OSError):
                archive_agent_audit_log(self.root, archive, checkpoint)
        self.assertTrue((self.root / ".fvk-cache" / "agent-guard.rotation.json").is_file())
        recovered = verify_agent_audit_log(self.root)
        self.assertTrue(recovered["valid"], recovered)
        self.assertEqual(recovered["events"], 1)
        self.assertFalse((self.root / ".fvk-cache" / "agent-guard.rotation.json").exists())
        archived = verify_agent_audit_checkpoint(self.root, checkpoint, archive)
        self.assertTrue(archived["valid"], archived)
        self.inspect("event after recovered rotation", stage="tool_result")
        self.assertEqual(verify_agent_audit_log(self.root)["events"], 2)
        archive.unlink()
        checkpoint.unlink()

    def test_signed_checkpoint_tampering_is_rejected(self):
        self.inspect("event for signature tamper test", stage="tool_result")
        checkpoint = self.root.parent / (self.root.name + "-tampered-checkpoint.json")
        create_agent_audit_checkpoint(self.root, checkpoint)
        raw = json.loads(checkpoint.read_text(encoding="utf-8"))
        raw["event_count"] = 500
        checkpoint.write_text(json.dumps(raw), encoding="utf-8")
        verified = verify_agent_audit_checkpoint(self.root, checkpoint)
        self.assertFalse(verified["valid"], verified)
        checkpoint.unlink()



    def test_interrupted_rotation_rolls_back_if_external_archive_disappears(self):
        from unittest import mock

        import fvk.agent_guard as agent_guard_module

        self.inspect("event preserved by rollback", stage="tool_result")
        archive = self.root.parent / (self.root.name + "-missing-archive.jsonl")
        checkpoint = self.root.parent / (self.root.name + "-missing-archive-checkpoint.json")
        with mock.patch.object(agent_guard_module, "_write_anchor", side_effect=OSError("simulated crash")):
            with self.assertRaises(OSError):
                archive_agent_audit_log(self.root, archive, checkpoint)
        self.assertTrue((self.root / ".fvk-cache" / "agent-guard.rotation.jsonl").is_file())
        archive.unlink()
        recovered = verify_agent_audit_log(self.root)
        self.assertTrue(recovered["valid"], recovered)
        self.assertEqual(recovered["events"], 1)
        self.assertEqual(recovered["active_segment_events"], 1)
        log = (self.root / ".fvk-cache" / "agent-guard.jsonl").read_text(encoding="utf-8")
        self.assertIn("agent_payload_inspected", log)
        self.assertFalse((self.root / ".fvk-cache" / "agent-guard.rotation.json").exists())
        self.assertFalse((self.root / ".fvk-cache" / "agent-guard.rotation.jsonl").exists())
        checkpoint.unlink()

    def test_archive_rejects_symlink_destinations(self):
        from unittest import mock

        self.inspect("event for symlink destination", stage="tool_result")
        target = self.root.parent / (self.root.name + "-symlink-target.jsonl")
        link = self.root.parent / (self.root.name + "-symlink-archive.jsonl")
        checkpoint = self.root.parent / (self.root.name + "-symlink-checkpoint.json")
        target.write_text("do not replace", encoding="utf-8")
        original_is_symlink = Path.is_symlink

        def simulated_symlink(path):
            return path == link or original_is_symlink(path)

        with mock.patch.object(Path, "is_symlink", simulated_symlink):
            with self.assertRaises(AgentGuardError):
                archive_agent_audit_log(self.root, link, checkpoint, overwrite=True)
        self.assertEqual(target.read_text(encoding="utf-8"), "do not replace")
        target.unlink()



    def test_live_checkpoint_detects_raw_jsonl_reformatting(self):
        self.inspect("checkpoint byte-for-byte event", stage="tool_result")
        checkpoint = self.root.parent / (self.root.name + "-byte-checkpoint.json")
        create_agent_audit_checkpoint(self.root, checkpoint)
        log_path = self.root / ".fvk-cache" / "agent-guard.jsonl"
        raw = log_path.read_bytes()
        # JSON remains semantically identical; the signed snapshot still binds exact bytes.
        log_path.write_bytes(raw.replace(b'":"', b'": "', 1))
        self.assertTrue(verify_agent_audit_log(self.root)["valid"])
        verified = verify_agent_audit_checkpoint(self.root, checkpoint)
        self.assertFalse(verified["valid"], verified)
        checkpoint.unlink()

    def test_interrupted_rotation_recovers_when_active_log_was_removed(self):
        from unittest import mock

        import fvk.agent_guard as agent_guard_module

        self.inspect("event before missing active file", stage="tool_result")
        archive = self.root.parent / (self.root.name + "-missing-active-archive.jsonl")
        checkpoint = self.root.parent / (self.root.name + "-missing-active-checkpoint.json")
        with mock.patch.object(agent_guard_module, "_write_anchor", side_effect=OSError("simulated crash")):
            with self.assertRaises(OSError):
                archive_agent_audit_log(self.root, archive, checkpoint)
        log_path = self.root / ".fvk-cache" / "agent-guard.jsonl"
        log_path.unlink()
        recovered = verify_agent_audit_log(self.root)
        self.assertTrue(recovered["valid"], recovered)
        self.assertEqual(recovered["events"], 1)
        self.assertEqual(recovered["active_segment_events"], 0)
        self.assertTrue(log_path.is_file())
        self.assertEqual(log_path.read_bytes(), b"")
        self.assertFalse((self.root / ".fvk-cache" / "agent-guard.rotation.json").exists())
        self.assertTrue(verify_agent_audit_checkpoint(self.root, checkpoint, archive)["valid"])
        archive.unlink()
        checkpoint.unlink()



    def test_force_archive_replacement_restores_the_previous_pair_on_write_failure(self):
        import fvk.agent_guard as agent_guard_module

        self.inspect("event for atomic force replacement", stage="tool_result")
        archive = self.root.parent / (self.root.name + "-force-archive.jsonl")
        checkpoint = self.root.parent / (self.root.name + "-force-checkpoint.json")
        archive.write_bytes(b"previous archive contents")
        checkpoint.write_bytes(b"previous checkpoint contents")
        original_archive = archive.read_bytes()
        original_checkpoint = checkpoint.read_bytes()
        original_write = agent_guard_module._atomic_private_write
        failed = [False]

        def fail_checkpoint_once(path, raw, overwrite):
            if path == checkpoint and not failed[0]:
                original_write(path, raw, overwrite)
                failed[0] = True
                raise OSError("simulated checkpoint fsync failure")
            return original_write(path, raw, overwrite)

        with mock.patch.object(agent_guard_module, "_atomic_private_write", side_effect=fail_checkpoint_once):
            with self.assertRaises(OSError):
                archive_agent_audit_log(self.root, archive, checkpoint, overwrite=True)

        self.assertEqual(archive.read_bytes(), original_archive)
        self.assertEqual(checkpoint.read_bytes(), original_checkpoint)
        self.assertTrue(verify_agent_audit_log(self.root)["valid"])
        archive.unlink()
        checkpoint.unlink()



class TestAgentGuardCLI(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_inspect_reads_stdin_writes_safe_json_and_uses_block_exit(self):
        payload = 'API_TOKEN = "' + SYNTHETIC_SECRET + '"\n'
        old_stdin = __import__("sys").stdin
        output = io.StringIO()
        try:
            __import__("sys").stdin = io.StringIO(payload)
            with contextlib.redirect_stdout(output):
                with self.assertRaises(SystemExit) as status:
                    main([
                        "agent-guard", "inspect", "--stage", "input_context", "--agent", "codex",
                        "--root", str(self.root), "--json",
                    ])
        finally:
            __import__("sys").stdin = old_stdin
        self.assertEqual(status.exception.code, 1)
        report = json.loads(output.getvalue())
        self.assertEqual(report["decision"], "block")
        self.assertNotIn(SYNTHETIC_SECRET, output.getvalue())

    def test_verify_cli_returns_valid_chain(self):
        inspect_agent_payload("harmless CLI verify", "tool_result", project_root=self.root)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            with self.assertRaises(SystemExit) as status:
                main(["agent-guard", "verify", "--root", str(self.root), "--json"])
        self.assertEqual(status.exception.code, 0)
        self.assertTrue(json.loads(output.getvalue())["valid"])

    def test_verify_cli_reports_tampering(self):
        inspect_agent_payload("harmless CLI tamper", "tool_result", project_root=self.root)
        log_path = self.root / ".fvk-cache" / "agent-guard.jsonl"
        log_path.write_text("{}\n", encoding="utf-8")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            with self.assertRaises(SystemExit) as status:
                main(["agent-guard", "verify", "--root", str(self.root), "--json"])
        self.assertEqual(status.exception.code, 1)
        self.assertFalse(json.loads(output.getvalue())["valid"])


    def test_checkpoint_and_verify_checkpoint_cli(self):
        inspect_agent_payload("cli checkpoint event", "tool_result", project_root=self.root)
        checkpoint = self.root.parent / (self.root.name + "-cli-checkpoint.json")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            with self.assertRaises(SystemExit) as status:
                main(["agent-guard", "checkpoint", "--root", str(self.root), "--out", str(checkpoint)])
        self.assertEqual(status.exception.code, 0)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            with self.assertRaises(SystemExit) as status:
                main([
                    "agent-guard", "verify-checkpoint", "--root", str(self.root),
                    "--checkpoint", str(checkpoint), "--json",
                ])
        self.assertEqual(status.exception.code, 0)
        self.assertTrue(json.loads(output.getvalue())["valid"])
        checkpoint.unlink()



    def test_archive_and_verify_archived_ledger_cli(self):
        inspect_agent_payload("archive through CLI", "tool_result", project_root=self.root)
        archive = self.root.parent / (self.root.name + "-cli-archive.jsonl")
        checkpoint = self.root.parent / (self.root.name + "-cli-archive-checkpoint.json")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            with self.assertRaises(SystemExit) as status:
                main([
                    "agent-guard", "archive", "--root", str(self.root),
                    "--out", str(archive), "--checkpoint", str(checkpoint),
                ])
        self.assertEqual(status.exception.code, 0)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            with self.assertRaises(SystemExit) as status:
                main([
                    "agent-guard", "verify-checkpoint", "--root", str(self.root),
                    "--checkpoint", str(checkpoint), "--ledger", str(archive), "--json",
                ])
        self.assertEqual(status.exception.code, 0)
        self.assertTrue(json.loads(output.getvalue())["valid"])
        archive.unlink()
        checkpoint.unlink()



if __name__ == "__main__":
    unittest.main()
