"""Regression tests for the independent, operator-owned action receipt sink."""

from __future__ import annotations

import json
import os
import sys
import threading
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

from fvk import action_ledger


@unittest.skipUnless(
    action_ledger.fcntl is not None and (sys.platform.startswith("linux") or sys.platform == "darwin"),
    "strict action ledger requires Linux/macOS POSIX filesystem and peer credentials",
)
class TestActionLedger(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory(dir=str(Path.home()))
        self.root = Path(self.temp.name)
        self.store = self.root / "operator-store"
        self.records = self.store / action_ledger.ACTION_LEDGER_RECORDS
        self.checkpoints = self.store / action_ledger.ACTION_LEDGER_CHECKPOINTS
        self.records.mkdir(parents=True, mode=0o700)
        self.checkpoints.mkdir(mode=0o700)
        self.socket_temp = TemporaryDirectory(dir=str(Path.home()))
        self.addCleanup(self.socket_temp.cleanup)
        self.shared = Path(self.socket_temp.name)
        os.chmod(self.shared, 0o2750)
        uid = os.geteuid()
        gid = os.getegid()
        self.policy_sha = "a" * 64
        self.capability_sha = "b" * 64
        self.context = action_ledger.ActionLedgerContext(
            store_dir=self.store,
            policy_store=self.root / "trusted-policy",
            capability_store=self.root / "capability-store",
            project_root=self.root,
            operator_uid=uid,
            operator_gid=gid,
            gateway_uid=uid + 101,
            agent_uid=uid + 102,
            server_uid=uid + 103,
            policy_sha256=self.policy_sha,
            capability_manifest_sha256=self.capability_sha,
            key=b"K" * 32,
            manifest={},
        )
        self.context_patch = mock.patch.object(
            action_ledger, "load_action_ledger_context", return_value=self.context
        )
        self.context_patch.start()
        self.addCleanup(self.context_patch.stop)
        self.socket_path = self.shared / "action-ledger.sock"
        self.server = action_ledger.ActionLedgerServer(self.store, self.root, self.socket_path)
        self.peer_patch = mock.patch.object(action_ledger, "_peer_credentials", side_effect=self._peer_credentials)
        self.peer_patch.start()
        self.addCleanup(self.peer_patch.stop)
        self.server.start()
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.client = action_ledger.ActionLedgerClient(
            self.socket_path,
            self.context.operator_uid,
            self.context.operator_gid,
            self.context.gateway_uid,
            self.context.agent_uid,
            self.context.server_uid,
            self.context.policy_sha256,
            self.context.capability_manifest_sha256,
        )

    def tearDown(self):
        self.server.close()
        self.thread.join(timeout=2)
        self.temp.cleanup()

    def _peer_credentials(self, connection):
        # Test-only identity simulation: client-side sockets see the bound operator;
        # accepted sockets see the expected gateway UID. Production uses kernel APIs.
        if connection.getsockname():
            return self.context.gateway_uid, self.context.operator_gid, None
        return self.context.operator_uid, self.context.operator_gid, None

    def _metadata(self):
        return {
            "principal": "codex-agent",
            "task_id": "task-123",
            "session_id": "session-456",
            "server_id": "mcp-server",
            "method": "tools/call",
            "target": "write_file",
            "policy_sha256": self.policy_sha,
            "lease_id": "c" * 32,
            "lease_sha256": "d" * 64,
            "lease_expires_at": int(time.time()) + 600,
            "delegation_parent_lease_ids": ["f" * 32],
            "delegation_parent_lease_digests": ["1" * 64],
            "approval_provider_id": "fvk.file-approval-store.v1",
            "approval_id": "e" * 32,
            "approver_uid": self.context.operator_uid,
            "approved_at": int(time.time()),
            "descriptor_sha256": None,
            "decision": "allow",
            "reason": "profile_allow",
            "matched_rule": "write_*",
        }

    def test_intent_and_outcome_are_checkpointed_without_raw_payloads(self):
        action_id = "1" * 32
        credential_key = "api" + "_token"
        request_marker = "request" + "_opaque_marker"
        response_marker = "response" + "_opaque_marker"
        request = {"method": "tools/call", "params": {"name": "write_file", "arguments": {credential_key: request_marker}}}
        intent = self.client.record_intent(action_id, self._metadata(), request)
        self.assertTrue(intent["committed"])
        response = {"result": {"content": [{"type": "text", "text": response_marker}]}}
        outcome = self.client.record_outcome(action_id, "completed", response, 27)
        self.assertTrue(outcome["committed"])
        report = action_ledger.verify_action_ledger(self.store, self.root)
        self.assertTrue(report["valid"])
        self.assertEqual(report["records"], 2)
        self.assertEqual(report["checkpoints"], 2)
        self.assertEqual(report["unresolved_intents"], 0)
        serialized = b"".join(path.read_bytes() for path in sorted(self.records.glob("*.json")))
        serialized += b"".join(path.read_bytes() for path in sorted(self.checkpoints.glob("*.json")))
        self.assertNotIn(request_marker.encode("utf-8"), serialized)
        self.assertNotIn(response_marker.encode("utf-8"), serialized)
        self.assertNotIn(b"write_file", serialized)
        self.assertNotIn(b"write_*", serialized)
        from jsonschema import Draft202012Validator
        schema_root = Path(__file__).resolve().parents[1] / "fvk" / "schemas"
        receipt_schema = json.loads((schema_root / "fvk.action-receipt.v1.schema.json").read_text(encoding="utf-8"))
        checkpoint_schema = json.loads((schema_root / "fvk.action-checkpoint.v1.schema.json").read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(receipt_schema)
        Draft202012Validator.check_schema(checkpoint_schema)
        receipt_validator = Draft202012Validator(receipt_schema)
        checkpoint_validator = Draft202012Validator(checkpoint_schema)
        for path in self.records.glob("*.json"):
            receipt_validator.validate(json.loads(path.read_text(encoding="utf-8")))
        for path in self.checkpoints.glob("*.json"):
            checkpoint_validator.validate(json.loads(path.read_text(encoding="utf-8")))
        first_receipt = json.loads(next(self.records.glob("*.json")).read_text(encoding="utf-8"))
        invalid_receipt = dict(first_receipt)
        invalid_receipt["unknown" + "_field"] = "reject" + "_fixture"
        self.assertFalse(receipt_validator.is_valid(invalid_receipt))
        invalid_receipt = dict(first_receipt)
        invalid_receipt["response_hmac_sha256"] = "f" * 64
        self.assertFalse(receipt_validator.is_valid(invalid_receipt))
        first_checkpoint = json.loads(next(self.checkpoints.glob("*.json")).read_text(encoding="utf-8"))
        invalid_checkpoint = dict(first_checkpoint)
        invalid_checkpoint["previous_checkpoint_id"] = "a" * 32
        self.assertFalse(checkpoint_validator.is_valid(invalid_checkpoint))
        invalid_checkpoint = dict(first_checkpoint)
        invalid_checkpoint["sequence"] = True
        self.assertFalse(checkpoint_validator.is_valid(invalid_checkpoint))

    def test_intent_is_unresolved_until_outcome_is_committed(self):
        action_id = "2" * 32
        self.client.record_intent(action_id, self._metadata(), {"method": "tools/call", "params": {"arguments": {}}})
        report = action_ledger.verify_action_ledger(self.store, self.root)
        self.assertEqual(report["unresolved_action_ids"], [action_id])

    def test_intent_replay_is_idempotent_but_changed_request_is_rejected(self):
        action_id = "3" * 32
        metadata = self._metadata()
        request = {"method": "tools/call", "params": {"arguments": {"path": "/tmp/a"}}}
        first = self.client.record_intent(action_id, metadata, request)
        second = self.client.record_intent(action_id, metadata, request)
        self.assertEqual(first["record_id"], second["record_id"])
        with self.assertRaises(action_ledger.ActionLedgerError):
            self.client.record_intent(action_id, metadata, {"method": "tools/call", "params": {"arguments": {"path": "/tmp/b"}}})
        self.assertEqual(len(list(self.records.glob("*.json"))), 1)

    def test_duplicate_or_conflicting_outcome_is_rejected(self):
        action_id = "4" * 32
        self.client.record_intent(action_id, self._metadata(), {"method": "tools/call", "params": {}})
        response = {"result": {"ok": True}}
        first = self.client.record_outcome(action_id, "completed", response, 1)
        second = self.client.record_outcome(action_id, "completed", response, 1)
        self.assertEqual(first["record_id"], second["record_id"])
        with self.assertRaises(action_ledger.ActionLedgerError):
            self.client.record_outcome(action_id, "upstream_error", {"error": {"code": -1}}, 1, "upstream_rpc_error")
        self.assertEqual(len(list(self.records.glob("*.json"))), 2)

    def test_missing_checkpoint_is_detected_by_operator_verifier(self):
        action_id = "5" * 32
        self.client.record_intent(action_id, self._metadata(), {"method": "tools/call", "params": {}})
        next(self.checkpoints.glob("*.json")).unlink()
        with self.assertRaises(action_ledger.ActionLedgerError):
            action_ledger.verify_action_ledger(self.store, self.root)

    def test_receipt_tampering_is_detected(self):
        action_id = "6" * 32
        self.client.record_intent(action_id, self._metadata(), {"method": "tools/call", "params": {}})
        path = next(self.records.glob("*.json"))
        raw = path.read_text(encoding="utf-8").replace('"decision":"allow"', '"decision":"deny"')
        path.chmod(0o600)
        path.write_text(raw, encoding="utf-8")
        path.chmod(0o400)
        with self.assertRaises(action_ledger.ActionLedgerError):
            action_ledger.verify_action_ledger(self.store, self.root)

    def test_second_operator_service_cannot_replace_the_live_socket(self):
        competing = action_ledger.ActionLedgerServer(self.store, self.root, self.socket_path)
        with self.assertRaises(action_ledger.ActionLedgerError):
            competing.start()
        self.assertTrue(self.socket_path.exists())
        self.assertIsNotNone(self.server.socket)

    def test_operator_service_startup_recovers_a_receipt_written_before_checkpoint_ack(self):
        action_id = "a" * 32
        self.client.record_intent(action_id, self._metadata(), {"method": "tools/call", "params": {}})
        checkpoint = next(self.checkpoints.glob("*.json"))
        checkpoint.unlink()
        with self.assertRaises(action_ledger.ActionLedgerError):
            action_ledger.verify_action_ledger(self.store, self.root)
        self.server.close()
        self.thread.join(timeout=2)
        restarted = action_ledger.ActionLedgerServer(self.store, self.root, self.socket_path)
        restarted.start()
        self.server = restarted
        report = action_ledger.verify_action_ledger(self.store, self.root)
        self.assertTrue(report["valid"])
        self.assertEqual(report["records"], 1)
        self.assertEqual(report["checkpoints"], 1)
        self.assertEqual(report["unresolved_intents"], 1)

    def test_replay_with_same_request_but_changed_lease_context_is_rejected(self):
        action_id = "b" * 32
        request = {"method": "tools/call", "params": {"arguments": {"path": "/tmp/a"}}}
        metadata = self._metadata()
        self.client.record_intent(action_id, metadata, request)
        changed = dict(metadata)
        changed["lease_sha256"] = "2" * 64
        with self.assertRaises(action_ledger.ActionLedgerError):
            self.client.record_intent(action_id, changed, request)
        self.assertEqual(len(list(self.records.glob("*.json"))), 1)

    def test_delegation_parent_ids_and_digests_must_match(self):
        metadata = self._metadata()
        metadata["delegation_parent_lease_digests"] = []
        with self.assertRaises(action_ledger.ActionLedgerError):
            self.client.record_intent("c" * 32, metadata, {"method": "tools/call", "params": {}})
        self.assertEqual(list(self.records.glob("*.json")), [])

    def test_existing_outcome_replay_must_match_latency_and_error_category(self):
        action_id = "d" * 32
        self.client.record_intent(action_id, self._metadata(), {"method": "tools/call", "params": {}})
        response = {"result": {"ok": True}}
        self.client.record_outcome(action_id, "completed", response, 10)
        with self.assertRaises(action_ledger.ActionLedgerError):
            self.client.record_outcome(action_id, "completed", response, 11)
        self.assertEqual(len(list(self.records.glob("*.json"))), 2)

    def test_normal_appends_use_incremental_state_without_rescanning_history(self):
        real_validate = action_ledger._validate_receipt_chain
        with mock.patch.object(action_ledger, "_validate_receipt_chain", wraps=real_validate) as full_scan:
            for index in range(10, 20):
                action_id = format(index, "032x")
                request = {"method": "tools/call", "params": {"arguments": {"index": index}}}
                self.client.record_intent(action_id, self._metadata(), request)
                self.client.record_outcome(action_id, "completed", {"result": {"index": index}}, index)
            self.assertEqual(full_scan.call_count, 0)
        self.assertEqual(len(list(self.records.glob("*.json"))), 20)
        self.assertEqual(len(list(self.checkpoints.glob("*.json"))), 20)
        self.assertTrue(action_ledger.verify_action_ledger(self.store, self.root)["valid"])

    def test_operator_reconciliation_invalidates_the_live_service_append_index(self):
        action_id = "f" * 32
        self.client.record_intent(action_id, self._metadata(), {"method": "tools/call", "params": {}})
        from dataclasses import replace
        operator_context = replace(self.context, runtime_state=None)
        with mock.patch.object(action_ledger, "load_action_ledger_context", return_value=operator_context):
            reconciled = action_ledger.reconcile_action(
                self.store, self.root, action_id, "unknown", action_id, True
            )
        self.assertEqual(reconciled["outcome_class"], "operator_reconciled_unknown")
        real_validate = action_ledger._validate_receipt_chain
        with mock.patch.object(action_ledger, "_validate_receipt_chain", wraps=real_validate) as full_scan:
            next_action = "0" * 31 + "1"
            self.client.record_intent(next_action, self._metadata(), {"method": "tools/call", "params": {"next": True}})
            self.assertGreaterEqual(full_scan.call_count, 1)
        report = action_ledger.verify_action_ledger(self.store, self.root)
        self.assertEqual(report["actions"], 2)
        self.assertEqual(report["unresolved_intents"], 1)

    def test_ack_retry_recovers_a_receipt_written_before_checkpoint_failure(self):
        action_id = "e" * 32
        request = {"method": "tools/call", "params": {"arguments": {"retry": True}}}
        real_append = action_ledger._append_checkpoint
        attempts = {"count": 0}

        def fail_once(*args, **kwargs):
            attempts["count"] += 1
            if attempts["count"] == 1:
                raise action_ledger.ActionLedgerError("synthetic checkpoint write interruption")
            return real_append(*args, **kwargs)

        with mock.patch.object(action_ledger, "_append_checkpoint", side_effect=fail_once):
            result = self.client.record_intent(action_id, self._metadata(), request)
        self.assertTrue(result["committed"])
        self.assertEqual(attempts["count"], 2)
        self.assertEqual(len(list(self.records.glob("*.json"))), 1)
        self.assertEqual(len(list(self.checkpoints.glob("*.json"))), 1)
        report = action_ledger.verify_action_ledger(self.store, self.root)
        self.assertEqual(report["unresolved_intents"], 1)

    def test_receipt_transport_is_bound_across_intent_outcome_and_reconciliation(self):
        http_action = "a" * 32
        http_metadata = self._metadata()
        http_metadata["transport"] = "mcp-streamable-http"
        self.client.record_intent(
            http_action, http_metadata,
            {"method": "tools/call", "params": {"name": "read_file", "arguments": {}}},
        )
        self.client.record_outcome(http_action, "completed", {"result": {"ok": True}}, 3)

        stdio_action = "b" * 32
        self.client.record_intent(
            stdio_action, self._metadata(),
            {"method": "tools/call", "params": {"name": "read_file", "arguments": {}}},
        )
        from dataclasses import replace
        operator_context = replace(self.context, runtime_state=None)
        with mock.patch.object(action_ledger, "load_action_ledger_context", return_value=operator_context):
            action_ledger.reconcile_action(
                self.store, self.root, stdio_action, "unknown", stdio_action, True,
            )

        records = [
            json.loads(path.read_text(encoding="utf-8"))
            for path in sorted(self.records.glob("*.json"))
        ]
        http_records = [item for item in records if item["action_id"] == http_action]
        stdio_records = [item for item in records if item["action_id"] == stdio_action]
        self.assertEqual([item["transport"] for item in http_records], ["mcp-streamable-http", "mcp-streamable-http"])
        self.assertEqual([item["transport"] for item in stdio_records], ["mcp-stdio", "mcp-stdio"])
        self.assertTrue(action_ledger.verify_action_ledger(self.store, self.root)["valid"])

    def test_upstream_credential_provider_provenance_is_bound_to_intent_outcome_and_reconciliation(self):
        action_id = "9" * 32
        metadata = self._metadata()
        metadata["transport"] = "mcp-streamable-http"
        metadata["credential_provider_id"] = "fvk.workspace-credential-provider.v1"
        metadata["credential_audience"] = "https://files.example.test/api"
        self.client.record_intent(action_id, metadata, {"method": "tools/call", "params": {"name": "read_file"}})
        self.client.record_outcome(action_id, "completed", {"result": {"ok": True}}, 2)
        records = [json.loads(path.read_text(encoding="utf-8")) for path in sorted(self.records.glob("*.json"))]
        pair = [record for record in records if record["action_id"] == action_id]
        self.assertEqual([record["credential_provider_id"] for record in pair], [metadata["credential_provider_id"]] * 2)
        self.assertEqual([record["credential_audience"] for record in pair], [metadata["credential_audience"]] * 2)
        self.assertTrue(action_ledger.verify_action_ledger(self.store, self.root)["valid"])

        rejected = dict(metadata)
        rejected["transport"] = "mcp-stdio"
        with self.assertRaisesRegex(action_ledger.ActionLedgerError, "requires Streamable HTTP"):
            self.client.record_intent("3" * 32, rejected, {"method": "tools/call", "params": {}})
        rejected = dict(metadata)
        rejected["credential_audience"] = "http://files.example.test/api"
        with self.assertRaises(action_ledger.ActionLedgerError):
            self.client.record_intent("8" * 32, rejected, {"method": "tools/call", "params": {}})
        rejected = dict(metadata)
        rejected.pop("credential_provider_id")
        with self.assertRaises(action_ledger.ActionLedgerError):
            self.client.record_intent("7" * 32, rejected, {"method": "tools/call", "params": {}})

    def test_authenticated_caller_identity_is_keyed_and_not_persisted_raw(self):
        action_id = "5" * 32
        metadata = self._metadata()
        metadata["transport"] = "mcp-streamable-http"
        metadata["caller_subject"] = "oauth-user@example.test"
        metadata["caller_client_id"] = "external-mcp-client-01"
        self.client.record_intent(action_id, metadata, {"method": "tools/call", "params": {"name": "read_file"}})
        self.client.record_outcome(action_id, "completed", {"result": {"ok": True}}, 2)
        records = [json.loads(path.read_text(encoding="utf-8")) for path in sorted(self.records.glob("*.json"))]
        pair = [record for record in records if record["action_id"] == action_id]
        self.assertEqual(len(pair), 2)
        for record in pair:
            self.assertRegex(record["caller_subject_hmac_sha256"], r"^[0-9a-f]{64}$")
            self.assertRegex(record["caller_client_id_hmac_sha256"], r"^[0-9a-f]{64}$")
            self.assertNotIn("caller_subject", record)
            self.assertNotIn("caller_client_id", record)
        serialized = b"".join(path.read_bytes() for path in self.records.glob("*.json"))
        self.assertNotIn(b"oauth-user@example.test", serialized)
        self.assertNotIn(b"external-mcp-client-01", serialized)
        self.assertTrue(action_ledger.verify_action_ledger(self.store, self.root)["valid"])

        changed = dict(metadata)
        changed["caller_client_id"] = "other-external-client"
        with self.assertRaises(action_ledger.ActionLedgerError):
            self.client.record_intent(action_id, changed, {"method": "tools/call", "params": {"name": "read_file"}})

    def test_historical_v115_receipts_without_transport_remain_valid_as_stdio(self):
        action_id = "4" * 32
        self.client.record_intent(action_id, self._metadata(), {"method": "tools/call", "params": {}})
        self.client.record_outcome(action_id, "completed", {"result": {"ok": True}}, 1)

        # Reconstruct the historical v1.15 field set and re-sign the two records
        # as they were written at that milestone, with no v1.17 transport or
        # v1.18 credential/caller-provenance extensions.
        record_paths = sorted(self.records.glob("*.json"))
        previous = "0" * 64
        for path in record_paths:
            record = json.loads(path.read_text(encoding="utf-8"))
            for field in (
                "transport", "credential_provider_id", "credential_audience",
                "caller_subject_hmac_sha256", "caller_client_id_hmac_sha256",
            ):
                record.pop(field, None)
            record["previous_receipt_hmac_sha256"] = previous
            record.pop("receipt_hmac_sha256", None)
            signed = action_ledger._sign(record, self.context.key)
            previous = signed["receipt_hmac_sha256"]
            os.chmod(path, 0o600)
            path.write_bytes(action_ledger._canonical(signed) + b"\n")
            os.chmod(path, 0o400)

        validated, _entries = action_ledger._validate_receipt_chain(self.context)
        self.assertEqual(len(validated), 2)
        self.assertTrue(all("transport" not in record for record in validated))
        self.assertTrue(all(record.get("transport", "mcp-stdio") == "mcp-stdio" for record in validated))
        self.assertTrue(all("credential_provider_id" not in record for record in validated))
        self.assertTrue(all("caller_subject_hmac_sha256" not in record for record in validated))
        actions = action_ledger._action_index(validated)
        self.assertIsNotNone(actions[action_id]["intent"])
        self.assertIsNotNone(actions[action_id]["outcome"])
        self.assertEqual(actions[action_id]["intent"].get("transport", "mcp-stdio"), "mcp-stdio")
        from jsonschema import Draft202012Validator
        schema = json.loads((Path(__file__).parents[1] / "fvk/schemas/fvk.action-receipt.v1.schema.json").read_text(encoding="utf-8"))
        Draft202012Validator(schema).validate(validated[0])

    def test_receipt_without_an_upstream_provider_records_null_provenance(self):
        action_id = "6" * 32
        self.client.record_intent(action_id, self._metadata(), {"method": "tools/call", "params": {}})
        self.client.record_outcome(action_id, "completed", {"result": {"ok": True}}, 1)
        for path in self.records.glob("*.json"):
            record = json.loads(path.read_text(encoding="utf-8"))
            self.assertIsNone(record["credential_provider_id"])
            self.assertIsNone(record["credential_audience"])
        self.assertTrue(action_ledger.verify_action_ledger(self.store, self.root)["valid"])

    def test_outcome_without_intent_is_rejected(self):
        with self.assertRaises(action_ledger.ActionLedgerError):
            self.client.record_outcome("7" * 32, "completed", {"result": {}}, 0)

    def test_peer_must_be_the_bound_gateway(self):
        request = {"op": "intent", "action_id": "8" * 32, "metadata": self._metadata(), "request": {}}
        with self.assertRaises(action_ledger.ActionLedgerError):
            action_ledger._handle_request(self.context, self.context.agent_uid, action_ledger._canonical(request))

    def test_reconciliation_requires_operator_tty_and_exact_confirmation(self):
        action_id = "9" * 32
        self.client.record_intent(action_id, self._metadata(), {"method": "tools/call", "params": {}})
        with self.assertRaises(action_ledger.ActionLedgerError):
            action_ledger.reconcile_action(self.store, self.root, action_id, "unknown", action_id, False)
        with self.assertRaises(action_ledger.ActionLedgerError):
            action_ledger.reconcile_action(self.store, self.root, action_id, "unknown", "wrong", True)
        report = action_ledger.reconcile_action(self.store, self.root, action_id, "unknown", action_id, True)
        self.assertEqual(report["outcome_class"], "operator_reconciled_unknown")
        self.assertEqual(action_ledger.verify_action_ledger(self.store, self.root)["unresolved_intents"], 0)


@unittest.skipIf(
    action_ledger.fcntl is not None and (sys.platform.startswith("linux") or sys.platform == "darwin"),
    "unsupported-platform fail-closed checks run outside Linux/macOS POSIX",
)
class TestActionLedgerUnsupportedPlatform(unittest.TestCase):
    def test_store_initialization_fails_closed_before_filesystem_access(self):
        with self.assertRaisesRegex(action_ledger.ActionLedgerError, "require Linux or macOS"):
            action_ledger.initialize_action_ledger_store(
                Path("/not-accessed/store"),
                Path("/not-accessed/project"),
                Path("/not-accessed/policy"),
                "a" * 64,
                Path("/not-accessed/capabilities"),
                2100,
                2101,
                2102,
            )

    def test_operator_service_context_fails_closed_before_filesystem_access(self):
        with self.assertRaisesRegex(action_ledger.ActionLedgerError, "require Linux or macOS"):
            action_ledger.load_action_ledger_context(
                Path("/not-accessed/store"), Path("/not-accessed/project")
            )


if __name__ == "__main__":
    unittest.main()
