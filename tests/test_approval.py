"""Adversarial tests for independent operator approval of exact MCP invocations."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from jsonschema import Draft202012Validator

from fvk.approval import (
    APPROVAL_DECISION_SCHEMA,
    APPROVAL_REQUEST_SCHEMA,
    APPROVAL_STORE_SCHEMA,
    ApprovalDenied,
    ApprovalError,
    ApprovalStoreContext,
    FileApprovalProvider,
    _canonical_json,
    _read_decision,
    _read_request,
    _validate_invocation,
    _write_request,
    decide_approval_request,
    initialize_approval_store,
    list_approval_requests,
    load_approval_store_context,
    prune_approval_requests,
    redact_approval_arguments,
)
from fvk.capability_leases import initialize_capability_store
from fvk.policy_store import install_policy_store

POLICY = '''[agent_guard]
mode = "block"
default_profile = "trusted"

[agent_guard.profiles.trusted]
agents = ["codex"]
allow_tools = ["read_file"]
deny_tools = []
allow_resources = ["file:///workspace/docs/*"]
deny_resources = []
allow_prompts = ["review"]
deny_prompts = []
'''


def _invocation(lease_expires_at: int) -> dict:
    return {
        "lease_id": "a" * 32,
        "lease_sha256": "b" * 64,
        "policy_sha256": "c" * 64,
        "principal": "codex",
        "operator_uid": 0,
        "gateway_uid": 1000,
        "agent_uid": 2101,
        "server_uid": 2102,
        "task_id": "review-task",
        "session_id": "session-001",
        "server_id": "workspace-files",
        "transport": "mcp-stdio",
        "approval_provider_id": "fvk.file-approval-store.v1",
        "method": "tools/call",
        "target": "read_file",
        "arguments": {"path": "/workspace/docs/readme.md", "recursive": False},
        "lease_expires_at": lease_expires_at,
        "mcp_context_sha256": "d" * 64,
        "mcp_context_keys": ["_meta", "arguments", "name"],
    }


@unittest.skipUnless(sys.platform.startswith("linux") or sys.platform == "darwin", "POSIX approval store tests")
class ApprovalStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(dir=str(Path.home()))
        self.base = Path(self.temporary.name)
        self.project = self.base / "project"
        self.project.mkdir(mode=0o700)
        source = self.project / ".fvk.toml"
        source.write_text(POLICY, encoding="utf-8")
        policy_parent = self.base / "policy-parent"
        policy_parent.mkdir(mode=0o750)
        self.policy_store = policy_parent / "trusted-policy"
        self.policy_report = install_policy_store(source, self.policy_store, project_root=self.project)
        capability_parent = self.base / "capability-parent"
        capability_parent.mkdir(mode=0o2750)
        capability_parent.chmod(0o2750)
        self.capability_store = capability_parent / "capabilities"
        initialize_capability_store(
            self.capability_store, self.policy_store, self.policy_report["policy_sha256"], self.project
        )
        self.owner_uid = os.geteuid()
        self.owner_gid = os.getegid()
        self.gateway_uid = 65534 if self.owner_uid != 65534 else 33
        self.runtime_state_dir = self.base / "gateway-runtime-state"
        self.runtime_state_dir.mkdir(mode=0o700)
        self.runtime_state_dir.chmod(0o700)
        self.runtime_validation_patch = mock.patch(
            "fvk.approval._validate_runtime_state_directory", return_value=self.runtime_state_dir.resolve()
        )
        self.runtime_validation_patch.start()
        self.addCleanup(self.runtime_validation_patch.stop)
        self.approval_parent = self.base / "approval-parent"
        self.approval_parent.mkdir(mode=0o2750)
        self.approval_parent.chmod(0o2750)
        self.store = self.approval_parent / "approvals"
        with mock.patch("fvk.approval._group_contains", return_value=True):
            self.report = initialize_approval_store(
                self.store,
                self.project,
                self.policy_store,
                self.policy_report["policy_sha256"],
                self.capability_store,
                self.gateway_uid,
                self.runtime_state_dir,
            )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _runtime_context(self) -> ApprovalStoreContext:
        with mock.patch("fvk.approval.os.geteuid", return_value=self.gateway_uid):
            with mock.patch("fvk.approval._group_contains", return_value=True):
                return load_approval_store_context(
                    self.store,
                    self.project,
                    self.capability_store,
                    self.policy_report["policy_sha256"],
                    self.owner_uid,
                    self.owner_gid,
                    self.gateway_uid,
                    self.runtime_state_dir,
                )

    def _synthetic_context(self) -> ApprovalStoreContext:
        """Use one effective UID in file-protocol unit tests; store-init tests cover separation."""
        store = self.base / "synthetic-approval"
        store.mkdir(mode=0o2710)
        store.chmod(0o2710)
        requests = store / "requests"
        decisions = store / "decisions"
        requests.mkdir(mode=0o3730)
        decisions.mkdir(mode=0o2710)
        requests.chmod(0o3730)
        decisions.chmod(0o2710)
        return ApprovalStoreContext(
            store_dir=store,
            requests_dir=requests,
            decisions_dir=decisions,
            capability_store=self.capability_store,
            policy_sha256=self.policy_report["policy_sha256"],
            owner_uid=os.geteuid(),
            owner_gid=os.getegid(),
            gateway_uid=os.geteuid(),
            capability_manifest_sha256="d" * 64,
            runtime_state_dir=self.runtime_state_dir.resolve(),
            project_root=self.project,
        )

    def _provider_request(self, provider: FileApprovalProvider, invocation: dict):
        with mock.patch("fvk.approval._validate_gateway_store_context"):
            return provider.request_approval(invocation)

    def _operator_decide(self, *args, **kwargs):
        stdin = mock.Mock()
        stdout = mock.Mock()
        stdin.isatty.return_value = True
        stdout.isatty.return_value = True
        with mock.patch("fvk.approval.sys.stdin", stdin), mock.patch("fvk.approval.sys.stdout", stdout):
            return decide_approval_request(*args, **kwargs)

    def _approve_on_poll(self, context: ApprovalStoreContext, decision: str = "approve"):
        called = {"done": False}

        def perform_decision(_seconds: float) -> None:
            if called["done"]:
                return
            requests = list(context.requests_dir.glob("[0-9a-f]" * 32 + ".json"))
            self.assertEqual(len(requests), 1)
            request_id = requests[0].stem
            with mock.patch("fvk.approval._operator_store_context", return_value=context):
                request, _ = _read_request(context, request_id)
                self._operator_decide(
                    context.store_dir,
                    self.project,
                    request_id,
                    decision,
                    request["invocation_sha256"],
                )
            called["done"] = True

        return perform_decision, called

    def test_store_permissions_and_gateway_binding_are_strict(self):
        self.assertEqual(self.report["schema"], APPROVAL_STORE_SCHEMA)
        self.assertEqual(stat.S_IMODE(self.store.stat().st_mode), 0o2710)
        self.assertEqual(stat.S_IMODE((self.store / "requests").stat().st_mode), 0o3730)
        self.assertEqual(stat.S_IMODE((self.store / "decisions").stat().st_mode), 0o2710)
        manifest_path = self.store / "manifest.json"
        self.assertEqual(stat.S_IMODE(manifest_path.stat().st_mode), 0o440)
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["owner_uid"], self.owner_uid)
        self.assertEqual(manifest["owner_gid"], self.owner_gid)
        self.assertEqual(manifest["gateway_uid"], self.gateway_uid)
        self.assertEqual(manifest["runtime_state_dir"], str(self.runtime_state_dir.resolve()))
        self.assertEqual(manifest["runtime_state_dev"], self.runtime_state_dir.stat().st_dev)
        self.assertEqual(manifest["runtime_state_ino"], self.runtime_state_dir.stat().st_ino)
        self.assertEqual(manifest["policy_sha256"], self.policy_report["policy_sha256"])
        context = self._runtime_context()
        self.assertEqual(context.gateway_uid, self.gateway_uid)
        self.assertEqual(context.capability_store, self.capability_store)
        self.assertEqual(context.runtime_state_dir, self.runtime_state_dir.resolve())

    def test_store_refuses_a_second_runtime_state_directory(self):
        other_state = self.base / "second-runtime-state"
        other_state.mkdir(mode=0o700)
        other_state.chmod(0o700)
        with mock.patch("fvk.approval.os.geteuid", return_value=self.gateway_uid):
            with mock.patch("fvk.approval._group_contains", return_value=True):
                with self.assertRaisesRegex(ApprovalError, "runtime-state bindings"):
                    load_approval_store_context(
                        self.store, self.project, self.capability_store, self.policy_report["policy_sha256"],
                        self.owner_uid, self.owner_gid, self.gateway_uid, other_state,
                    )

    def test_store_refuses_replaced_runtime_state_directory_even_at_a_bound_path(self):
        replacement = self.base / "replacement-runtime-state"
        replacement.mkdir(mode=0o700)
        replacement.chmod(0o700)
        with mock.patch("fvk.approval.os.geteuid", return_value=self.gateway_uid):
            with mock.patch("fvk.approval._group_contains", return_value=True):
                with mock.patch("fvk.approval._validate_runtime_state_directory", return_value=replacement.resolve()):
                    with self.assertRaisesRegex(ApprovalError, "identity changed"):
                        load_approval_store_context(
                            self.store, self.project, self.capability_store, self.policy_report["policy_sha256"],
                            self.owner_uid, self.owner_gid, self.gateway_uid, replacement,
                        )

    def test_store_refuses_wrong_gateway_policy_capability_store_and_permissions(self):
        context = self._runtime_context()
        with self.assertRaisesRegex(ApprovalError, "bindings do not match"):
            with mock.patch("fvk.approval.os.geteuid", return_value=self.gateway_uid):
                with mock.patch("fvk.approval._group_contains", return_value=True):
                    load_approval_store_context(
                        self.store, self.project, self.capability_store, "0" * 64,
                        self.owner_uid, self.owner_gid, self.gateway_uid, self.runtime_state_dir,
                    )
        with self.assertRaisesRegex(ApprovalError, "bindings do not match"):
            with mock.patch("fvk.approval.os.geteuid", return_value=self.gateway_uid):
                with mock.patch("fvk.approval._group_contains", return_value=True):
                    load_approval_store_context(
                        self.store, self.project, self.capability_store, self.policy_report["policy_sha256"],
                        self.owner_uid, self.owner_gid, self.gateway_uid + 1, self.runtime_state_dir,
                    )
        (self.store / "requests").chmod(0o3750)
        with self.assertRaisesRegex(ApprovalError, "requests directory"):
            with mock.patch("fvk.approval.os.geteuid", return_value=self.gateway_uid):
                with mock.patch("fvk.approval._group_contains", return_value=True):
                    load_approval_store_context(
                        self.store, self.project, self.capability_store, self.policy_report["policy_sha256"],
                        self.owner_uid, self.owner_gid, self.gateway_uid, self.runtime_state_dir,
                    )
        (self.store / "requests").chmod(0o3730)
        self.assertEqual(context.owner_uid, self.owner_uid)

    def test_gateway_revalidates_approval_store_modes_before_waiting(self):
        context = self._runtime_context()
        (context.requests_dir).chmod(0o3750)
        invocation = _invocation(int(__import__("time").time()) + 300)
        with mock.patch("fvk.approval.os.geteuid", return_value=self.gateway_uid):
            with mock.patch("fvk.approval._group_contains", return_value=True):
                provider = FileApprovalProvider(context, timeout_seconds=5)
                with self.assertRaisesRegex(ApprovalError, "requests directory"):
                    provider.request_approval(invocation)
        self.assertEqual(list(context.requests_dir.iterdir()), [])

    def test_operator_requires_local_gateway_account_and_operator_group(self):
        with mock.patch("fvk.approval._group_contains", return_value=False):
            with self.assertRaisesRegex(ApprovalError, "member of the trusted policy operator group"):
                initialize_approval_store(
                    self.base / "bad-approvals", self.project, self.policy_store,
                    self.policy_report["policy_sha256"], self.capability_store, self.gateway_uid,
                    self.runtime_state_dir,
                )

    def test_operator_api_creates_one_immutable_invocation_bound_approval(self):
        context = self._synthetic_context()
        invocation = _invocation(int(__import__("time").time()) + 300)
        provider = FileApprovalProvider(context, timeout_seconds=5)
        decision_callback, called = self._approve_on_poll(context)
        with mock.patch("fvk.approval.time.sleep", side_effect=decision_callback):
            grant = self._provider_request(provider, invocation)
        self.assertTrue(called["done"])
        self.assertEqual(grant.approver_uid, os.geteuid())
        self.assertGreater(grant.expires_at, grant.decided_at)
        self.assertEqual(grant.invocation_sha256, hashlib.sha256(_canonical_json(invocation)).hexdigest())
        self.assertEqual(stat.S_IMODE((context.decisions_dir / (grant.request_id + ".json")).stat().st_mode), 0o440)
        with mock.patch("fvk.approval._operator_store_context", return_value=context):
            rows = list_approval_requests(context.store_dir, self.project)
        self.assertEqual(rows[0]["status"], "approved")
        self.assertEqual(rows[0]["invocation"]["arguments"], invocation["arguments"])
        with mock.patch("fvk.approval._operator_store_context", return_value=context):
            with self.assertRaisesRegex(ApprovalError, "already has an immutable decision"):
                self._operator_decide(
                    context.store_dir, self.project, grant.request_id, "deny", grant.invocation_sha256
                )

    @unittest.skipUnless(getattr(os, "geteuid", lambda: -1)() == 0, "cross-UID chown fixture requires a privileged POSIX test runner")
    def test_gateway_creates_request_and_operator_decision_across_separate_uids(self):
        context = self._runtime_context()
        invocation = _invocation(int(__import__("time").time()) + 300)
        provider = None
        callback = None
        with mock.patch("fvk.approval.os.geteuid", return_value=self.gateway_uid):
            with mock.patch("fvk.approval._group_contains", return_value=True):
                provider = FileApprovalProvider(context, timeout_seconds=5)
                callback, _ = self._approve_on_poll(context)
                with mock.patch("fvk.approval.time.sleep", side_effect=callback):
                    grant = provider.request_approval(invocation)
        request_path = context.requests_dir / (grant.request_id + ".json")
        decision_path = context.decisions_dir / (grant.request_id + ".json")
        request_stat = request_path.stat()
        decision_stat = decision_path.stat()
        self.assertEqual(request_stat.st_uid, self.gateway_uid)
        self.assertEqual(request_stat.st_gid, self.owner_gid)
        self.assertEqual(stat.S_IMODE(request_stat.st_mode), 0o440)
        self.assertEqual(decision_stat.st_uid, self.owner_uid)
        self.assertEqual(decision_stat.st_gid, self.owner_gid)
        self.assertEqual(stat.S_IMODE(decision_stat.st_mode), 0o440)
        self.assertEqual(grant.approver_uid, self.owner_uid)

    def test_operator_decline_fails_closed(self):
        context = self._synthetic_context()
        provider = FileApprovalProvider(context, timeout_seconds=5)
        callback, _ = self._approve_on_poll(context, "deny")
        with mock.patch("fvk.approval.time.sleep", side_effect=callback):
            with self.assertRaisesRegex(ApprovalDenied, "operator denied"):
                self._provider_request(provider, _invocation(int(__import__("time").time()) + 300))

    def test_wrong_digest_confirmation_and_expired_request_are_rejected(self):
        context = self._synthetic_context()
        provider = FileApprovalProvider(context, timeout_seconds=5)
        pending = {"request": None}

        def create_only(_seconds: float) -> None:
            if pending["request"] is None:
                files = list(context.requests_dir.glob("[0-9a-f]" * 32 + ".json"))
                pending["request"] = files[0].stem

        monotonic_calls = {"count": 0}

        def advance_monotonic() -> float:
            monotonic_calls["count"] += 1
            return 0.0 if monotonic_calls["count"] <= 2 else 100.0

        with mock.patch("fvk.approval.time.sleep", side_effect=create_only):
            with mock.patch("fvk.approval.time.monotonic", side_effect=advance_monotonic):
                with self.assertRaisesRegex(ApprovalDenied, "timed out"):
                    self._provider_request(provider, _invocation(int(__import__("time").time()) + 300))
        request_id = pending["request"]
        with mock.patch("fvk.approval._operator_store_context", return_value=context):
            request, _ = _read_request(context, request_id)
            with self.assertRaisesRegex(ApprovalError, "typed confirmation"):
                self._operator_decide(context.store_dir, self.project, request_id, "approve", "0" * 64)
            with self.assertRaisesRegex(ApprovalError, "decision window"):
                self._operator_decide(
                    context.store_dir, self.project, request_id, "approve",
                    request["invocation_sha256"], now=request["expires_at"],
                )

    def test_mutated_request_cannot_be_approved_for_the_original_invocation(self):
        context = self._synthetic_context()
        provider = FileApprovalProvider(context, timeout_seconds=5)
        decided = {"done": False}

        def mutate_then_approve(_seconds: float) -> None:
            if decided["done"]:
                return
            request_path = next(context.requests_dir.glob("[0-9a-f]" * 32 + ".json"))
            original, _ = _read_request(context, request_path.stem)
            changed = dict(original)
            changed_invocation = dict(original["invocation"])
            changed_args = dict(changed_invocation["arguments"])
            changed_args["path"] = "/workspace/docs/other.md"
            changed_invocation["arguments"] = changed_args
            changed["invocation"] = changed_invocation
            changed["invocation_sha256"] = hashlib.sha256(_canonical_json(changed_invocation)).hexdigest()
            request_path.chmod(0o640)
            request_path.write_bytes(_canonical_json(changed))
            request_path.chmod(0o440)
            with mock.patch("fvk.approval._operator_store_context", return_value=context):
                self._operator_decide(
                    context.store_dir, self.project, request_path.stem,
                    "approve", changed["invocation_sha256"],
                )
            decided["done"] = True

        with mock.patch("fvk.approval.time.sleep", side_effect=mutate_then_approve):
            with self.assertRaisesRegex(ApprovalDenied, "stale, replayed or bound"):
                self._provider_request(provider, _invocation(int(__import__("time").time()) + 300))

    def test_decision_replay_from_another_challenge_is_rejected(self):
        context = self._synthetic_context()
        provider = FileApprovalProvider(context, timeout_seconds=5)
        callback, _ = self._approve_on_poll(context)
        with mock.patch("fvk.approval.time.sleep", side_effect=callback):
            grant = self._provider_request(provider, _invocation(int(__import__("time").time()) + 300))
        second = dict(_invocation(int(__import__("time").time()) + 300))
        second["arguments"] = {"path": "/workspace/docs/different.md"}
        # A fresh gateway challenge gets a distinct ID/nonce; copy the previous
        # immutable decision under the new filename to simulate a replay attempt.
        request_id = "e" * 32
        request = {
            "schema": "fvk.approval-request.v1", "schema_version": 1,
            "request_id": request_id, "nonce": "f" * 64,
            "created_at": int(__import__("time").time()),
            "expires_at": int(__import__("time").time()) + 100,
            "invocation_sha256": hashlib.sha256(_canonical_json(second)).hexdigest(),
            "invocation": second,
        }
        raw = _write_request(context, request)
        shutil.copyfile(context.decisions_dir / (grant.request_id + ".json"), context.decisions_dir / (request_id + ".json"))
        replay_path = context.decisions_dir / (request_id + ".json")
        replay_path.chmod(0o440)
        with self.assertRaisesRegex(ApprovalDenied, "stale, replayed or bound"):
            _read_decision(context, request, raw, int(__import__("time").time()))

    def test_wrong_approver_uid_or_writable_decision_file_is_rejected(self):
        context = self._synthetic_context()
        provider = FileApprovalProvider(context, timeout_seconds=5)
        callback, _ = self._approve_on_poll(context)
        with mock.patch("fvk.approval.time.sleep", side_effect=callback):
            grant = self._provider_request(provider, _invocation(int(__import__("time").time()) + 300))
        decision_path = context.decisions_dir / (grant.request_id + ".json")
        decision_path.chmod(0o640)
        with self.assertRaisesRegex(ApprovalError, "invalid owner, group, type or mode"):
            _read_decision(context, *_read_request(context, grant.request_id), int(__import__("time").time()))
        decision_path.chmod(0o640)
        decision = json.loads(decision_path.read_text(encoding="utf-8"))
        decision["approver_uid"] = context.owner_uid + 1
        decision_path.write_text(json.dumps(decision), encoding="utf-8")
        decision_path.chmod(0o440)
        request, request_raw = _read_request(context, grant.request_id)
        with self.assertRaisesRegex(ApprovalDenied, "identity or timestamp"):
            _read_decision(context, request, request_raw, int(__import__("time").time()))

    def test_prune_never_removes_an_expired_by_retention_but_still_live_request(self):
        context = self._synthetic_context()
        provider = FileApprovalProvider(context, timeout_seconds=120)
        request_holder = {"id": None}

        def capture_request(_seconds: float) -> None:
            if request_holder["id"] is None:
                requests = list(context.requests_dir.glob("[0-9a-f]" * 32 + ".json"))
                request_holder["id"] = requests[0].stem

        with mock.patch("fvk.approval.time.sleep", side_effect=capture_request):
            with mock.patch("fvk.approval.time.monotonic", side_effect=[0.0, 0.0, 0.0, 121.0]):
                with self.assertRaisesRegex(ApprovalDenied, "timed out"):
                    self._provider_request(provider, _invocation(int(__import__("time").time()) + 300))
        request_path = context.requests_dir / (request_holder["id"] + ".json")
        request = json.loads(request_path.read_text(encoding="utf-8"))
        # Even with a deliberately short 60-second retention threshold, an
        # operator cannot prune a request before its 120-second expiry.
        with mock.patch("fvk.approval._operator_store_context", return_value=context):
            result = prune_approval_requests(
                context.store_dir, self.project, older_than_seconds=60,
                now=request["created_at"] + 61,
            )
        self.assertEqual(result, {"requests_removed": 0, "decisions_removed": 0})
        self.assertTrue(request_path.exists())

    def test_operator_metadata_writer_rechecks_owner_after_chown(self):
        from fvk.approval import _write_operator_file

        target = self.base / "wrong-owner-metadata.json"
        with mock.patch("fvk.approval.os.fchown") as fchown:
            with self.assertRaisesRegex(ApprovalError, "exact operator UID/GID"):
                _write_operator_file(target, b"{}\n", os.geteuid() + 1, os.getegid())
        fchown.assert_called_once()
        self.assertTrue(target.exists())

    def test_prune_removes_only_records_older_than_retention(self):
        context = self._synthetic_context()
        provider = FileApprovalProvider(context, timeout_seconds=5)
        callback, _ = self._approve_on_poll(context)
        with mock.patch("fvk.approval.time.sleep", side_effect=callback):
            grant = self._provider_request(provider, _invocation(int(__import__("time").time()) + 300))
        with mock.patch("fvk.approval._operator_store_context", return_value=context):
            result = prune_approval_requests(context.store_dir, self.project, older_than_seconds=60, now=int(__import__("time").time()) + 120)
        self.assertEqual(result, {"requests_removed": 1, "decisions_removed": 1})
        self.assertFalse((context.requests_dir / (grant.request_id + ".json")).exists())
        self.assertFalse((context.decisions_dir / (grant.request_id + ".json")).exists())

    def test_operator_display_redacts_named_and_inline_credentials_without_mutating_digest_data(self):
        original = {
            ("api_" + "token"): "secret-" + "token-value",
            ("pass" + "word"): "hidden-" + "password-value",
            "authorization": "Bearer hidden-bearer-value",
            "url": "https://operator:password-value@example.invalid/path?access_token=query-secret&mode=read",
            "note": "Bearer inline-secret-value",
            "path": "/workspace/docs/public.md",
        }
        snapshot = dict(original)
        display = redact_approval_arguments(original)
        rendered = json.dumps(display, sort_keys=True)
        for secret in (
            "secret-token-value", "hidden-password-value", "hidden-bearer-value",
            "password-value", "query-secret", "inline-secret-value",
        ):
            self.assertNotIn(secret, rendered)
        self.assertIn("/workspace/docs/public.md", rendered)
        self.assertEqual(original, snapshot, "display redaction must not mutate the hashed request")
        self.assertIn("<redacted", display["api_token"])
        self.assertIn("<redacted>", display["url"])

    def test_operator_decision_api_refuses_noninteractive_callers(self):
        with mock.patch("sys.stdin", mock.Mock(isatty=lambda: False)):
            with mock.patch("sys.stdout", mock.Mock(isatty=lambda: True)):
                with self.assertRaisesRegex(ApprovalError, "requires an interactive TTY"):
                    decide_approval_request(
                        self.store, self.project, "a" * 32, "approve", "b" * 64
                    )

    def test_operator_cli_refuses_noninteractive_approval(self):
        from fvk.scanner import main

        non_tty = mock.Mock()
        non_tty.isatty.return_value = False
        tty = mock.Mock()
        tty.isatty.return_value = True
        with mock.patch("sys.stdin", non_tty):
            with mock.patch("sys.stdout", tty):
                with self.assertRaises(SystemExit) as caught:
                    main([
                        "approval", "approve", "--store", str(self.store),
                        "--root", str(self.project), "--request-id", "a" * 32,
                    ])
        self.assertEqual(caught.exception.code, 2)



class ApprovalRuntimeStatePathTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform.startswith("linux") or sys.platform == "darwin", "POSIX runtime-state checks")
    def test_runtime_state_path_requires_gateway_owned_private_directory_and_separation(self):
        from fvk.approval import _validate_runtime_state_directory

        with tempfile.TemporaryDirectory(dir=str(Path.home())) as temporary:
            base = Path(temporary)
            project = base / "project"
            project.mkdir(mode=0o700)
            cap_store = base / "capability-store"
            cap_store.mkdir(mode=0o700)
            approval_store = base / "approval-store"
            approval_store.mkdir(mode=0o700)
            state = base / "runtime-state"
            state.mkdir(mode=0o700)
            state.chmod(0o700)
            uid = os.geteuid()
            self.assertEqual(
                _validate_runtime_state_directory(state, uid, uid, project, cap_store, approval_store),
                state.resolve(),
            )
            state.chmod(0o750)
            with self.assertRaisesRegex(ApprovalError, "gateway-owned mode 0700"):
                _validate_runtime_state_directory(state, uid, uid, project, cap_store, approval_store)
            state.chmod(0o700)
            link = base / "runtime-state-link"
            link.symlink_to(state, target_is_directory=True)
            with self.assertRaisesRegex(ApprovalError, "symbolic links"):
                _validate_runtime_state_directory(link, uid, uid, project, cap_store, approval_store)
            with self.assertRaisesRegex(ApprovalError, "separate from project and operator stores"):
                _validate_runtime_state_directory(project, uid, uid, project, cap_store, approval_store)


class ApprovalSchemaContractTests(unittest.TestCase):
    def test_approval_schemas_are_valid_on_every_platform(self):
        schema_dir = Path(__import__("fvk").__file__).parent / "schemas"
        names = {
            "fvk.approval-store.v1.schema.json",
            "fvk.approval-request.v1.schema.json",
            "fvk.approval-decision.v1.schema.json",
        }
        for name in names:
            schema = json.loads((schema_dir / name).read_text(encoding="utf-8"))
            self.assertEqual(schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
            Draft202012Validator.check_schema(schema)
            self.assertFalse(schema.get("additionalProperties", True) is True)

        manifest = {
            "schema": "fvk.approval-store.v1", "schema_version": 1,
            "owner_uid": 1000, "owner_gid": 1000, "gateway_uid": 1001,
            "policy_sha256": "0" * 64, "capability_store": "/etc/fvk/capabilities",
            "capability_manifest_sha256": "1" * 64,
            "runtime_state_dir": "/var/lib/fvk/gateway-state",
            "runtime_state_dev": 2049, "runtime_state_ino": 65536, "created_at": 100,
        }
        store_validator = Draft202012Validator(json.loads((schema_dir / "fvk.approval-store.v1.schema.json").read_text()))
        self.assertTrue(store_validator.is_valid(manifest))
        self.assertFalse(store_validator.is_valid({**manifest, "extra": True}))
        self.assertFalse(store_validator.is_valid({**manifest, "gateway_uid": True}))

        now = int(__import__("time").time())
        invocation = _invocation(now + 600)
        invocation_validator = Draft202012Validator(json.loads((schema_dir / "fvk.approval-request.v1.schema.json").read_text()))
        request = {
            "schema": APPROVAL_REQUEST_SCHEMA, "schema_version": 1,
            "request_id": "a" * 32, "nonce": "b" * 64,
            "created_at": now, "expires_at": now + 120,
            "invocation_sha256": hashlib.sha256(_canonical_json(invocation)).hexdigest(),
            "invocation": invocation,
        }
        self.assertTrue(invocation_validator.is_valid(request))
        self.assertFalse(invocation_validator.is_valid({**request, "invocation": {**invocation, "arguments": {"path": {"nested": True}}}}))
        self.assertFalse(invocation_validator.is_valid({**request, "nonce": "short"}))
        self.assertFalse(invocation_validator.is_valid({**request, "invocation": {**invocation, "transport": "mcp-http"}}))
        http_invocation = {**invocation, "transport": "mcp-streamable-http"}
        http_request = {
            **request,
            "invocation": http_invocation,
            "invocation_sha256": hashlib.sha256(_canonical_json(http_invocation)).hexdigest(),
        }
        self.assertTrue(invocation_validator.is_valid(http_request))
        self.assertEqual(_validate_invocation(http_invocation)["transport"], "mcp-streamable-http")
        self.assertFalse(invocation_validator.is_valid({**request, "invocation": {**invocation, "approval_provider_id": "agent input"}}))
        self.assertTrue(invocation_validator.is_valid({**request, "invocation": {**invocation, "approval_provider_id": "test.external-provider.v1"}}))

        decision_validator = Draft202012Validator(json.loads((schema_dir / "fvk.approval-decision.v1.schema.json").read_text()))
        decision = {
            "schema": APPROVAL_DECISION_SCHEMA, "schema_version": 1,
            "request_id": "a" * 32, "request_sha256": "c" * 64,
            "invocation_sha256": request["invocation_sha256"], "nonce": "b" * 64,
            "decision": "approve", "approver_uid": 1000, "decided_at": now,
        }
        self.assertTrue(decision_validator.is_valid(decision))
        self.assertFalse(decision_validator.is_valid({**decision, "decision": "maybe"}))


class ApprovalPlatformTests(unittest.TestCase):
    def test_unsupported_platform_fails_closed(self):
        from fvk.approval import _require_posix

        with mock.patch("fvk.approval.sys.platform", "win32"):
            with self.assertRaisesRegex(ApprovalError, "only on Linux and macOS"):
                _require_posix()


if __name__ == "__main__":
    unittest.main()
