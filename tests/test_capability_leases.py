"""Adversarial coverage for operator-issued capability leases and MCP enforcement."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import secrets
import stat
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List
from unittest import mock

from jsonschema import Draft202012Validator

from fvk.capability_leases import (
    CAPABILITY_LEASE_SCHEMA,
    CapabilityLeaseContext,
    CapabilityLeaseDenied,
    CapabilityLeaseError,
    _arguments_match,
    _assert_untrusted_uid_excluded_from_operator_groups,
    _validate_constraints,
    _validate_runtime_state_dir,
    attenuate_capability_lease,
    authorize_capability_invocation,
    initialize_capability_store,
    issue_capability_lease,
    load_capability_lease_context,
    release_capability_registry_lock,
    revoke_capability_lease,
    verify_capability_lease,
)
from fvk.policy_store import install_policy_store

POLICY = '''[agent_guard]
mode = "block"
default_profile = "trusted"

[agent_guard.profiles.trusted]
agents = ["codex"]
allow_tools = ["read_file", "list_files", "delete_file", "subscriptions/listen"]
deny_tools = []
allow_resources = ["file:///workspace/docs/*"]
deny_resources = []
allow_prompts = ["review"]
deny_prompts = []
'''


def _action(
    method: str = "tools/call",
    target: str = "read_file",
    path_prefix: str = "/workspace/docs",
) -> Dict[str, Any]:
    if method == "resources/read":
        return {
            "method": method,
            "target": target,
            "constraints": {"allowed_keys": [], "required_keys": [], "properties": {}},
        }
    if method == "prompts/get":
        return {
            "method": method,
            "target": target,
            "constraints": {
                "allowed_keys": ["language"],
                "required_keys": [],
                "properties": {"language": {"op": "one_of", "values": ["en", "ru"]}},
            },
        }
    return {
        "method": method,
        "target": target,
        "constraints": {
            "allowed_keys": ["path", "recursive"],
            "required_keys": ["path"],
            "properties": {
                "path": {"op": "path_prefix", "value": path_prefix},
                "recursive": {"op": "equals", "value": False},
            },
        },
    }


def _spec(
    agent_uid: int,
    *,
    ttl: int = 600,
    max_uses: int = 20,
    rate_limit: Any = None,
    approval: str = "never",
    actions: Any = None,
    not_before_seconds: int = 0,
    server_uid: Any = None,
) -> Dict[str, Any]:
    return {
        "principal": "codex",
        "agent_uid": agent_uid,
        "server_uid": agent_uid + 1 if server_uid is None else server_uid,
        "task_id": "review-task",
        "session_id": "session-001",
        "server_id": "workspace-files",
        "ttl_seconds": ttl,
        "not_before_seconds": not_before_seconds,
        "max_uses": max_uses,
        "rate_limit": rate_limit,
        "approval": approval,
        "actions": [_action()] if actions is None else actions,
    }


@unittest.skipUnless(sys.platform.startswith("linux") or sys.platform == "darwin", "POSIX capability registry tests")
class CapabilityLeaseStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(dir=str(Path.home()))
        self.base = Path(self.temporary.name)
        self.project = self.base / "project"
        self.project.mkdir(mode=0o700)
        self.source = self.project / ".fvk.toml"
        self.source.write_text(POLICY, encoding="utf-8")
        self.policy_parent = self.base / "policy-parent"
        self.policy_parent.mkdir(mode=0o750)
        self.policy_store = self.policy_parent / "trusted-policy"
        self.policy_report = install_policy_store(self.source, self.policy_store, project_root=self.project)
        self.capability_parent = self.base / "capability-parent"
        self.capability_parent.mkdir(mode=0o2750)
        self.capability_parent.chmod(0o2750)
        self.capability_store = self.capability_parent / "capabilities"
        self.store_report = initialize_capability_store(
            self.capability_store,
            self.policy_store,
            self.policy_report["policy_sha256"],
            self.project,
        )
        self.agent_uid = os.geteuid() + 1001 if os.geteuid() != 1001 else 1002
        self.server_uid = self.agent_uid + 1
        self.base_spec = _spec(self.agent_uid)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _issue(self, spec: Any = None) -> Dict[str, Any]:
        return issue_capability_lease(self.capability_store, self.project, self.base_spec if spec is None else spec)

    def test_capability_schemas_validate_generated_records_and_reject_invalid_records(self):
        schema_root = Path(__import__("fvk").__file__).parent / "schemas"
        expected = {
            "fvk.capability-store.v1.schema.json",
            "fvk.capability-registry.v1.schema.json",
            "fvk.capability-lease.v1.schema.json",
            "fvk.capability-usage.v1.schema.json",
            "fvk.capability-clock.v1.schema.json",
        }
        validators = {}
        for name in expected:
            with self.subTest(schema=name):
                document = json.loads((schema_root / name).read_text(encoding="utf-8"))
                self.assertEqual(document["$schema"], "https://json-schema.org/draft/2020-12/schema")
                self.assertFalse(document.get("additionalProperties", True) is True)
                Draft202012Validator.check_schema(document)
                validators[name] = Draft202012Validator(document)

        lease_schema = json.loads((schema_root / "fvk.capability-lease.v1.schema.json").read_text(encoding="utf-8"))
        self.assertIn("server_uid", lease_schema["required"])
        self.assertEqual(lease_schema["properties"]["server_uid"]["minimum"], 1)

        issued = self._issue()
        lease_path = self.capability_store / "leases" / (issued["lease_id"] + ".json")
        fixtures = {
            "fvk.capability-store.v1.schema.json": json.loads(
                (self.capability_store / "manifest.json").read_text(encoding="utf-8")
            ),
            "fvk.capability-registry.v1.schema.json": json.loads(
                (self.capability_store / "registry.json").read_text(encoding="utf-8")
            ),
            "fvk.capability-lease.v1.schema.json": json.loads(lease_path.read_text(encoding="utf-8")),
            "fvk.capability-usage.v1.schema.json": {
                "schema": "fvk.capability-usage.v1",
                "lease_id": issued["lease_id"],
                "uses": 1,
                "timestamps": [],
            },
            "fvk.capability-clock.v1.schema.json": {
                "schema": "fvk.capability-clock.v1",
                "last_seen": issued["issued_at"],
            },
        }
        for name, fixture in fixtures.items():
            with self.subTest(valid_fixture=name):
                self.assertEqual(list(validators[name].iter_errors(fixture)), [])

        invalid_fixtures = {
            "fvk.capability-store.v1.schema.json": {
                **fixtures["fvk.capability-store.v1.schema.json"], "unexpected": True
            },
            "fvk.capability-registry.v1.schema.json": {
                **fixtures["fvk.capability-registry.v1.schema.json"], "unexpected": True
            },
            "fvk.capability-lease.v1.schema.json": {
                **fixtures["fvk.capability-lease.v1.schema.json"], "server_uid": 0
            },
            "fvk.capability-usage.v1.schema.json": {
                **fixtures["fvk.capability-usage.v1.schema.json"], "uses": -1
            },
            "fvk.capability-clock.v1.schema.json": {
                **fixtures["fvk.capability-clock.v1.schema.json"], "last_seen": True
            },
        }
        for name, fixture in invalid_fixtures.items():
            with self.subTest(invalid_fixture=name):
                self.assertTrue(list(validators[name].iter_errors(fixture)))

    def test_operator_store_and_root_lease_are_immutable_and_digest_indexed(self):
        issued = self._issue()
        store_stat = self.capability_store.stat()
        leases_stat = (self.capability_store / "leases").stat()
        lease_path = self.capability_store / "leases" / (issued["lease_id"] + ".json")
        registry_path = self.capability_store / "registry.json"
        lock_path = self.capability_store / ".registry.lock"
        self.assertEqual(stat.S_IMODE(store_stat.st_mode), 0o2750)
        self.assertEqual(stat.S_IMODE(leases_stat.st_mode), 0o2750)
        self.assertTrue(store_stat.st_mode & stat.S_ISGID)
        self.assertEqual(leases_stat.st_gid, store_stat.st_gid)
        self.assertEqual(stat.S_IMODE(lease_path.stat().st_mode), 0o440)
        self.assertEqual(stat.S_IMODE(lock_path.stat().st_mode), 0o640)
        self.assertEqual(lock_path.stat().st_uid, store_stat.st_uid)
        self.assertEqual(lock_path.stat().st_gid, store_stat.st_gid)
        self.assertEqual(lease_path.stat().st_uid, store_stat.st_uid)
        self.assertEqual(lease_path.stat().st_gid, store_stat.st_gid)
        registry = json.loads(registry_path.read_text(encoding="utf-8"))
        raw = lease_path.read_bytes()
        import hashlib
        self.assertEqual(registry["lease_digests"][issued["lease_id"]], hashlib.sha256(raw).hexdigest())
        self.assertEqual(issued["schema"], CAPABILITY_LEASE_SCHEMA)
        self.assertEqual(issued["agent_uid"], self.agent_uid)

    def test_root_lease_cannot_bind_agent_or_server_to_operator_uid(self):
        operator_uid = self.store_report["owner_uid"]
        if operator_uid == 0:
            with self.assertRaisesRegex(CapabilityLeaseError, "positive non-root OS UID"):
                self._issue(_spec(operator_uid, server_uid=self.server_uid))
            with self.assertRaisesRegex(CapabilityLeaseError, "positive non-root OS UID"):
                self._issue(_spec(self.agent_uid, server_uid=operator_uid))
        else:
            with self.assertRaisesRegex(CapabilityLeaseError, "differ from the operator"):
                self._issue(_spec(operator_uid, server_uid=self.server_uid))
            with self.assertRaisesRegex(CapabilityLeaseError, "differ from the operator"):
                self._issue(_spec(self.agent_uid, server_uid=operator_uid))
        with self.assertRaisesRegex(CapabilityLeaseError, "separate OS accounts"):
            self._issue(_spec(self.agent_uid, server_uid=self.agent_uid))

    def test_only_the_operator_owner_can_issue_attenuate_or_revoke(self):
        with mock.patch("fvk.capability_leases.os.geteuid", return_value=self.store_report["owner_uid"] + 1000):
            with self.assertRaisesRegex(CapabilityLeaseError, "only the operator store owner"):
                self._issue()

    def test_lease_is_bound_to_principal_uid_task_session_server_and_policy(self):
        issued = self._issue()
        report = verify_capability_lease(
            self.capability_store,
            self.project,
            issued["lease_id"],
            self.policy_report["policy_sha256"],
            principal="codex",
            task_id="review-task",
            session_id="session-001",
            server_id="workspace-files",
            agent_uid=self.agent_uid,
            server_uid=self.server_uid,
        )
        self.assertTrue(report["valid"])
        for binding, wrong in (
            ("principal", "other-agent"),
            ("task_id", "other-task"),
            ("session_id", "other-session"),
            ("server_id", "other-server"),
            ("agent_uid", self.agent_uid + 2),
            ("server_uid", self.server_uid + 1),
        ):
            with self.subTest(binding=binding):
                kwargs = {
                    "principal": "codex",
                    "task_id": "review-task",
                    "session_id": "session-001",
                    "server_id": "workspace-files",
                    "agent_uid": self.agent_uid,
                }
                kwargs[binding] = wrong
                with self.assertRaises(CapabilityLeaseDenied):
                    verify_capability_lease(
                        self.capability_store,
                        self.project,
                        issued["lease_id"],
                        self.policy_report["policy_sha256"],
                        **kwargs,
                    )

    def test_policy_digest_mismatch_and_tampered_lease_are_rejected(self):
        issued = self._issue()
        wrong_digest = "0" * 64 if self.policy_report["policy_sha256"] != "0" * 64 else "1" * 64
        with self.assertRaisesRegex(CapabilityLeaseError, "different trusted policy digest|does not match the active trusted policy"):
            verify_capability_lease(self.capability_store, self.project, issued["lease_id"], wrong_digest)

        lease_path = self.capability_store / "leases" / (issued["lease_id"] + ".json")
        lease_path.chmod(0o640)
        document = json.loads(lease_path.read_text(encoding="utf-8"))
        document["max_uses"] = 99999
        lease_path.write_text(json.dumps(document), encoding="utf-8")
        lease_path.chmod(0o440)
        with self.assertRaisesRegex(CapabilityLeaseError, "does not match the operator registry digest"):
            verify_capability_lease(self.capability_store, self.project, issued["lease_id"], self.policy_report["policy_sha256"])

    def test_expiry_and_not_before_are_enforced_without_clock_leeway(self):
        issued = self._issue(_spec(self.agent_uid, ttl=90, not_before_seconds=30))
        with self.assertRaises(CapabilityLeaseDenied):
            verify_capability_lease(
                self.capability_store, self.project, issued["lease_id"], self.policy_report["policy_sha256"], now=issued["issued_at"]
            )
        self.assertTrue(
            verify_capability_lease(
                self.capability_store, self.project, issued["lease_id"], self.policy_report["policy_sha256"], now=issued["not_before"]
            )["valid"]
        )
        with self.assertRaises(CapabilityLeaseDenied):
            verify_capability_lease(
                self.capability_store, self.project, issued["lease_id"], self.policy_report["policy_sha256"], now=issued["expires_at"]
            )

    def test_argument_constraint_grammar_is_bounded_and_type_aware(self):
        action = _action()
        constraints = _validate_constraints(action["constraints"])
        self.assertTrue(_arguments_match({"path": "/workspace/docs/a.md", "recursive": False}, constraints))
        self.assertFalse(_arguments_match({"path": "/workspace/docs/a.md", "recursive": True}, constraints))
        self.assertFalse(_arguments_match({"path": "/workspace/docs/a.md", "extra": 1}, constraints))
        self.assertFalse(_arguments_match({"path": "/workspace/docs/../secrets.txt"}, constraints))
        self.assertFalse(_arguments_match({"path": "/workspace/docsmith/secrets.txt"}, constraints))
        self.assertFalse(_arguments_match({"path": "/workspace/docs/secret\nfile"}, constraints))
        self.assertFalse(_arguments_match({"path": "/workspace/docs/secret\x00file"}, constraints))
        unconstrained_scalar = _validate_constraints({
            "allowed_keys": ["payload"], "required_keys": ["payload"], "properties": {}
        })
        self.assertTrue(_arguments_match({"payload": "bounded scalar"}, unconstrained_scalar))
        self.assertFalse(_arguments_match({"payload": {"nested": "object"}}, unconstrained_scalar))
        self.assertFalse(_arguments_match({"payload": ["nested", "array"]}, unconstrained_scalar))
        self.assertFalse(_arguments_match({"payload": float("nan")}, unconstrained_scalar))
        self.assertFalse(_arguments_match({"payload": "x" * 1025}, unconstrained_scalar))
        self.assertFalse(_arguments_match({"payload": 2 ** 63}, unconstrained_scalar))
        with self.assertRaisesRegex(CapabilityLeaseError, "between 0 and 1024"):
            _validate_constraints({
                "allowed_keys": ["payload"], "required_keys": ["payload"],
                "properties": {"payload": {"op": "max_length", "max": 1025}},
            })
        with self.assertRaisesRegex(CapabilityLeaseError, "unsupported argument constraint"):
            _validate_constraints({
                "allowed_keys": ["path"], "required_keys": ["path"],
                "properties": {"path": {"op": "regex", "pattern": ".*"}},
            })
        with self.assertRaisesRegex(CapabilityLeaseError, "backslashes"):
            _validate_constraints({
                "allowed_keys": ["path"], "required_keys": ["path"],
                "properties": {"path": {"op": "path_prefix", "value": "C:\\workspace"}},
            })
        with self.assertRaisesRegex(CapabilityLeaseError, "control characters"):
            _validate_constraints({
                "allowed_keys": ["path"], "required_keys": ["path"],
                "properties": {"path": {"op": "path_prefix", "value": "/workspace/docs\n"}},
            })

    def test_malformed_action_approval_and_nonfinite_range_types_fail_closed(self):
        malformed_specs = [
            _spec(self.agent_uid, actions=[{"method": ["tools/call"], "target": "read_file", "constraints": _action()["constraints"]}]),
            dict(_spec(self.agent_uid), approval=[]),
            _spec(self.agent_uid, actions=[{
                "method": "tools/call", "target": "read_file",
                "constraints": {"allowed_keys": ["limit"], "required_keys": ["limit"],
                                 "properties": {"limit": {"op": "number_range", "min": 10 ** 1000}}},
            }]),
        ]
        for spec in malformed_specs:
            with self.subTest(spec=spec):
                with self.assertRaises(CapabilityLeaseError):
                    issue_capability_lease(self.capability_store, self.project, spec)

    def test_empty_and_unknown_argument_keys_are_denied(self):
        constraints = _validate_constraints({"allowed_keys": [], "required_keys": [], "properties": {}})
        self.assertTrue(_arguments_match({}, constraints))
        self.assertFalse(_arguments_match({"anything": 1}, constraints))

    def test_rate_budget_and_use_budget_are_both_enforced(self):
        issued = self._issue(_spec(self.agent_uid, max_uses=4, rate_limit={"max_calls": 2, "window_seconds": 60}))
        context, chain = self._budget_context(issued, max_uses=4, rate={"max_calls": 2, "window_seconds": 60})
        with self._authorization_mocks(context, chain):
            timestamp = issued["issued_at"] + 1
            self.assertTrue(authorize_capability_invocation(context, "tools/call", "read_file", {"path": "/workspace/docs/a"}, now=timestamp)["allowed"])
            self.assertTrue(authorize_capability_invocation(context, "tools/call", "read_file", {"path": "/workspace/docs/b"}, now=timestamp + 1)["allowed"])
            with self.assertRaisesRegex(CapabilityLeaseDenied, "rate limit"):
                authorize_capability_invocation(context, "tools/call", "read_file", {"path": "/workspace/docs/c"}, now=timestamp + 2)
            self.assertTrue(authorize_capability_invocation(context, "tools/call", "read_file", {"path": "/workspace/docs/d"}, now=timestamp + 61)["allowed"])
            self.assertTrue(authorize_capability_invocation(context, "tools/call", "read_file", {"path": "/workspace/docs/e"}, now=timestamp + 121)["allowed"])
            with self.assertRaisesRegex(CapabilityLeaseDenied, "maximum-use budget"):
                authorize_capability_invocation(context, "tools/call", "read_file", {"path": "/workspace/docs/f"}, now=timestamp + 122)

    def test_invalid_arguments_do_not_consume_a_use_budget(self):
        issued = self._issue(_spec(self.agent_uid, max_uses=1))
        context, chain = self._budget_context(issued, max_uses=1)
        with self._authorization_mocks(context, chain):
            with self.assertRaises(CapabilityLeaseDenied):
                authorize_capability_invocation(context, "tools/call", "read_file", {"path": "/workspace/private.txt"}, now=issued["issued_at"] + 1)
            self.assertTrue(authorize_capability_invocation(context, "tools/call", "read_file", {"path": "/workspace/docs/a"}, now=issued["issued_at"] + 2)["allowed"])

    def test_wall_clock_rollback_fails_closed_after_first_use(self):
        issued = self._issue(_spec(self.agent_uid, max_uses=10))
        context, chain = self._budget_context(issued, max_uses=10)
        with self._authorization_mocks(context, chain):
            timestamp = issued["issued_at"] + 10
            authorize_capability_invocation(context, "tools/call", "read_file", {"path": "/workspace/docs/a"}, now=timestamp)
            with self.assertRaisesRegex(CapabilityLeaseDenied, "clock moved backwards"):
                authorize_capability_invocation(context, "tools/call", "read_file", {"path": "/workspace/docs/b"}, now=timestamp - 1)

    def test_concurrent_calls_cannot_overspend_a_use_budget(self):
        issued = self._issue(_spec(self.agent_uid, max_uses=5))
        context, chain = self._budget_context(issued, max_uses=5)
        result_lock = threading.Lock()
        outcomes: List[bool] = []

        def invoke(index: int) -> None:
            try:
                authorize_capability_invocation(
                    context, "tools/call", "read_file", {"path": "/workspace/docs/file"},
                    now=issued["issued_at"] + 1,
                )
                outcome = True
            except CapabilityLeaseDenied:
                outcome = False
            with result_lock:
                outcomes.append(outcome)

        with self._authorization_mocks(context, chain):
            with ThreadPoolExecutor(max_workers=12) as executor:
                list(executor.map(invoke, range(12)))
        self.assertEqual(outcomes.count(True), 5)
        self.assertEqual(outcomes.count(False), 7)

    def test_parent_lease_can_be_attenuated_but_child_cannot_broaden(self):
        parent_spec = _spec(
            self.agent_uid,
            ttl=500,
            max_uses=100,
            rate_limit={"max_calls": 20, "window_seconds": 60},
        )
        parent = self._issue(parent_spec)
        child_spec = _spec(
            self.agent_uid,
            ttl=300,
            max_uses=10,
            rate_limit={"max_calls": 5, "window_seconds": 60},
            actions=[_action(path_prefix="/workspace/docs/public")],
        )
        child = attenuate_capability_lease(self.capability_store, self.project, parent["lease_id"], child_spec)
        report = verify_capability_lease(
            self.capability_store, self.project, child["lease_id"], self.policy_report["policy_sha256"]
        )
        self.assertEqual(report["parent_chain"], [parent["lease_id"], child["lease_id"]])
        self.assertEqual(report["max_uses"], 10)

        broader = _spec(
            self.agent_uid,
            ttl=300,
            max_uses=10,
            rate_limit={"max_calls": 5, "window_seconds": 60},
            actions=[_action(path_prefix="/workspace")],
        )
        with self.assertRaisesRegex(CapabilityLeaseError, "broaden"):
            attenuate_capability_lease(self.capability_store, self.project, parent["lease_id"], broader)

    def test_attenuation_rejects_longer_lifetime_more_budget_and_new_actions(self):
        parent = self._issue(_spec(self.agent_uid, ttl=300, max_uses=5, rate_limit={"max_calls": 2, "window_seconds": 30}))
        candidates = [
            _spec(self.agent_uid, ttl=500, max_uses=2, rate_limit={"max_calls": 1, "window_seconds": 30}),
            _spec(self.agent_uid, ttl=200, max_uses=6, rate_limit={"max_calls": 1, "window_seconds": 30}),
            _spec(self.agent_uid, ttl=200, max_uses=2, rate_limit={"max_calls": 1, "window_seconds": 10}),
            _spec(self.agent_uid, ttl=200, max_uses=2, actions=[_action(target="delete_file")]),
        ]
        for spec in candidates:
            with self.subTest(spec=spec):
                with self.assertRaises(CapabilityLeaseError):
                    attenuate_capability_lease(self.capability_store, self.project, parent["lease_id"], spec)

    def test_approval_requirement_cannot_be_removed_and_runtime_fails_closed(self):
        parent = self._issue(_spec(self.agent_uid, approval="required"))
        child = _spec(self.agent_uid, approval="never")
        with self.assertRaisesRegex(CapabilityLeaseError, "broaden"):
            attenuate_capability_lease(self.capability_store, self.project, parent["lease_id"], child)
        required = self._issue(_spec(self.agent_uid, approval="required"))
        context, chain = self._budget_context(required, max_uses=20, approval="required")
        with self._authorization_mocks(context, chain):
            with self.assertRaisesRegex(CapabilityLeaseDenied, "requires an operator approval store or an independent provider"):
                authorize_capability_invocation(context, "tools/call", "read_file", {"path": "/workspace/docs/a"})

    def test_operator_revocation_wins_while_human_approval_is_pending(self):
        from dataclasses import replace

        from fvk.approval import ApprovalGrant
        from fvk.capability_leases import _invocation_digest

        issued = self._issue(_spec(self.agent_uid, approval="required", max_uses=4))
        context, chain = self._budget_context(issued, max_uses=4, approval="required")
        actual_uid = os.geteuid()
        context = replace(context, gateway_uid=1003 if actual_uid == 0 else actual_uid)
        manifest = {"owner_uid": context.owner_uid, "owner_gid": context.owner_gid}
        registry = {"lease_digests": {context.lease_id: "a" * 64}}
        loader_calls = {"count": 0}

        def load_chain(*_args, **_kwargs):
            loader_calls["count"] += 1
            if loader_calls["count"] == 1:
                return manifest, chain, registry, Path("/unused")
            persisted = json.loads((self.capability_store / "registry.json").read_text(encoding="utf-8"))
            if context.lease_id in persisted["revoked"]:
                raise CapabilityLeaseDenied("capability lease or an ancestor has been revoked")
            return manifest, chain, registry, Path("/unused")

        revoke_finished = threading.Event()
        revoke_errors: List[BaseException] = []

        test_case = self

        class RevokingApprovalProvider:
            provider_id = "test.revoking-provider.v1"
            def request_approval(self, invocation):
                def revoke() -> None:
                    try:
                        with mock.patch(
                            "fvk.capability_leases.os.geteuid",
                            return_value=test_case.store_report["owner_uid"],
                        ):
                            revoke_capability_lease(
                                test_case.capability_store, test_case.project, issued["lease_id"]
                            )
                    except BaseException as exc:  # surfaced in the main thread below
                        revoke_errors.append(exc)
                    finally:
                        revoke_finished.set()

                worker = threading.Thread(target=revoke, name="revoke-during-approval", daemon=True)
                worker.start()
                if not revoke_finished.wait(timeout=2):
                    raise AssertionError("human approval wait retained the capability registry shared lock")
                worker.join(timeout=1)
                if revoke_errors:
                    raise revoke_errors[0]
                return ApprovalGrant(
                    request_id="b" * 32,
                    request_sha256="c" * 64,
                    invocation_sha256=_invocation_digest(invocation),
                    nonce="d" * 64,
                    approver_uid=context.owner_uid,
                    decided_at=issued["issued_at"] + 1,
                    expires_at=issued["expires_at"],
                )

        provider = RevokingApprovalProvider()
        # The provider revokes while no shared lock is held. The subsequent
        # locked revalidation observes the persisted revocation and rejects it.
        with mock.patch("fvk.capability_leases.os.geteuid", return_value=context.gateway_uid):
            with mock.patch("fvk.capability_leases._load_chain_by_id", side_effect=load_chain):
                with mock.patch(
                    "fvk.capability_leases.verify_policy_store",
                    return_value={"owner_uid": context.owner_uid, "owner_gid": context.owner_gid},
                ):
                    with mock.patch("fvk.capability_leases._assert_untrusted_uid_excluded_from_operator_groups"):
                        with mock.patch("fvk.capability_leases._check_protected_parent_chain"):
                            with mock.patch("fvk.capability_leases._reserve_uses") as reserve:
                                with mock.patch("fvk.capability_leases.time.time", return_value=issued["issued_at"] + 1):
                                    with self.assertRaisesRegex(CapabilityLeaseDenied, "revoked"):
                                        authorize_capability_invocation(
                                            context, "tools/call", "read_file",
                                            {"path": "/workspace/docs/a"},
                                            approval_provider=provider,
                                        )
        self.assertEqual(loader_calls["count"], 2)
        reserve.assert_not_called()
        self.assertTrue(revoke_finished.is_set())
        state_path = context.state_dir / (issued["lease_id"] + ".json")
        self.assertFalse(state_path.exists(), "a revoked pending invocation must not consume use budget")

    def test_revoking_parent_invalidates_every_descendant(self):
        parent = self._issue(_spec(self.agent_uid, ttl=500, max_uses=10))
        child = attenuate_capability_lease(
            self.capability_store,
            self.project,
            parent["lease_id"],
            _spec(self.agent_uid, ttl=300, max_uses=5),
        )
        revoke_capability_lease(self.capability_store, self.project, parent["lease_id"])
        with self.assertRaisesRegex(CapabilityLeaseDenied, "revoked"):
            verify_capability_lease(self.capability_store, self.project, child["lease_id"], self.policy_report["policy_sha256"])

    def test_missing_or_untrusted_registry_coordination_lock_fails_closed(self):
        lock_path = self.capability_store / ".registry.lock"
        lock_path.chmod(0o600)
        with self.assertRaisesRegex(CapabilityLeaseError, "coordination lock"):
            verify_capability_lease(
                self.capability_store, self.project, "0" * 32, self.policy_report["policy_sha256"]
            )
        lock_path.chmod(0o640)
        lock_path.unlink()
        with self.assertRaisesRegex(CapabilityLeaseError, "coordination lock is missing or unsafe"):
            issue_capability_lease(self.capability_store, self.project, self.base_spec)

    def test_approval_grant_is_bound_to_exact_invocation_and_reserved_only_after_approval(self):
        from fvk.approval import ApprovalGrant
        from fvk.capability_leases import _invocation_digest

        issued = self._issue(_spec(self.agent_uid, approval="required", max_uses=3))
        context, chain = self._budget_context(issued, max_uses=3, approval="required")
        now = issued["issued_at"] + 2
        grants = []

        class ApprovalProvider:
            provider_id = "test.approval-provider.v1"
            def request_approval(self, invocation):
                grant = ApprovalGrant(
                    request_id="b" * 32,
                    request_sha256="c" * 64,
                    invocation_sha256=_invocation_digest(invocation),
                    nonce="d" * 64,
                    approver_uid=context.owner_uid,
                    decided_at=now - 1,
                    expires_at=issued["expires_at"],
                )
                grants.append(grant)
                return grant

        with self._authorization_mocks(context, chain):
            report = authorize_capability_invocation(
                context, "tools/call", "read_file", {"path": "/workspace/docs/approved.md"},
                now=now, approval_provider=ApprovalProvider(),
            )
        self.assertTrue(report["allowed"])
        self.assertTrue(report["approval_required"])
        self.assertEqual(len(grants), 1)
        state = json.loads((context.state_dir / (issued["lease_id"] + ".json")).read_text(encoding="utf-8"))
        self.assertEqual(state["uses"], 1)

    def test_streamable_http_transport_is_bound_to_the_operator_approval_digest(self):
        from fvk.approval import ApprovalGrant
        from fvk.capability_leases import _invocation_digest

        issued = self._issue(_spec(self.agent_uid, approval="required", max_uses=2))
        context, chain = self._budget_context(issued, max_uses=2, approval="required")
        now = issued["issued_at"] + 2
        captured = []

        class HTTPApprovalProvider:
            provider_id = "test.http-approval-provider.v1"

            def request_approval(self, invocation):
                captured.append(dict(invocation))
                return ApprovalGrant(
                    request_id="9" * 32,
                    request_sha256="8" * 64,
                    invocation_sha256=_invocation_digest(invocation),
                    nonce="7" * 64,
                    approver_uid=context.owner_uid,
                    decided_at=now - 1,
                    expires_at=issued["expires_at"],
                )

        with self._authorization_mocks(context, chain):
            report = authorize_capability_invocation(
                context,
                "tools/call",
                "read_file",
                {"path": "/workspace/docs/http-approved.md"},
                now=now,
                approval_provider=HTTPApprovalProvider(),
                request_context={"name": "read_file", "arguments": {"path": "/workspace/docs/http-approved.md"}},
                transport="mcp-streamable-http",
            )
        self.assertTrue(report["allowed"])
        self.assertTrue(report["approval_required"])
        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0]["transport"], "mcp-streamable-http")
        self.assertEqual(captured[0]["approval_provider_id"], "test.http-approval-provider.v1")
        self.assertEqual(report["approver_uid"], context.owner_uid)
        state = json.loads((context.state_dir / (issued["lease_id"] + ".json")).read_text(encoding="utf-8"))
        self.assertEqual(state["uses"], 1)

    def test_pre_reservation_guard_runs_after_approval_but_before_use_budget(self):
        from fvk.approval import ApprovalGrant
        from fvk.capability_leases import _invocation_digest

        issued = self._issue(_spec(self.agent_uid, approval="required", max_uses=2))
        context, _chain = self._budget_context(issued, max_uses=2, approval="required")
        now = issued["issued_at"] + 2
        sequence = []

        class ApprovalProvider:
            provider_id = "test.pre-reservation-provider.v1"

            def request_approval(self, invocation):
                sequence.append("operator-approved")
                return ApprovalGrant(
                    request_id="6" * 32,
                    request_sha256="5" * 64,
                    invocation_sha256=_invocation_digest(invocation),
                    nonce="4" * 64,
                    approver_uid=context.owner_uid,
                    decided_at=now - 1,
                    expires_at=issued["expires_at"],
                )

        def fail_descriptor_guard():
            sequence.append("descriptor-revalidated")
            raise CapabilityLeaseDenied("pinned descriptor changed during operator approval")

        state_path = context.state_dir / (issued["lease_id"] + ".json")
        with self._authorization_mocks(context, _chain):
            with self.assertRaisesRegex(CapabilityLeaseDenied, "descriptor changed"):
                authorize_capability_invocation(
                    context,
                    "tools/call",
                    "read_file",
                    {"path": "/workspace/docs/guarded.md"},
                    now=now,
                    approval_provider=ApprovalProvider(),
                    request_context={"name": "read_file", "arguments": {"path": "/workspace/docs/guarded.md"}},
                    transport="mcp-streamable-http",
                    pre_reservation_check=fail_descriptor_guard,
                )
        self.assertEqual(sequence, ["operator-approved", "descriptor-revalidated"])
        self.assertFalse(state_path.exists(), "descriptor failure must happen before any capability use budget is reserved")

    def test_approval_challenge_expiry_after_provider_return_fails_before_budget(self):
        from fvk.approval import ApprovalGrant
        from fvk.capability_leases import _invocation_digest

        issued = self._issue(_spec(self.agent_uid, approval="required", max_uses=3))
        context, chain = self._budget_context(issued, max_uses=3, approval="required")
        now = issued["issued_at"] + 2

        class ExpiredAfterWaitProvider:
            provider_id = "test.expired-provider.v1"
            def request_approval(self, invocation):
                return ApprovalGrant(
                    request_id="e" * 32,
                    request_sha256="f" * 64,
                    invocation_sha256=_invocation_digest(invocation),
                    nonce="a" * 64,
                    approver_uid=context.owner_uid,
                    decided_at=now - 1,
                    expires_at=now,
                )

        with self._authorization_mocks(context, chain):
            with self.assertRaisesRegex(CapabilityLeaseDenied, "does not match this live invocation"):
                authorize_capability_invocation(
                    context, "tools/call", "read_file", {"path": "/workspace/docs/expired.md"},
                    now=now, approval_provider=ExpiredAfterWaitProvider(),
                )
        self.assertFalse(any(context.state_dir.glob(".approval-*.json")))
        self.assertFalse((context.state_dir / (issued["lease_id"] + ".json")).exists())

    def test_approval_grant_is_atomically_one_time_even_when_provider_replays_it(self):
        from fvk.approval import ApprovalGrant
        from fvk.capability_leases import _invocation_digest

        issued = self._issue(_spec(self.agent_uid, approval="required", max_uses=3))
        context, chain = self._budget_context(issued, max_uses=3, approval="required")
        now = issued["issued_at"] + 2

        class ReplayingApprovalProvider:
            provider_id = "test.replaying-provider.v1"
            def __init__(self):
                self.grant = None

            def request_approval(self, invocation):
                if self.grant is None:
                    self.grant = ApprovalGrant(
                        request_id="e" * 32,
                        request_sha256="f" * 64,
                        invocation_sha256=_invocation_digest(invocation),
                        nonce="a" * 64,
                        approver_uid=context.owner_uid,
                        decided_at=now - 1,
                        expires_at=issued["expires_at"],
                    )
                return self.grant

        provider = ReplayingApprovalProvider()
        with self._authorization_mocks(context, chain):
            first = authorize_capability_invocation(
                context, "tools/call", "read_file", {"path": "/workspace/docs/one-time.md"},
                now=now, approval_provider=provider,
            )
            self.assertTrue(first["allowed"])
            with self.assertRaisesRegex(CapabilityLeaseDenied, "already been consumed"):
                authorize_capability_invocation(
                    context, "tools/call", "read_file", {"path": "/workspace/docs/one-time.md"},
                    now=now, approval_provider=provider,
                )
        state = json.loads((context.state_dir / (issued["lease_id"] + ".json")).read_text(encoding="utf-8"))
        self.assertEqual(state["uses"], 1)
        markers = list(context.state_dir.glob(".approval-*.json"))
        self.assertEqual(len(markers), 1)
        marker = json.loads(markers[0].read_text(encoding="utf-8"))
        self.assertEqual(marker["request_id"], provider.grant.request_id)

    def test_agent_mrtr_input_responses_never_count_as_operator_approval(self):
        issued = self._issue(_spec(self.agent_uid, approval="required", max_uses=3))
        context, chain = self._budget_context(issued, max_uses=3, approval="required")
        request_context = {
            "name": "read_file",
            "arguments": {"path": "/workspace/docs/input.md"},
            "inputResponses": {"operator-approved": True, "response": {"approve": True}},
            "requestState": "opaque-server-owned-state",
        }
        with self._authorization_mocks(context, chain):
            with self.assertRaisesRegex(CapabilityLeaseDenied, "requires an operator approval store or an independent provider"):
                authorize_capability_invocation(
                    context, "tools/call", "read_file", request_context["arguments"],
                    request_context=request_context,
                )
        self.assertFalse((context.state_dir / (issued["lease_id"] + ".json")).exists())
        self.assertFalse(any(context.state_dir.glob(".approval-*.json")))

    def test_approval_digest_binds_mrtr_context_and_operator_gateway_identities(self):
        from fvk.approval import ApprovalGrant
        from fvk.capability_leases import _invocation_digest

        issued = self._issue(_spec(self.agent_uid, approval="required", max_uses=5))
        context, chain = self._budget_context(issued, max_uses=5, approval="required")
        now = issued["issued_at"] + 2
        captured = []

        class ContextBindingProvider:
            provider_id = "test.context-provider.v1"
            def request_approval(self, invocation):
                captured.append(dict(invocation))
                return ApprovalGrant(
                    request_id=secrets.token_hex(16),
                    request_sha256="f" * 64,
                    invocation_sha256=_invocation_digest(invocation),
                    nonce=secrets.token_hex(32),
                    approver_uid=context.owner_uid,
                    decided_at=now - 1,
                    expires_at=issued["expires_at"],
                )

        provider = ContextBindingProvider()
        base = {
            "name": "read_file",
            "arguments": {"path": "/workspace/docs/context.md"},
            "requestState": "opaque-state-one",
            "inputResponses": {"elicitation": "answer-one"},
            "_meta": {"progress" + "T" + "oken": "progress-A", "version": "2026-07-28"},
        }
        changed = {
            **base,
            "requestState": "opaque-state-two",
            "inputResponses": {"elicitation": "answer-two"},
            "_meta": {"progress" + "T" + "oken": "progress-B", "version": "2026-07-28"},
        }
        with self._authorization_mocks(context, chain):
            authorize_capability_invocation(
                context, "tools/call", "read_file", base["arguments"], now=now,
                approval_provider=provider, request_context=base,
            )
            authorize_capability_invocation(
                context, "tools/call", "read_file", changed["arguments"], now=now,
                approval_provider=provider, request_context=changed,
            )
        self.assertEqual(len(captured), 2)
        self.assertEqual(captured[0]["operator_uid"], context.owner_uid)
        self.assertEqual(captured[0]["gateway_uid"], context.gateway_uid)
        self.assertEqual(captured[0]["transport"], "mcp-stdio")
        self.assertEqual(captured[0]["approval_provider_id"], "test.context-provider.v1")
        self.assertEqual(captured[0]["agent_uid"], context.agent_uid)
        self.assertEqual(captured[0]["server_uid"], context.server_uid)
        self.assertNotEqual(captured[0]["mcp_context_sha256"], captured[1]["mcp_context_sha256"])
        self.assertEqual(captured[0]["mcp_context_keys"], captured[1]["mcp_context_keys"])
        self.assertEqual(len(set(captured[0][key] for key in ("operator_uid", "gateway_uid", "agent_uid", "server_uid"))), 4)
        changed_provider = dict(captured[0])
        changed_provider["approval_provider_id"] = "test.alternate-provider.v1"
        self.assertNotEqual(_invocation_digest(captured[0]), _invocation_digest(changed_provider))

    def test_provider_without_a_stable_identity_fails_closed_before_wait_or_budget(self):
        issued = self._issue(_spec(self.agent_uid, approval="required", max_uses=1))
        context, chain = self._budget_context(issued, max_uses=1, approval="required")

        class UnidentifiedProvider:
            def request_approval(self, invocation):
                raise AssertionError("provider must not be called without a stable identity")

        with self._authorization_mocks(context, chain):
            with self.assertRaisesRegex(CapabilityLeaseDenied, "stable provider_id"):
                authorize_capability_invocation(
                    context, "tools/call", "read_file", {"path": "/workspace/docs/no-provider.md"},
                    approval_provider=UnidentifiedProvider(),
                )
        self.assertFalse(any(context.state_dir.glob(".approval-*.json")))
        self.assertFalse((context.state_dir / (issued["lease_id"] + ".json")).exists())

    def test_stale_approval_grant_cannot_authorize_changed_arguments_or_consume_budget(self):
        from fvk.approval import ApprovalGrant
        from fvk.capability_leases import _invocation_digest

        issued = self._issue(_spec(self.agent_uid, approval="required", max_uses=3))
        context, chain = self._budget_context(issued, max_uses=3, approval="required")
        now = issued["issued_at"] + 2

        class StaleApprovalProvider:
            provider_id = "test.stale-provider.v1"
            def request_approval(self, invocation):
                original = dict(invocation)
                original["arguments"] = {"path": "/workspace/docs/not-the-current-file.md", "recursive": False}
                return ApprovalGrant(
                    request_id="b" * 32,
                    request_sha256="c" * 64,
                    invocation_sha256=_invocation_digest(original),
                    nonce="d" * 64,
                    approver_uid=context.owner_uid,
                    decided_at=now - 1,
                    expires_at=issued["expires_at"],
                )

        with self._authorization_mocks(context, chain):
            with self.assertRaisesRegex(CapabilityLeaseDenied, "does not match this live invocation"):
                authorize_capability_invocation(
                    context, "tools/call", "read_file", {"path": "/workspace/docs/current.md"},
                    now=now, approval_provider=StaleApprovalProvider(),
                )
        state_path = context.state_dir / (issued["lease_id"] + ".json")
        self.assertFalse(state_path.exists(), "a mismatched approval must not consume the lease budget")

    def test_operator_revocation_waits_until_an_admitted_invocation_is_forwarded(self):
        issued = self._issue()
        from fvk.capability_leases import _shared_registry_lock
        shared_fd = _shared_registry_lock(self.capability_store)
        started = threading.Event()
        completed = threading.Event()
        results: List[Dict[str, Any]] = []

        def revoke() -> None:
            started.set()
            results.append(revoke_capability_lease(self.capability_store, self.project, issued["lease_id"]))
            completed.set()

        worker = threading.Thread(target=revoke, name="capability-revocation-test", daemon=True)
        worker.start()
        self.assertTrue(started.wait(timeout=2))
        self.assertFalse(completed.wait(timeout=0.1), "operator revoke bypassed a held gateway shared lock")
        release_capability_registry_lock(shared_fd)
        self.assertTrue(completed.wait(timeout=3), "operator revoke did not continue after gateway released the forwarding lock")
        worker.join(timeout=1)
        self.assertEqual(len(results), 1)
        with self.assertRaises(CapabilityLeaseDenied):
            verify_capability_lease(
                self.capability_store, self.project, issued["lease_id"], self.policy_report["policy_sha256"]
            )

    def test_revocation_is_idempotent_and_unknown_ids_are_rejected(self):
        issued = self._issue()
        self.assertTrue(revoke_capability_lease(self.capability_store, self.project, issued["lease_id"])["revoked"])
        self.assertTrue(revoke_capability_lease(self.capability_store, self.project, issued["lease_id"])["revoked"])
        with self.assertRaises(CapabilityLeaseError):
            revoke_capability_lease(self.capability_store, self.project, "0" * 32)

    def test_runtime_state_directory_must_be_private_and_separate(self):
        state = self.base / "runtime-state"
        state.mkdir(mode=0o700)
        self.assertEqual(
            Path(_validate_runtime_state_dir(state, self.project, self.capability_store, self.policy_store, self.agent_uid, self.server_uid, self.store_report["owner_uid"])),
            state.resolve(),
        )
        state.chmod(0o750)
        with self.assertRaisesRegex(CapabilityLeaseError, "mode-0700"):
            _validate_runtime_state_dir(state, self.project, self.capability_store, self.policy_store, self.agent_uid, self.server_uid, self.store_report["owner_uid"])
        state.chmod(0o700)
        inside_project = self.project / "state"
        inside_project.mkdir(mode=0o700)
        with self.assertRaisesRegex(CapabilityLeaseError, "separate"):
            _validate_runtime_state_dir(inside_project, self.project, self.capability_store, self.policy_store, self.agent_uid, self.server_uid, self.store_report["owner_uid"])

        agent_parent = self.base / "agent-owned-parent"
        agent_parent.mkdir(mode=0o755)
        os.chown(agent_parent, self.agent_uid, os.getegid())
        isolated_state = agent_parent / "state"
        isolated_state.mkdir(mode=0o700)
        os.chown(isolated_state, os.geteuid(), os.getegid())
        with self.assertRaisesRegex(CapabilityLeaseError, "agent-facing runtime identity"):
            _validate_runtime_state_dir(isolated_state, self.project, self.capability_store, self.policy_store, self.agent_uid, self.server_uid, self.store_report["owner_uid"])

    def test_agent_must_not_be_a_member_of_operator_store_groups(self):
        from types import SimpleNamespace

        with mock.patch("fvk.capability_leases.pwd.getpwuid", return_value=SimpleNamespace(pw_name="agent", pw_gid=1000)):
            with mock.patch("fvk.capability_leases.os.getgrouplist", return_value=[1000, 2000]):
                with self.assertRaisesRegex(CapabilityLeaseError, "member of an operator"):
                    _assert_untrusted_uid_excluded_from_operator_groups(self.agent_uid, (2000,), "agent")
            with mock.patch("fvk.capability_leases.os.getgrouplist", return_value=[1000, 3000]):
                _assert_untrusted_uid_excluded_from_operator_groups(self.agent_uid, (2000,), "agent")

    def test_missing_local_agent_account_fails_closed(self):
        with mock.patch("fvk.capability_leases.pwd.getpwuid", side_effect=KeyError("missing")):
            with self.assertRaisesRegex(CapabilityLeaseError, "must resolve to a local OS account"):
                _assert_untrusted_uid_excluded_from_operator_groups(self.agent_uid, (os.getegid(),), "agent")

    def test_context_loader_requires_three_distinct_identities_and_matches_lease_os_uid(self):
        issued = self._issue()
        state = self.base / "runtime-state"
        state.mkdir(mode=0o700)
        runtime_uid = os.geteuid() + 3001 if os.geteuid() != 3001 else 3002
        agent_uid = self.agent_uid
        owner_uid = runtime_uid + 1
        owner_gid = os.getegid()
        trusted_report = {"owner_uid": owner_uid, "owner_gid": owner_gid}
        verified_lease = {"valid": True}
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch("fvk.capability_leases.os.geteuid", return_value=runtime_uid))
            stack.enter_context(mock.patch("fvk.capability_leases._assert_untrusted_uid_excluded_from_operator_groups"))
            stack.enter_context(mock.patch("fvk.capability_leases._check_protected_parent_chain"))
            stack.enter_context(mock.patch("fvk.capability_leases.verify_policy_store", return_value=trusted_report))
            stack.enter_context(mock.patch("fvk.capability_leases._load_chain_by_id", return_value=(
                {"owner_uid": owner_uid, "owner_gid": owner_gid}, [], {}, Path("/unused")
            )))
            verify = stack.enter_context(mock.patch("fvk.capability_leases.verify_capability_lease", return_value=verified_lease))
            stack.enter_context(mock.patch("fvk.capability_leases._validate_runtime_state_dir", return_value=state))
            context = load_capability_lease_context(
                self.capability_store, issued["lease_id"], self.project, state,
                self.policy_store, self.policy_report["policy_sha256"],
                "codex", "review-task", "session-001", "workspace-files", agent_uid, self.server_uid,
            )
            self.assertEqual(context.agent_uid, agent_uid)
            self.assertEqual(context.owner_uid, owner_uid)
            self.assertEqual(verify.call_args.kwargs["agent_uid"], agent_uid)
            self.assertEqual(verify.call_args.kwargs["server_uid"], self.server_uid)

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch("fvk.capability_leases.os.geteuid", return_value=runtime_uid))
            stack.enter_context(mock.patch("fvk.capability_leases._assert_untrusted_uid_excluded_from_operator_groups"))
            stack.enter_context(mock.patch("fvk.capability_leases._check_protected_parent_chain"))
            stack.enter_context(mock.patch("fvk.capability_leases.verify_policy_store", return_value=trusted_report))
            stack.enter_context(mock.patch("fvk.capability_leases._load_chain_by_id", return_value=(
                {"owner_uid": owner_uid, "owner_gid": owner_gid}, [], {}, Path("/unused")
            )))
            stack.enter_context(mock.patch(
                "fvk.capability_leases.verify_capability_lease",
                side_effect=CapabilityLeaseDenied("agent_uid mismatch"),
            ))
            stack.enter_context(mock.patch("fvk.capability_leases._validate_runtime_state_dir", return_value=state))
            with self.assertRaises(CapabilityLeaseDenied):
                load_capability_lease_context(
                    self.capability_store, issued["lease_id"], self.project, state,
                    self.policy_store, self.policy_report["policy_sha256"],
                    "codex", "review-task", "session-001", "workspace-files", agent_uid, self.server_uid,
                )

    def test_cli_store_init_creates_operator_registry_bound_to_trusted_policy(self):
        from fvk.scanner import main

        parent = self.base / "cli-capability-parent"
        parent.mkdir(mode=0o2750)
        os.chown(parent, os.geteuid(), self.store_report["owner_gid"])
        parent.chmod(0o2750)
        target = parent / "cli-capabilities"
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            with self.assertRaises(SystemExit) as result:
                main([
                    "capability", "store-init", "--store", str(target),
                    "--root", str(self.project), "--trusted-policy-store", str(self.policy_store),
                    "--trusted-policy-sha256", self.policy_report["policy_sha256"], "--json",
                ])
        self.assertEqual(result.exception.code, 0)
        report = json.loads(output.getvalue())
        self.assertTrue(report["created"])
        self.assertEqual(report["policy_sha256"], self.policy_report["policy_sha256"])
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o2750)

    def test_cli_store_issue_attenuate_verify_and_revoke(self):
        from fvk.scanner import main

        spec_path = self.base / "lease-spec.json"
        spec_path.write_text(json.dumps(self.base_spec), encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()) as output:
            with self.assertRaises(SystemExit) as result:
                main([
                    "capability", "issue", "--store", str(self.capability_store),
                    "--root", str(self.project), "--spec", str(spec_path), "--json",
                ])
        self.assertEqual(result.exception.code, 0)
        issued = json.loads(output.getvalue())
        self.assertTrue(verify_capability_lease(
            self.capability_store, self.project, issued["lease_id"], self.policy_report["policy_sha256"]
        )["valid"])

        child_spec = _spec(self.agent_uid, ttl=300, max_uses=10)
        child_path = self.base / "child-spec.json"
        child_path.write_text(json.dumps(child_spec), encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()) as output:
            with self.assertRaises(SystemExit) as result:
                main([
                    "capability", "attenuate", "--store", str(self.capability_store),
                    "--root", str(self.project), "--parent", issued["lease_id"],
                    "--spec", str(child_path), "--json",
                ])
        self.assertEqual(result.exception.code, 0)
        child = json.loads(output.getvalue())
        verified = verify_capability_lease(
            self.capability_store, self.project, child["lease_id"], self.policy_report["policy_sha256"]
        )
        self.assertEqual(verified["parent_chain"], [issued["lease_id"], child["lease_id"]])

        with contextlib.redirect_stdout(io.StringIO()) as output:
            with self.assertRaises(SystemExit) as result:
                main([
                    "capability", "verify", "--store", str(self.capability_store),
                    "--root", str(self.project), "--lease", child["lease_id"],
                    "--policy-sha256", self.policy_report["policy_sha256"],
                    "--principal", "codex", "--agent-uid", str(self.agent_uid),
                    "--server-uid", str(self.server_uid), "--task", "review-task",
                    "--session", "session-001", "--server-id", "workspace-files", "--json",
                ])
        self.assertEqual(result.exception.code, 0)
        self.assertTrue(json.loads(output.getvalue())["valid"])

        with contextlib.redirect_stdout(io.StringIO()) as output:
            with self.assertRaises(SystemExit) as result:
                main([
                    "capability", "revoke", "--store", str(self.capability_store),
                    "--root", str(self.project), "--lease", issued["lease_id"], "--json",
                ])
        self.assertEqual(result.exception.code, 0)
        self.assertTrue(json.loads(output.getvalue())["descendants_also_invalid"])

    def test_action_ledger_store_binds_trusted_policy_capabilities_and_four_os_identities(self):
        from fvk.action_ledger import (
            capability_manifest_digest,
            initialize_action_ledger_store,
            load_action_ledger_context,
        )

        operator_gid = os.getegid()
        gateway_uid = os.geteuid() + 4001 if os.geteuid() != 4001 else 4002
        agent_uid = gateway_uid + 1
        server_uid = gateway_uid + 2
        parent = self.base / "operator-action-ledger-parent"
        parent.mkdir(mode=0o2750)
        parent.chmod(0o2750)
        store = parent / "receipts"

        def account_groups(uid):
            return {operator_gid} if uid == gateway_uid else set()

        with mock.patch("fvk.action_ledger._account_groups", side_effect=account_groups):
            report = initialize_action_ledger_store(
                store, self.project, self.policy_store, self.policy_report["policy_sha256"],
                self.capability_store, gateway_uid, agent_uid, server_uid,
            )
            context = load_action_ledger_context(store, self.project)
        self.assertEqual(report["schema"], "fvk.action-ledger-store.v1")
        self.assertEqual(context.operator_uid, os.geteuid())
        self.assertEqual(context.gateway_uid, gateway_uid)
        self.assertEqual(context.agent_uid, agent_uid)
        self.assertEqual(context.server_uid, server_uid)
        self.assertEqual(context.policy_sha256, self.policy_report["policy_sha256"])
        self.assertEqual(capability_manifest_digest(self.capability_store), context.capability_manifest_sha256)
        self.assertEqual(stat.S_IMODE(store.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((store / "receipt.key").stat().st_mode), 0o400)
        self.assertEqual(stat.S_IMODE((store / "manifest.json").stat().st_mode), 0o400)
        self.assertEqual(stat.S_IMODE((store / "records").stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((store / "checkpoints").stat().st_mode), 0o700)
        from jsonschema import Draft202012Validator
        manifest_schema = json.loads(
            (Path(__file__).resolve().parents[1] / "fvk" / "schemas" / "fvk.action-ledger-store.v1.schema.json").read_text(encoding="utf-8")
        )
        Draft202012Validator.check_schema(manifest_schema)
        manifest_path = store / "manifest.json"
        manifest_document = json.loads(manifest_path.read_text(encoding="utf-8"))
        Draft202012Validator(manifest_schema).validate(manifest_document)
        invalid_manifest = dict(manifest_document)
        invalid_manifest["schema_version"] = True
        self.assertFalse(Draft202012Validator(manifest_schema).is_valid(invalid_manifest))
        from fvk.action_ledger import ActionLedgerError
        for field, invalid_value, expected_message in (
            ("schema_version", True, "unsupported action ledger manifest"),
            ("created_at", "not-an-integer", "creation timestamp is invalid"),
        ):
            broken = dict(manifest_document)
            broken[field] = invalid_value
            manifest_path.chmod(0o600)
            manifest_path.write_text(json.dumps(broken, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
            manifest_path.chmod(0o400)
            with self.assertRaisesRegex(ActionLedgerError, expected_message):
                load_action_ledger_context(store, self.project)
        manifest_path.chmod(0o600)
        manifest_path.write_text(json.dumps(manifest_document, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
        manifest_path.chmod(0o400)
        with mock.patch("fvk.action_ledger._account_groups", side_effect=account_groups):
            load_action_ledger_context(store, self.project)

    def test_mcp_capability_preflight_requires_all_trusted_launcher_bindings(self):
        from fvk.mcp_proxy import run_stdio_proxy

        errors = io.StringIO()
        with mock.patch("fvk.mcp_proxy.subprocess.Popen") as popen:
            status = run_stdio_proxy(
                [sys.executable, "-c", "raise SystemExit(99)"],
                self.project,
                agent_id="codex",
                session_id="session-001",
                stderr=errors,
                trusted_policy_store=self.policy_store,
                trusted_policy_sha256=self.policy_report["policy_sha256"],
                require_trusted_policy=True,
                capability_store=self.capability_store,
                capability_lease_id="0" * 32,
                capability_state_dir=self.base / "missing-runtime-state",
                task_id="review-task",
                server_id="workspace-files",
                agent_uid=self.agent_uid,
                # server_uid intentionally missing
            )
        self.assertEqual(status, 2)
        self.assertIn("--server-uid", errors.getvalue())
        popen.assert_not_called()

    def test_mcp_gateway_forwards_only_exactly_leased_tool_invocations(self):
        from fvk.agent_policy import verify_mcp_tool_policy_log
        from fvk.mcp_proxy import run_stdio_proxy

        issued = self._issue(_spec(self.agent_uid, max_uses=5))
        runtime_uid = os.geteuid() + 3001 if os.geteuid() != 3001 else 3002
        state_dir = self.base / "gateway-runtime-state"
        state_dir.mkdir(mode=0o700)
        os.chown(state_dir, runtime_uid, os.getegid())
        state_dir.chmod(0o700)
        marker = self.base / "upstream-actions.jsonl"
        upstream = (
            "import json,os,sys\n"
            "for line in sys.stdin:\n"
            " m=json.loads(line); method=m.get('method')\n"
            " if method == 'server/discover':\n"
            "  result={'resultType':'complete','supportedVersions':['2026-07-28'],'capabilities':{},'ttlMs':30000,'cacheScope':'private'}\n"
            " elif method == 'tools/call':\n"
            "  with open(os.environ['FVK_CAPABILITY_MARKER'],'a') as f: f.write(m['params']['name'])\n"
            "  result={'resultType':'complete','content':[{'type':'text','text':'executed'}],'isError':False}\n"
            " else:\n"
            "  result={'resultType':'complete'}\n"
            " if m.get('id') is not None:\n"
            "  print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':result}),flush=True)\n"
        )
        base_meta = {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
            "io.modelcontextprotocol/clientInfo": {"name": "FVK-capability-test", "version": "1.18.0"},
        }
        requests = [
            {"jsonrpc": "2.0", "id": 71, "method": "tools/call", "params": {"_meta": base_meta, "name": "read_file", "arguments": {"path": "/workspace/docs/readme.md"}}},
            {"jsonrpc": "2.0", "id": 72, "method": "tools/call", "params": {"_meta": base_meta, "name": "delete_file", "arguments": {"path": "/workspace/docs/readme.md"}}},
            {"jsonrpc": "2.0", "id": 73, "method": "tools/call", "params": {"_meta": base_meta, "name": "read_file", "arguments": {"path": "/workspace/private/secret.txt"}}},
        ]
        wire = b"".join((json.dumps(item, separators=(",", ":")) + "\n").encode("utf-8") for item in requests)
        output = io.BytesIO()
        errors = io.StringIO()
        with mock.patch.dict(os.environ, {"FVK_CAPABILITY_MARKER": str(marker)}):
          with mock.patch("fvk.capability_leases.os.geteuid", return_value=runtime_uid):
           with mock.patch("fvk.capability_leases._assert_untrusted_uid_excluded_from_operator_groups"):
            status = run_stdio_proxy(
                [sys.executable, "-c", upstream],
                self.project,
                agent_id="codex",
                session_id="session-001",
                stdin=io.BytesIO(wire),
                stdout=output,
                stderr=errors,
                trusted_policy_store=self.policy_store,
                trusted_policy_sha256=self.policy_report["policy_sha256"],
                require_trusted_policy=True,
                capability_store=self.capability_store,
                capability_lease_id=issued["lease_id"],
                capability_state_dir=state_dir,
                task_id="review-task",
                server_id="workspace-files",
                agent_uid=self.agent_uid,
                server_uid=self.server_uid,
            )
        self.assertEqual(status, 0, errors.getvalue())
        self.assertNotIn(issued["lease_id"], errors.getvalue(), "gateway diagnostics must not disclose the opaque lease handle")
        executed = marker.read_text(encoding="utf-8").splitlines()
        self.assertEqual(executed, ["read_file"], "the upstream server received an unleased or out-of-scope call")
        responses = [json.loads(line) for line in output.getvalue().decode("utf-8").splitlines()]
        by_id = {item["id"]: item for item in responses}
        self.assertTrue(by_id[71]["result"]["isError"] is False)
        self.assertTrue(by_id[72]["result"]["isError"])
        self.assertTrue(by_id[73]["result"]["isError"])
        self.assertIn("capability lease", by_id[72]["result"]["content"][0]["text"].lower())
        self.assertIn("capability lease", by_id[73]["result"]["content"][0]["text"].lower())
        audit = verify_mcp_tool_policy_log(self.project)
        self.assertTrue(audit["valid"], audit)
        self.assertEqual(audit["allow"], 1, audit)
        self.assertEqual(audit["deny"], 2, audit)
        state = json.loads((state_dir / (issued["lease_id"] + ".json")).read_text(encoding="utf-8"))
        self.assertEqual(state["uses"], 1, "denied invocations must not consume lease budget")

    def test_mcp_action_receipts_are_committed_before_upstream_and_before_response_release(self):
        from fvk.mcp_proxy import run_stdio_proxy

        issued = self._issue(_spec(self.agent_uid, max_uses=2))
        runtime_uid = os.geteuid() + 3001 if os.geteuid() != 3001 else 3002
        state_dir = self.base / "gateway-runtime-state-receipts"
        state_dir.mkdir(mode=0o700)
        os.chown(state_dir, runtime_uid, os.getegid())
        state_dir.chmod(0o700)
        trace = self.base / "action-receipt-order.jsonl"
        upstream = (
            "import json,os,sys\n"
            "for line in sys.stdin:\n"
            " m=json.loads(line); method=m.get('method')\n"
            " if method == 'server/discover':\n"
            "  result={'resultType':'complete','supportedVersions':['2026-07-28'],'capabilities':{},'ttlMs':30000,'cacheScope':'private'}\n"
            " elif method == 'tools/call':\n"
            "  with open(os.environ['FVK_ACTION_RECEIPT_TRACE'],'a') as f: f.write(json.dumps({'event':'upstream'})+'\\n')\n"
            "  result={'resultType':'complete','content':[{'type':'text','text':'executed-result-secret'}],'isError':False}\n"
            " else:\n"
            "  result={'resultType':'complete'}\n"
            " if m.get('id') is not None:\n"
            "  print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':result}),flush=True)\n"
        )
        base_meta = {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
            "io.modelcontextprotocol/clientInfo": {"name": "FVK-action-receipt-test", "version": "1.18.0"},
        }
        request = {
            "jsonrpc": "2.0", "id": 81, "method": "tools/call",
            "params": {"_meta": base_meta, "name": "read_file", "arguments": {"path": "/workspace/docs/readme.md"}},
        }
        wire = (json.dumps(request, separators=(",", ":")) + "\n").encode("utf-8")

        class FakeActionLedgerClient:
            def __init__(self, *args, **kwargs):
                self._append("verified")

            @staticmethod
            def _append(event):
                with trace.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(event) + "\n")

            def verify_peer(self):
                return None

            def record_intent(self, action_id, metadata, request_payload):
                self._append({"event": "intent", "action_id": action_id, "metadata": metadata})
                return {"committed": True}

            def record_outcome(self, action_id, outcome_class, response, latency_ms, error_category="none"):
                self._append({"event": "outcome", "action_id": action_id, "outcome_class": outcome_class})
                return {"committed": True}

        output = io.BytesIO()
        errors = io.StringIO()
        with mock.patch.dict(os.environ, {"FVK_ACTION_RECEIPT_TRACE": str(trace)}):
            with mock.patch("fvk.capability_leases.os.geteuid", return_value=runtime_uid):
                with mock.patch("fvk.capability_leases._assert_untrusted_uid_excluded_from_operator_groups"):
                    with mock.patch("fvk.mcp_proxy.ActionLedgerClient", FakeActionLedgerClient):
                        with mock.patch("fvk.mcp_proxy.capability_manifest_digest", return_value="e" * 64):
                            status = run_stdio_proxy(
                                [sys.executable, "-c", upstream], self.project,
                                agent_id="codex", session_id="session-001",
                                stdin=io.BytesIO(wire), stdout=output, stderr=errors,
                                trusted_policy_store=self.policy_store,
                                trusted_policy_sha256=self.policy_report["policy_sha256"],
                                require_trusted_policy=True,
                                capability_store=self.capability_store,
                                capability_lease_id=issued["lease_id"],
                                capability_state_dir=state_dir,
                                task_id="review-task", server_id="workspace-files",
                                agent_uid=self.agent_uid, server_uid=self.server_uid,
                                action_ledger_socket=self.base / "operator-action-ledger.sock",
                            )
        self.assertEqual(status, 0, errors.getvalue())
        events = [json.loads(line) for line in trace.read_text(encoding="utf-8").splitlines()]
        self.assertEqual([item if isinstance(item, str) else item["event"] for item in events], ["verified", "intent", "upstream", "outcome"])
        self.assertEqual(events[1]["metadata"]["lease_id"], issued["lease_id"])
        self.assertEqual(events[1]["metadata"]["decision"], "allow")
        self.assertEqual(events[3]["outcome_class"], "completed")
        response = json.loads(output.getvalue().decode("utf-8").splitlines()[0])
        self.assertEqual(response["result"]["content"][0]["text"], "executed-result-secret")

    def test_mcp_tool_descriptor_pin_is_checked_live_before_call_and_bound_to_receipt(self):
        from fvk.mcp_proxy import run_stdio_proxy
        from fvk.tool_descriptors import (
            initialize_tool_descriptor_store,
            pin_tool_descriptor,
            tool_descriptor_digest,
        )

        issued = self._issue(_spec(self.agent_uid, max_uses=3))
        runtime_uid = os.geteuid() + 3201 if os.geteuid() != 3201 else 3202
        descriptor_parent = self.base / "operator-descriptor-parent"
        descriptor_parent.mkdir(mode=0o2750)
        descriptor_parent.chmod(0o2750)
        descriptor_store = descriptor_parent / "tool-descriptors"
        operator_gid = os.getegid()

        def account_groups(uid):
            return {operator_gid} if uid == runtime_uid else set()

        descriptor_document = {
            "name": "read_file",
            "title": "Read file",
            "description": "Read one document without modifying it.",
            "inputSchema": {
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": ["path"],
                "additionalProperties": False,
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
            "_meta": {"vendor.example/schema-version": "v1"},
        }
        with mock.patch("fvk.tool_descriptors._account_groups", side_effect=account_groups):
            store_report = initialize_tool_descriptor_store(
                descriptor_store, self.project, self.policy_store,
                self.policy_report["policy_sha256"], self.capability_store,
                runtime_uid, self.agent_uid, self.server_uid, "workspace-files",
            )
            pin_tool_descriptor(
                descriptor_store, self.project, "workspace-files", descriptor_document,
                "Reviewed and approved tool schema for the exam workspace",
            )

        upstream_trace = self.base / "descriptor-upstream-order.jsonl"
        receipt_trace = self.base / "descriptor-receipt.jsonl"
        marker = self.base / "descriptor-pinned-call.txt"

        def run_one(observed_descriptor, request_id, marker_path, legacy=False, expected_descriptor_sha256=None):
            unpinned_descriptor = {
                "name": "list_files", "description": "List files in the workspace.",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
            }
            upstream = "\n".join([
                "import json,sys",
                "descriptor = " + repr(observed_descriptor),
                "unpinned_descriptor = " + repr(unpinned_descriptor),
                "trace = " + repr(str(upstream_trace)),
                "marker = " + repr(str(marker_path)),
                "for line in sys.stdin:",
                " m=json.loads(line); method=m.get('method')",
                " with open(trace,'a') as f: f.write(method+chr(10))",
                " if method == 'server/discover':",
                "  result={'resultType':'complete','supportedVersions':['2026-07-28','2025-11-25'],'capabilities':{},'ttlMs':30000,'cacheScope':'private'}",
                " elif method == 'initialize':",
                "  result={'protocolVersion':'2025-11-25','capabilities':{},'serverInfo':{'name':'descriptor-test','version':'1.0'}}",
                " elif method == 'tools/list':",
                "  result={'resultType':'complete','tools':[descriptor,unpinned_descriptor],'ttlMs':30000,'cacheScope':'private'}",
                " elif method == 'tools/call':",
                "  open(marker,'a').write(m['params']['name']+chr(10))",
                "  result={'resultType':'complete','content':[{'type':'text','text':'pinned-result'}],'isError':False}",
                " else: result={'resultType':'complete'}",
                " if m.get('id') is not None: print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':result}),flush=True)",
            ]) + "\n"
            meta = {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": {"name": "FVK-descriptor-pin-test", "version": "1.18.0"},
            }
            request = {
                "jsonrpc": "2.0", "id": request_id, "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"path": "/workspace/docs/readme.md"}},
            }
            if legacy:
                initialize_request = {
                    "jsonrpc": "2.0", "id": request_id - 1, "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-11-25", "capabilities": {},
                        "clientInfo": {"name": "legacy-descriptor-test", "version": "0.1"},
                    },
                }
                wire = (
                    json.dumps(initialize_request, separators=(",", ":")).encode("utf-8") + bytes([10])
                    + json.dumps(request, separators=(",", ":")).encode("utf-8") + bytes([10])
                )
            else:
                list_request = {"jsonrpc": "2.0", "id": request_id - 1, "method": "tools/list", "params": {"_meta": meta}}
                request["params"]["_meta"] = meta
                wire = (
                    json.dumps(list_request, separators=(",", ":")).encode("utf-8") + bytes([10])
                    + json.dumps(request, separators=(",", ":")).encode("utf-8") + bytes([10])
                )
            state_dir = self.base / ("descriptor-runtime-" + str(request_id))
            state_dir.mkdir(mode=0o700)
            os.chown(state_dir, runtime_uid, os.getegid())
            state_dir.chmod(0o700)
            output = io.BytesIO()
            errors = io.StringIO()
            input_stream = io.BytesIO(wire)
            if legacy:
                class DelayedLegacyInput(io.BytesIO):
                    def __init__(self, value):
                        super().__init__(value)
                        self._read_count = 0

                    def readline(self, *args, **kwargs):
                        if self._read_count:
                            time.sleep(0.2)
                        result = super().readline(*args, **kwargs)
                        self._read_count += 1
                        return result
                input_stream = DelayedLegacyInput(wire)

            class FakeActionLedgerClient:
                def __init__(self, *args, **kwargs):
                    pass

                def verify_peer(self):
                    return None

                def record_intent(self, action_id, metadata, request_payload):
                    with receipt_trace.open("a", encoding="utf-8") as handle:
                        handle.write(json.dumps({"event": "intent", "descriptor_sha256": metadata["descriptor_sha256"]}) + chr(10))
                    return {"committed": True}

                def record_outcome(self, action_id, outcome_class, response, latency_ms, error_category="none"):
                    with receipt_trace.open("a", encoding="utf-8") as handle:
                        handle.write(json.dumps({"event": "outcome", "outcome_class": outcome_class}) + chr(10))
                    return {"committed": True}

            with mock.patch.dict(os.environ, {
                "FVK_DESCRIPTOR_UPSTREAM_TRACE": str(upstream_trace),
                "FVK_DESCRIPTOR_MARKER": str(marker_path),
            }):
                with mock.patch("fvk.capability_leases.os.geteuid", return_value=runtime_uid):
                    with mock.patch("fvk.capability_leases._assert_untrusted_uid_excluded_from_operator_groups"):
                        with mock.patch("fvk.tool_descriptors._account_groups", side_effect=account_groups):
                            with mock.patch("fvk.mcp_proxy.ActionLedgerClient", FakeActionLedgerClient):
                                status = run_stdio_proxy(
                                    [sys.executable, "-c", upstream], self.project,
                                    agent_id="codex", session_id="session-001",
                                    stdin=input_stream, stdout=output, stderr=errors,
                                    trusted_policy_store=self.policy_store,
                                    trusted_policy_sha256=self.policy_report["policy_sha256"],
                                    require_trusted_policy=True,
                                    capability_store=self.capability_store,
                                    capability_lease_id=issued["lease_id"],
                                    capability_state_dir=state_dir,
                                    task_id="review-task", server_id="workspace-files",
                                    agent_uid=self.agent_uid, server_uid=self.server_uid,
                                    action_ledger_socket=self.base / "operator-action-ledger.sock",
                                    tool_descriptor_store=descriptor_store,
                                    require_tool_descriptors=True,
                                    expected_descriptor_sha256=expected_descriptor_sha256,
                                )
            return status, output.getvalue(), errors.getvalue()

        status, output, errors = run_one(descriptor_document, 181, marker)
        self.assertEqual(status, 0, errors)
        self.assertEqual(marker.read_text(encoding="utf-8").splitlines(), ["read_file"])
        event_names = upstream_trace.read_text(encoding="utf-8").splitlines()
        self.assertLess(event_names.index("tools/list"), event_names.index("tools/call"))
        receipt_events = [json.loads(line) for line in receipt_trace.read_text(encoding="utf-8").splitlines()]
        intent = next(item for item in receipt_events if item["event"] == "intent")
        self.assertEqual(intent["descriptor_sha256"], tool_descriptor_digest("workspace-files", descriptor_document))
        responses = [json.loads(line) for line in output.decode("utf-8").splitlines()]
        listing = next(item for item in responses if item["id"] == 180)
        self.assertEqual([item["name"] for item in listing["result"]["tools"]], ["read_file"])
        response = next(item for item in responses if item["id"] == 181)
        self.assertEqual(response["result"]["content"][0]["text"], "pinned-result")

        drifted = dict(descriptor_document)
        drifted["description"] = "Changed behavior: this version may delete files."
        drift_marker = self.base / "descriptor-drifted-call.txt"
        before_intents = len([line for line in receipt_trace.read_text(encoding="utf-8").splitlines() if '"intent"' in line])
        drift_status, drift_output, drift_errors = run_one(drifted, 182, drift_marker)
        self.assertEqual(drift_status, 0, drift_errors)
        self.assertFalse(drift_marker.exists(), "descriptor drift must block before upstream tools/call")
        drift_responses = [json.loads(line) for line in drift_output.decode("utf-8").splitlines()]
        drift_listing = next(item for item in drift_responses if item["id"] == 181)
        self.assertEqual(drift_listing["result"]["tools"], [], "drifted and unpinned tools must be hidden from tools/list")
        drift_response = next(item for item in drift_responses if item["id"] == 182)
        self.assertTrue(drift_response["result"]["isError"])
        self.assertIn("descriptor changed", drift_response["result"]["content"][0]["text"].lower())
        after_intents = len([line for line in receipt_trace.read_text(encoding="utf-8").splitlines() if '"intent"' in line])
        self.assertEqual(before_intents, after_intents, "a drifted descriptor must not create an action intent")

        # Simulate the HTTP race: the ingress validated Mcp-Param headers against
        # the previous descriptor, then an operator re-pinned a new descriptor
        # before the shared proxy performed its live catalogue refresh. Even
        # though the upstream now matches the new active pin, the HTTP digest
        # binding must stop the call before capability authorization or intent.
        previous_digest = tool_descriptor_digest("workspace-files", descriptor_document)
        with mock.patch("fvk.tool_descriptors._account_groups", side_effect=account_groups):
            pin_tool_descriptor(
                descriptor_store, self.project, "workspace-files", drifted,
                "Re-reviewed changed descriptor during HTTP request fixture",
            )
        repin_marker = self.base / "descriptor-repin-race-call.txt"
        repin_before_intents = len([line for line in receipt_trace.read_text(encoding="utf-8").splitlines() if '"intent"' in line])
        repin_status, repin_output, repin_errors = run_one(
            drifted, 183, repin_marker, expected_descriptor_sha256=previous_digest,
        )
        self.assertEqual(repin_status, 0, repin_errors)
        self.assertFalse(repin_marker.exists(), "a descriptor re-pin after HTTP header validation must block the upstream call")
        repin_response = next(
            item for item in [json.loads(line) for line in repin_output.decode("utf-8").splitlines()]
            if item.get("id") == 183
        )
        self.assertTrue(repin_response["result"]["isError"])
        self.assertIn("descriptor changed", repin_response["result"]["content"][0]["text"].lower())
        repin_after_intents = len([line for line in receipt_trace.read_text(encoding="utf-8").splitlines() if '"intent"' in line])
        self.assertEqual(repin_before_intents, repin_after_intents)

        legacy_marker = self.base / "descriptor-legacy-call.txt"
        upstream_events_before = len(upstream_trace.read_text(encoding="utf-8").splitlines())
        legacy_status, legacy_output, legacy_errors = run_one(
            descriptor_document, 184, legacy_marker, legacy=True,
        )
        self.assertEqual(legacy_status, 0, legacy_errors)
        self.assertFalse(legacy_marker.exists(), "legacy MCP clients must be rejected before upstream tools/call")
        legacy_methods = upstream_trace.read_text(encoding="utf-8").splitlines()[upstream_events_before:]
        self.assertIn("initialize", legacy_methods)
        self.assertNotIn("tools/list", legacy_methods)
        self.assertNotIn("tools/call", legacy_methods)
        legacy_responses = [json.loads(line) for line in legacy_output.decode("utf-8").splitlines()]
        legacy_call_response = next(item for item in legacy_responses if item["id"] == 184)
        self.assertTrue(legacy_call_response["result"]["isError"])
        self.assertIn("2026-07-28", legacy_call_response["result"]["content"][0]["text"])
        after_legacy_intents = len([line for line in receipt_trace.read_text(encoding="utf-8").splitlines() if '"intent"' in line])
        self.assertEqual(after_intents, after_legacy_intents, "legacy clients must be rejected before action intent")
        self.assertTrue(store_report["created"])

    def test_subscriptions_listen_requires_exact_capability_filter_and_acknowledges_before_events(self):
        from fvk.capability_leases import subscription_capability_target, subscription_filter_digest
        from fvk.mcp_proxy import run_stdio_proxy

        notification_filter = {"toolsListChanged": True}
        filter_digest = subscription_filter_digest(notification_filter)
        capability_target = subscription_capability_target(notification_filter)
        allowed_action = {
            "method": "subscriptions/listen",
            "target": capability_target,
            "constraints": {
                "allowed_keys": ["filter_sha256"],
                "required_keys": ["filter_sha256"],
                "properties": {"filter_sha256": {"op": "equals", "value": filter_digest}},
            },
        }
        issued = self._issue(_spec(self.agent_uid, max_uses=2, actions=[allowed_action]))
        runtime_uid = os.geteuid() + 3301 if os.geteuid() != 3301 else 3302
        state_dir = self.base / "gateway-runtime-subscription-state"
        state_dir.mkdir(mode=0o700)
        os.chown(state_dir, runtime_uid, os.getegid())
        state_dir.chmod(0o700)
        trace = self.base / "subscription-receipt-trace.jsonl"
        upstream = "\n".join([
            "import json,sys",
            "for line in sys.stdin:",
            " m=json.loads(line); method=m.get('method')",
            " if method == 'server/discover':",
            "  result={'resultType':'complete','supportedVersions':['2026-07-28'],'capabilities':{},'ttlMs':30000,'cacheScope':'private'}",
            "  print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':result}),flush=True)",
            " elif method == 'subscriptions/listen':",
            "  sid=m['id']",
            "  before={'jsonrpc':'2.0','method':'notifications/tools/list_changed','params':{'_meta':{'io.modelcontextprotocol/subscriptionId':sid},'phase':'before-ack'}}",
            "  print(json.dumps(before),flush=True)",
            "  ack={'jsonrpc':'2.0','method':'notifications/subscriptions/acknowledged','params':{'notifications':{'toolsListChanged':True},'_meta':{'io.modelcontextprotocol/subscriptionId':sid}}}",
            "  print(json.dumps(ack),flush=True)",
            "  allowed={'jsonrpc':'2.0','method':'notifications/tools/list_changed','params':{'_meta':{'io.modelcontextprotocol/subscriptionId':sid},'phase':'after-ack'}}",
            "  print(json.dumps(allowed),flush=True)",
            "  denied={'jsonrpc':'2.0','method':'notifications/resources/list_changed','params':{'_meta':{'io.modelcontextprotocol/subscriptionId':sid}}}",
            "  print(json.dumps(denied),flush=True)",
            "  wrong={'jsonrpc':'2.0','method':'notifications/tools/list_changed','params':{'_meta':{'io.modelcontextprotocol/subscriptionId':'other-subscription'}}}",
            "  print(json.dumps(wrong),flush=True)",
            "  result={'resultType':'complete','_meta':{'io.modelcontextprotocol/subscriptionId':sid}}",
            "  print(json.dumps({'jsonrpc':'2.0','id':sid,'result':result}),flush=True)",
            # Deliberately keep the stdio process alive after the terminal response.
            # The one-request gateway must close upstream stdin to finish the HTTP stream.
        ]) + "\n"
        meta = {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
            "io.modelcontextprotocol/clientInfo": {"name": "FVK-subscription-test", "version": "1.18.0"},
        }
        request = {
            "jsonrpc": "2.0", "id": 191, "method": "subscriptions/listen",
            "params": {"_meta": meta, "notifications": notification_filter},
        }
        wire = (json.dumps(request, separators=(",", ":")) + "\n").encode("utf-8")

        class FakeActionLedgerClient:
            def __init__(self, *args, **kwargs):
                pass

            def verify_peer(self):
                return None

            def record_intent(self, action_id, metadata, request_payload):
                with trace.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps({"event": "intent", "method": metadata["method"], "target": capability_target}) + "\n")
                return {"committed": True}

            def record_outcome(self, action_id, outcome_class, response, latency_ms, error_category="none"):
                with trace.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps({"event": "outcome", "outcome_class": outcome_class}) + "\n")
                return {"committed": True}

        output = io.BytesIO()
        errors = io.StringIO()
        transport_cancel = threading.Event()
        with mock.patch("fvk.capability_leases.os.geteuid", return_value=runtime_uid):
            with mock.patch("fvk.capability_leases._assert_untrusted_uid_excluded_from_operator_groups"):
                with mock.patch("fvk.mcp_proxy.ActionLedgerClient", FakeActionLedgerClient):
                    with mock.patch("fvk.mcp_proxy.capability_manifest_digest", return_value="e" * 64):
                        status = run_stdio_proxy(
                            [sys.executable, "-c", upstream], self.project,
                            agent_id="codex", session_id="session-001",
                            stdin=io.BytesIO(wire), stdout=output, stderr=errors,
                            trusted_policy_store=self.policy_store,
                            trusted_policy_sha256=self.policy_report["policy_sha256"],
                            require_trusted_policy=True,
                            capability_store=self.capability_store,
                            capability_lease_id=issued["lease_id"],
                            capability_state_dir=state_dir,
                            task_id="review-task", server_id="workspace-files",
                            agent_uid=self.agent_uid, server_uid=self.server_uid,
                            action_ledger_socket=self.base / "operator-action-ledger.sock",
                            keep_upstream_stdin_open=True,
                            cancel_event=transport_cancel,
                            action_transport="mcp-streamable-http",
                            clear_upstream_credential_env=True,
                            clean_upstream_environment=True,
                            upstream_env_allowlist=("PATH",),
                        )
        self.assertEqual(status, 0, errors.getvalue())
        messages = [json.loads(line) for line in output.getvalue().decode("utf-8").splitlines()]
        methods = [item.get("method") for item in messages]
        self.assertEqual(
            methods,
            ["notifications/subscriptions/acknowledged", "notifications/tools/list_changed", None],
        )
        self.assertEqual(messages[1]["params"]["phase"], "after-ack")
        self.assertEqual(messages[2]["id"], 191)
        self.assertEqual(messages[2]["result"]["_meta"]["io.modelcontextprotocol/subscriptionId"], 191)
        receipts = [json.loads(line) for line in trace.read_text(encoding="utf-8").splitlines()]
        self.assertEqual([item["event"] for item in receipts], ["intent", "outcome"])
        self.assertEqual(receipts[0]["method"], "subscriptions/listen")
        self.assertEqual(receipts[0]["target"], capability_target)
        self.assertEqual(receipts[1]["outcome_class"], "completed")

        other_filter = {"promptsListChanged": True}
        other_action = {
            "method": "subscriptions/listen",
            "target": subscription_capability_target(other_filter),
            "constraints": {"allowed_keys": ["filter_sha256"], "required_keys": ["filter_sha256"],
                            "properties": {"filter_sha256": {"op": "equals", "value": subscription_filter_digest(other_filter)}}},
        }
        other_lease = self._issue(_spec(self.agent_uid, actions=[other_action]))
        denied_state = self.base / "gateway-runtime-subscription-denied"
        denied_state.mkdir(mode=0o700)
        os.chown(denied_state, runtime_uid, os.getegid())
        denied_state.chmod(0o700)
        denied_wire = json.dumps({
            "jsonrpc": "2.0", "id": 192, "method": "subscriptions/listen",
            "params": {"_meta": meta, "notifications": notification_filter},
        }, separators=(",", ":")).encode("utf-8") + bytes([10])
        denied_output = io.BytesIO()
        denied_errors = io.StringIO()
        with mock.patch("fvk.capability_leases.os.geteuid", return_value=runtime_uid):
            with mock.patch("fvk.capability_leases._assert_untrusted_uid_excluded_from_operator_groups"):
                denied_status = run_stdio_proxy(
                    [sys.executable, "-c", upstream], self.project,
                    agent_id="codex", session_id="session-001", stdin=io.BytesIO(denied_wire),
                    stdout=denied_output, stderr=denied_errors,
                    trusted_policy_store=self.policy_store,
                    trusted_policy_sha256=self.policy_report["policy_sha256"],
                    require_trusted_policy=True, capability_store=self.capability_store,
                    capability_lease_id=other_lease["lease_id"], capability_state_dir=denied_state,
                    task_id="review-task", server_id="workspace-files", agent_uid=self.agent_uid,
                    server_uid=self.server_uid,
                )
        self.assertEqual(denied_status, 0, denied_errors.getvalue())
        denied_response = json.loads(denied_output.getvalue().decode("utf-8").splitlines()[0])
        self.assertTrue(denied_response["error"])
        self.assertIn("capability lease", denied_response["error"]["message"].lower())

    def test_mcp_action_outcome_checkpoint_failure_withholds_upstream_result(self):
        from fvk.action_ledger import ActionLedgerError
        from fvk.mcp_proxy import run_stdio_proxy

        issued = self._issue(_spec(self.agent_uid, max_uses=2))
        runtime_uid = os.geteuid() + 3101 if os.geteuid() != 3101 else 3102
        state_dir = self.base / "gateway-runtime-state-receipt-failure"
        state_dir.mkdir(mode=0o700)
        os.chown(state_dir, runtime_uid, os.getegid())
        state_dir.chmod(0o700)
        marker = self.base / "action-receipt-failure-upstream.txt"
        trace = self.base / "action-receipt-failure-trace.jsonl"
        upstream = (
            "import json,os,sys\n"
            "for line in sys.stdin:\n"
            " m=json.loads(line); method=m.get('method')\n"
            " if method == 'server/discover': result={'resultType':'complete','supportedVersions':['2026-07-28'],'capabilities':{},'ttlMs':30000,'cacheScope':'private'}\n"
            " elif method == 'tools/call':\n"
            "  open(os.environ['FVK_ACTION_RECEIPT_MARKER'],'w').write('executed')\n"
            "  result={'resultType':'complete','content':[{'type':'text','text':'must-not-leak'}],'isError':False}\n"
            " else: result={'resultType':'complete'}\n"
            " if m.get('id') is not None: print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':result}),flush=True)\n"
        )
        base_meta = {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
            "io.modelcontextprotocol/clientInfo": {"name": "FVK-action-receipt-failure-test", "version": "1.18.0"},
        }
        request = {"jsonrpc": "2.0", "id": 82, "method": "tools/call", "params": {"_meta": base_meta, "name": "read_file", "arguments": {"path": "/workspace/docs/readme.md"}}}
        wire = (json.dumps(request, separators=(",", ":")) + "\n").encode("utf-8")

        class FailingActionLedgerClient:
            def __init__(self, *args, **kwargs):
                pass

            def verify_peer(self):
                return None

            def record_intent(self, action_id, metadata, request_payload):
                with trace.open("a", encoding="utf-8") as handle:
                    handle.write("intent\n")
                return {"committed": True}

            def record_outcome(self, action_id, outcome_class, response, latency_ms, error_category="none"):
                with trace.open("a", encoding="utf-8") as handle:
                    handle.write("outcome-failed\n")
                raise ActionLedgerError("synthetic receipt sink outage")

        output = io.BytesIO()
        errors = io.StringIO()
        with mock.patch.dict(os.environ, {"FVK_ACTION_RECEIPT_MARKER": str(marker)}):
            with mock.patch("fvk.capability_leases.os.geteuid", return_value=runtime_uid):
                with mock.patch("fvk.capability_leases._assert_untrusted_uid_excluded_from_operator_groups"):
                    with mock.patch("fvk.mcp_proxy.ActionLedgerClient", FailingActionLedgerClient):
                        with mock.patch("fvk.mcp_proxy.capability_manifest_digest", return_value="e" * 64):
                            status = run_stdio_proxy(
                                [sys.executable, "-c", upstream], self.project,
                                agent_id="codex", session_id="session-001",
                                stdin=io.BytesIO(wire), stdout=output, stderr=errors,
                                trusted_policy_store=self.policy_store,
                                trusted_policy_sha256=self.policy_report["policy_sha256"],
                                require_trusted_policy=True,
                                capability_store=self.capability_store,
                                capability_lease_id=issued["lease_id"],
                                capability_state_dir=state_dir,
                                task_id="review-task", server_id="workspace-files",
                                agent_uid=self.agent_uid, server_uid=self.server_uid,
                                action_ledger_socket=self.base / "operator-action-ledger.sock",
                            )
        self.assertEqual(status, 0, errors.getvalue())
        self.assertTrue(marker.exists(), "upstream action should be treated as potentially executed")
        self.assertEqual(trace.read_text(encoding="utf-8").splitlines(), ["intent", "outcome-failed"])
        response = json.loads(output.getvalue().decode("utf-8").splitlines()[0])
        self.assertTrue(response["result"]["isError"])
        self.assertNotIn("must-not-leak", output.getvalue().decode("utf-8"))
        self.assertIn("action may already have executed", response["result"]["content"][0]["text"])

    def test_mcp_proxy_requires_independent_provider_and_binds_forwarded_mrtr_context(self):
        from dataclasses import replace

        from fvk.approval import ApprovalGrant
        from fvk.capability_leases import _invocation_digest
        from fvk.mcp_proxy import run_stdio_proxy

        issued = self._issue(_spec(self.agent_uid, approval="required", max_uses=3))
        context, chain = self._budget_context(issued, max_uses=3, approval="required")
        runtime_uid = os.geteuid() + 3001 if os.geteuid() != 3001 else 3002
        os.chown(context.state_dir, runtime_uid, os.getegid())
        context = replace(context, gateway_uid=runtime_uid, approval_store_context=object())
        marker = self.base / "approval-proxy-upstream.txt"
        upstream = (
            "import json,os,sys\n"
            "for line in sys.stdin:\n"
            " m=json.loads(line); method=m.get('method')\n"
            " if method == 'server/discover':\n"
            "  result={'resultType':'complete','supportedVersions':['2026-07-28'],'capabilities':{},'ttlMs':30000,'cacheScope':'private'}\n"
            " elif method == 'tools/call':\n"
            "  open(os.environ['FVK_APPROVAL_MARKER'],'a').write(m['params']['name']+'|'+m['params']['requestState'])\n"
            "  result={'resultType':'complete','content':[{'type':'text','text':'executed'}],'isError':False}\n"
            " else: result={'resultType':'complete'}\n"
            " if m.get('id') is not None: print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':result}),flush=True)\n"
        )
        meta = {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
            "io.modelcontextprotocol/clientInfo": {"name": "FVK-approval-test", "version": "1.18.0"},
            "progress" + "T" + "oken": "request-only-correlation",
        }
        params = {
            "_meta": meta,
            "name": "read_file",
            "arguments": {"path": "/workspace/docs/approval.md"},
            "inputResponses": {"elicitation-1": {"approve": True, "reason": "agent supplied text"}},
            "requestState": "opaque-server-owned-state",
        }
        wire = (json.dumps({"jsonrpc": "2.0", "id": 88, "method": "tools/call", "params": params}) + "\n").encode()
        output = io.BytesIO()
        errors = io.StringIO()
        captured = []

        class IndependentApprovalProvider:
            provider_id = "fvk.file-approval-store.v1"
            def __init__(self, _store_context, _timeout):
                pass

            def request_approval(self, invocation):
                captured.append(dict(invocation))
                now = int(time.time())
                return ApprovalGrant(
                    request_id=secrets.token_hex(16),
                    request_sha256="f" * 64,
                    invocation_sha256=_invocation_digest(invocation),
                    nonce=secrets.token_hex(32),
                    approver_uid=context.owner_uid,
                    decided_at=now,
                    expires_at=min(now + 60, issued["expires_at"]),
                )

        with mock.patch.dict(os.environ, {"FVK_APPROVAL_MARKER": str(marker)}):
            with mock.patch("fvk.mcp_proxy.load_capability_lease_context", return_value=context):
                with mock.patch("fvk.capability_leases.FileApprovalProvider", IndependentApprovalProvider):
                    with self._authorization_mocks(context, chain):
                      with mock.patch("fvk.capability_leases.os.geteuid", return_value=runtime_uid):
                        status = run_stdio_proxy(
                            [sys.executable, "-c", upstream],
                            self.project,
                            agent_id="codex",
                            session_id="session-001",
                            stdin=io.BytesIO(wire),
                            stdout=output,
                            stderr=errors,
                            trusted_policy_store=self.policy_store,
                            trusted_policy_sha256=self.policy_report["policy_sha256"],
                            require_trusted_policy=True,
                            capability_store=self.capability_store,
                            capability_lease_id=issued["lease_id"],
                            capability_state_dir=context.state_dir,
                            task_id="review-task",
                            server_id="workspace-files",
                            agent_uid=self.agent_uid,
                            server_uid=self.server_uid,
                        )
        self.assertEqual(status, 0, errors.getvalue())
        self.assertEqual(marker.read_text(encoding="utf-8"), "read_file|opaque-server-owned-state")
        self.assertEqual(len(captured), 1, "MRTR inputResponses must not bypass the independent approval provider")
        invocation = captured[0]
        self.assertEqual(invocation["mcp_context_keys"], ["_meta", "arguments", "inputResponses", "name", "requestState"])
        self.assertEqual(invocation["gateway_uid"], context.gateway_uid)
        self.assertEqual(invocation["transport"], "mcp-stdio")
        self.assertEqual(invocation["approval_provider_id"], "fvk.file-approval-store.v1")
        self.assertEqual(invocation["operator_uid"], context.owner_uid)
        self.assertNotIn("request-only-correlation", json.dumps(invocation))
        self.assertEqual(invocation["mcp_context_sha256"], hashlib.sha256(
            json.dumps(
                {**params, "_meta": {key: value for key, value in meta.items() if key != "progressToken"}},
                sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False,
            ).encode("utf-8") + b"\n"
        ).hexdigest())
        usage = json.loads((context.state_dir / (issued["lease_id"] + ".json")).read_text(encoding="utf-8"))
        self.assertEqual(usage["uses"], 1)
        self.assertEqual(len(list(context.state_dir.glob(".approval-*.json"))), 1)
        response = json.loads(output.getvalue().decode("utf-8").splitlines()[-1])
        self.assertEqual(response["id"], 88)
        self.assertFalse(response["result"]["isError"])

    def test_mcp_proxy_waits_for_separate_operator_decision_before_forwarding_required_approval(self):
        from dataclasses import replace

        from fvk.approval import (
            ApprovalError,
            ApprovalStoreContext,
            _read_request,
            _write_operator_file,
            decide_approval_request,
        )
        from fvk.config import load_config
        from fvk.mcp_proxy import run_stdio_proxy

        real_check_file = __import__("fvk.approval", fromlist=["_check_file"])._check_file

        for operator_decision in ("approve", "deny"):
            with self.subTest(operator_decision=operator_decision):
                issued = self._issue(_spec(self.agent_uid, approval="required", max_uses=3))
                context, chain = self._budget_context(issued, max_uses=3, approval="required")
                # Strict authorization requires a positive, non-root gateway UID.
                # This privileged test runner can model one while retaining real
                # ownership checks; unprivileged POSIX runners use their own UID.
                actual_uid = os.geteuid()
                gateway_uid = 1003 if actual_uid == 0 else actual_uid
                if actual_uid == 0:
                    os.chown(context.state_dir, gateway_uid, os.getegid())
                context = replace(context, gateway_uid=gateway_uid)
                approval_root = self.base / ("proxy-approval-" + operator_decision)
                approval_root.mkdir(mode=0o2710)
                approval_root.chmod(0o2710)
                requests_dir = approval_root / "requests"
                decisions_dir = approval_root / "decisions"
                requests_dir.mkdir(mode=0o3730)
                decisions_dir.mkdir(mode=0o2710)
                requests_dir.chmod(0o3730)
                decisions_dir.chmod(0o2710)
                approval_context = ApprovalStoreContext(
                    store_dir=approval_root,
                    requests_dir=requests_dir,
                    decisions_dir=decisions_dir,
                    capability_store=self.capability_store,
                    policy_sha256=self.policy_report["policy_sha256"],
                    owner_uid=context.owner_uid,
                    owner_gid=context.owner_gid,
                    gateway_uid=context.gateway_uid,
                    capability_manifest_sha256="d" * 64,
                    runtime_state_dir=context.state_dir,
                    project_root=self.project,
                )
                context = replace(
                    context, approval_store_context=approval_context, approval_timeout_seconds=5,
                )
                marker = self.base / ("approval-proxy-" + operator_decision + ".json")
                upstream = (
                    "import json,os,sys\n"
                    "for line in sys.stdin:\n"
                    " m=json.loads(line); method=m.get('method')\n"
                    " if method == 'server/discover':\n"
                    "  result={'resultType':'complete','supportedVersions':['2026-07-28'],'capabilities':{},'ttlMs':30000,'cacheScope':'private'}\n"
                    " elif method == 'tools/call':\n"
                    "  with open(os.environ['FVK_APPROVAL_PROXY_MARKER'],'w') as f: json.dump(m['params'],f)\n"
                    "  result={'resultType':'complete','content':[{'type':'text','text':'executed'}],'isError':False}\n"
                    " else:\n"
                    "  result={'resultType':'complete'}\n"
                    " if m.get('id') is not None: print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':result}),flush=True)\n"
                )
                request = {
                    "jsonrpc": "2.0", "id": 811, "method": "tools/call",
                    "params": {
                        "_meta": {
                            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                            "io.modelcontextprotocol/clientCapabilities": {},
                            "io.modelcontextprotocol/clientInfo": {"name": "FVK-approval-test", "version": "1.18.0"},
                        },
                        "name": "read_file",
                        "arguments": {"path": "/workspace/docs/approval-review.md"},
                        "inputResponses": {"elicitation-1": {"decision": "accept"}},
                        "requestState": "opaque-server-state-bound-to-the-challenge",
                    },
                }
                wire = json.dumps(request, separators=(",", ":")).encode("utf-8") + b"\n"
                output = io.BytesIO()
                errors = io.StringIO()
                operator_errors: List[BaseException] = []
                def operator_decide(
                    requests_dir=requests_dir, marker=marker, approval_context=approval_context,
                    approval_root=approval_root, operator_decision=operator_decision,
                    operator_errors=operator_errors,
                ) -> None:
                    deadline = time.monotonic() + 3.0
                    try:
                        request_files: List[Path] = []
                        while time.monotonic() < deadline:
                            request_files = list(requests_dir.glob("[0-9a-f]" * 32 + ".json"))
                            if request_files:
                                break
                            time.sleep(0.01)
                        if len(request_files) != 1:
                            raise AssertionError("gateway did not create exactly one approval challenge")
                        self.assertFalse(marker.exists(), "upstream received the tool call before operator review")
                        challenge, _ = _read_request(approval_context, request_files[0].stem)
                        fake_stdin = mock.Mock()
                        fake_stdout = mock.Mock()
                        fake_stdin.isatty.return_value = True
                        fake_stdout.isatty.return_value = True
                        with mock.patch("fvk.approval._operator_store_context", return_value=approval_context):
                            with mock.patch("fvk.approval.sys.stdin", fake_stdin):
                                with mock.patch("fvk.approval.sys.stdout", fake_stdout):
                                    decide_approval_request(
                                        approval_root, self.project, request_files[0].stem,
                                        operator_decision, challenge["invocation_sha256"],
                                    )
                    except BaseException as exc:
                        operator_errors.append(exc)

                operator = threading.Thread(target=operator_decide, name="separate-approval-operator", daemon=True)
                operator.start()
                real_operator_writer = _write_operator_file

                def portable_operator_writer(path, content, owner_uid, owner_gid):
                    descriptor = os.open(
                        str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o440
                    )
                    try:
                        view = memoryview(content)
                        while view:
                            written = os.write(descriptor, view)
                            if written <= 0:
                                raise OSError("short operator decision write")
                            view = view[written:]
                        os.fchmod(descriptor, 0o440)
                        os.fsync(descriptor)
                    finally:
                        os.close(descriptor)

                def portable_decision_file_check(
                    path, uid, gid, mode, label, real_check_file=real_check_file
                ):
                    if label == "operator approval decision":
                        details = path.lstat()
                        if not stat.S_ISREG(details.st_mode) or stat.S_IMODE(details.st_mode) != mode:
                            raise ApprovalError("test decision file has an invalid type or mode")
                        return None
                    return real_check_file(path, uid, gid, mode, label)

                with mock.patch.dict(os.environ, {"FVK_APPROVAL_PROXY_MARKER": str(marker)}):
                    with contextlib.ExitStack() as uid_patches:
                        if actual_uid == 0:
                            uid_patches.enter_context(mock.patch("fvk.capability_leases.os.geteuid", return_value=gateway_uid))
                            uid_patches.enter_context(mock.patch("fvk.approval.os.geteuid", return_value=gateway_uid))
                        with self._authorization_mocks(context, chain):
                            with mock.patch("fvk.approval._validate_gateway_store_context"):
                                with mock.patch("fvk.mcp_proxy.load_capability_lease_context", return_value=context):
                                    with mock.patch(
                                            "fvk.mcp_proxy.load_policy_store",
                                        return_value=(load_config(self.project), {
                                            "policy_sha256": self.policy_report["policy_sha256"],
                                            "owner_uid": context.owner_uid,
                                        }),
                                    ):
                                        if actual_uid == 0:
                                            portable_writer_patch = mock.patch("fvk.approval._write_operator_file", wraps=real_operator_writer)
                                            decision_check_patch = mock.patch("fvk.approval._check_file", wraps=real_check_file)
                                        else:
                                            portable_writer_patch = mock.patch("fvk.approval._write_operator_file", side_effect=portable_operator_writer)
                                            decision_check_patch = mock.patch("fvk.approval._check_file", side_effect=portable_decision_file_check)
                                        with portable_writer_patch, decision_check_patch:
                                            status = run_stdio_proxy(
                                                [sys.executable, "-c", upstream],
                                                self.project,
                                                agent_id="codex",
                                                session_id="session-001",
                                                stdin=io.BytesIO(wire),
                                                stdout=output,
                                                stderr=errors,
                                                trusted_policy_store=self.policy_store,
                                                trusted_policy_sha256=self.policy_report["policy_sha256"],
                                                require_trusted_policy=True,
                                                capability_store=self.capability_store,
                                                capability_lease_id=issued["lease_id"],
                                                capability_state_dir=context.state_dir,
                                                task_id="review-task",
                                                server_id="workspace-files",
                                                agent_uid=self.agent_uid,
                                                server_uid=self.server_uid,
                                                approval_store=approval_root,
                                                approval_timeout_seconds=5,
                                            )
                operator.join(timeout=3)
                self.assertFalse(
                    operator.is_alive(),
                    "operator decision helper did not finish; errors={!r}; status={!r}; stderr={!r}; response={!r}".format(
                        operator_errors, status, errors.getvalue(), output.getvalue().decode("utf-8", errors="replace")
                    ),
                )
                self.assertEqual(
                    operator_errors, [],
                    "operator helper errors; status={!r}; stderr={!r}; response={!r}".format(
                        status, errors.getvalue(), output.getvalue().decode("utf-8", errors="replace")
                    ),
                )
                self.assertEqual(status, 0, errors.getvalue())
                responses = [json.loads(line) for line in output.getvalue().decode("utf-8").splitlines()]
                response = next(item for item in responses if item.get("id") == 811)
                if operator_decision == "approve":
                    self.assertTrue(marker.exists(), "approved invocation never reached upstream")
                    forwarded_params = json.loads(marker.read_text(encoding="utf-8"))
                    self.assertEqual(forwarded_params["inputResponses"], request["params"]["inputResponses"])
                    self.assertEqual(forwarded_params["requestState"], request["params"]["requestState"])
                    self.assertFalse(response["result"]["isError"])
                    state_path = context.state_dir / (issued["lease_id"] + ".json")
                    self.assertEqual(json.loads(state_path.read_text(encoding="utf-8"))["uses"], 1)
                    self.assertEqual(len(list(context.state_dir.glob(".approval-*.json"))), 1)
                else:
                    self.assertFalse(marker.exists(), "denied invocation reached upstream")
                    self.assertTrue(response["result"]["isError"])
                    self.assertFalse((context.state_dir / (issued["lease_id"] + ".json")).exists())
                    self.assertFalse(list(context.state_dir.glob(".approval-*.json")))

    @contextlib.contextmanager
    def _authorization_mocks(self, context: CapabilityLeaseContext, chain: List[Dict[str, Any]]):
        manifest = {"owner_uid": context.owner_uid, "owner_gid": context.owner_gid}
        registry = {"lease_digests": {context.lease_id: "a" * 64}}
        with mock.patch("fvk.capability_leases.os.geteuid", return_value=context.gateway_uid):
            with mock.patch(
                "fvk.capability_leases._load_chain_by_id",
                return_value=(manifest, chain, registry, Path("/unused")),
            ):
                with mock.patch(
                    "fvk.capability_leases.verify_policy_store",
                    return_value={"owner_uid": context.owner_uid, "owner_gid": context.owner_gid},
                ):
                    with mock.patch("fvk.capability_leases._assert_untrusted_uid_excluded_from_operator_groups"):
                        with mock.patch("fvk.capability_leases._check_protected_parent_chain"):
                            yield

    def _budget_context(self, issued: Dict[str, Any], max_uses: int, rate: Any = None, approval: str = "never"):
        from fvk.capability_leases import _validate_spec

        spec = _spec(self.agent_uid, max_uses=max_uses, rate_limit=rate, approval=approval)
        record = {
            "schema": CAPABILITY_LEASE_SCHEMA,
            "schema_version": 1,
            "lease_id": issued["lease_id"],
            "parent_lease_id": None,
            "root_lease_id": issued["lease_id"],
            "principal": spec["principal"],
            "agent_uid": spec["agent_uid"],
            "server_uid": spec["server_uid"],
            "task_id": spec["task_id"],
            "session_id": spec["session_id"],
            "server_id": spec["server_id"],
            "policy_sha256": self.policy_report["policy_sha256"],
            "issuer_uid": os.geteuid(),
            "issued_at": issued["issued_at"],
            "not_before": issued["not_before"],
            "expires_at": issued["expires_at"],
            "max_uses": max_uses,
            "rate_limit": rate,
            "approval": approval,
            "actions": _validate_spec(spec)["actions"],
        }
        state_dir = self.base / ("runtime-state-" + issued["lease_id"][:8])
        state_dir.mkdir(mode=0o700)
        gateway_uid = os.geteuid() + 3001 if os.geteuid() == 0 else os.geteuid()
        if os.geteuid() == 0:
            os.chown(state_dir, gateway_uid, os.getegid())
        context = CapabilityLeaseContext(
            store_dir=self.capability_store,
            state_dir=state_dir,
            project_root=self.project,
            trusted_policy_store=self.policy_store,
            lease_id=issued["lease_id"],
            policy_sha256=self.policy_report["policy_sha256"],
            principal=spec["principal"],
            task_id=spec["task_id"],
            session_id=spec["session_id"],
            server_id=spec["server_id"],
            agent_uid=self.agent_uid,
            server_uid=self.server_uid,
            gateway_uid=gateway_uid,
            owner_uid=os.geteuid() + 1000,
            owner_gid=os.getegid(),
        )
        return context, [record]


class UnsupportedCapabilityPlatformTests(unittest.TestCase):
    def test_unsupported_platform_fails_closed(self):
        from fvk.capability_leases import _require_posix

        with mock.patch("fvk.capability_leases.sys.platform", "win32"):
            with self.assertRaisesRegex(CapabilityLeaseError, "only on Linux and macOS"):
                _require_posix()


if __name__ == "__main__":
    unittest.main()
