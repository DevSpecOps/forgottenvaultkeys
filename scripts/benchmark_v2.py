#!/usr/bin/env python3
"""Reproducible local microbenchmarks for policy, action receipts and HTTP transport.

This harness measures three isolated paths; it is not a production SLA or a full
end-to-end gateway benchmark. HTTP's upstream proxy is deliberately stubbed so
that only the actual HTTP framing/validation/worker/serialization path is timed.
The receipt sink uses the real local Unix-socket, HMAC, append and checkpoint
implementation with test-only peer-credential identity simulation.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import platform
import statistics
import sys
import tempfile
import threading
import time
import tracemalloc
from pathlib import Path
from typing import Any, Callable, Dict, List
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from fvk.action_ledger import (  # noqa: E402
    ActionLedgerClient,
    ActionLedgerContext,
    ActionLedgerServer,
    verify_action_ledger,
)
from fvk.policy_engine import ProfilePolicyEngine  # noqa: E402
from fvk.streamable_http import (  # noqa: E402
    MCP_HTTP_PROTOCOL_VERSION,
    StreamableHTTPConfig,
    StreamableHTTPHandler,
    _BoundedThreadingHTTPServer,
)


def _percentile(samples: List[float], percentile: float) -> float:
    if not samples:
        return 0.0
    ordered = sorted(samples)
    index = max(0, min(len(ordered) - 1, int((len(ordered) * percentile + 0.999999) - 1)))
    return ordered[index]


def _latency_summary(samples_ms: List[float]) -> Dict[str, Any]:
    return {
        "samples": len(samples_ms),
        "p50_ms": round(_percentile(samples_ms, 0.50), 4),
        "p95_ms": round(_percentile(samples_ms, 0.95), 4),
        "max_ms": round(max(samples_ms, default=0.0), 4),
        "mean_ms": round(statistics.mean(samples_ms), 4) if samples_ms else 0.0,
    }


def _measure_memory(function: Callable[[], Dict[str, Any]]) -> Dict[str, Any]:
    tracemalloc.start()
    try:
        result = function()
        current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    result["tracemalloc_current_bytes"] = current
    result["tracemalloc_peak_bytes"] = peak
    return result


def benchmark_policy(iterations: int) -> Dict[str, Any]:
    engine = ProfilePolicyEngine({
        "agents": ["codex", "reviewer-*"],
        "allow_tools": ["read_*", "search_*", "list_*"],
        "deny_tools": ["read_private_*", "*delete*"],
        "allow_resources": ["file:///workspace/docs/*"],
        "deny_resources": ["*secret*"],
        "allow_prompts": ["review_*", "summarize_*"],
        "deny_prompts": ["*_admin"],
    })

    def run() -> Dict[str, Any]:
        for _ in range(100):
            engine.evaluate_tool("read_file")
        timings: List[float] = []
        allowed = denied = 0
        for index in range(iterations):
            target = "read_file" if index % 4 else "delete_workspace"
            started = time.perf_counter_ns()
            result = engine.evaluate_tool(target)
            timings.append((time.perf_counter_ns() - started) / 1_000_000.0)
            if result.decision == "allow":
                allowed += 1
            else:
                denied += 1
        return {
            "path": "ProfilePolicyEngine.evaluate_tool (in-process; no I/O)",
            **_latency_summary(timings),
            "operations_per_second": round(iterations / (sum(timings) / 1000.0), 2) if timings else 0.0,
            "allowed": allowed,
            "denied": denied,
        }

    return run()


def _receipt_metadata(context: ActionLedgerContext) -> Dict[str, Any]:
    return {
        "principal": "benchmark-agent",
        "task_id": "benchmark-task",
        "session_id": "benchmark-session",
        "server_id": "benchmark-server",
        "method": "tools/call",
        "target": "read_file",
        "policy_sha256": context.policy_sha256,
        "lease_id": "c" * 32,
        "lease_sha256": "d" * 64,
        "lease_expires_at": int(time.time()) + 3600,
        "delegation_parent_lease_ids": [],
        "delegation_parent_lease_digests": [],
        "approval_provider_id": None,
        "approval_id": None,
        "approver_uid": None,
        "approved_at": None,
        "descriptor_sha256": "e" * 64,
        "decision": "allow",
        "reason": "capability_lease_allow",
        "matched_rule": "read_file",
    }


def benchmark_action_ledger(actions: int) -> Dict[str, Any]:
    import fvk.action_ledger as ledger_module

    if ledger_module.fcntl is None or os.name != "posix":
        raise RuntimeError("action receipt benchmark requires a POSIX local filesystem")

    append_timings: List[float] = []
    verify_ms = 0.0
    receipt_bytes = 0
    checkpoint_count = 0

    with tempfile.TemporaryDirectory(prefix="ledger-") as temporary:
        root = Path(temporary)
        store = root / "operator-store"
        (store / ledger_module.ACTION_LEDGER_RECORDS).mkdir(parents=True, mode=0o700)
        (store / ledger_module.ACTION_LEDGER_CHECKPOINTS).mkdir(mode=0o700)
        socket_temporary = tempfile.TemporaryDirectory(dir=str(Path.home()), prefix="sock-")
        shared = Path(socket_temporary.name)
        os.chmod(shared, 0o2750)
        uid = os.geteuid()
        gid = os.getegid()
        context = ActionLedgerContext(
            store_dir=store,
            policy_store=root / "trusted-policy",
            capability_store=root / "capability-store",
            project_root=root,
            operator_uid=uid,
            operator_gid=gid,
            gateway_uid=uid + 101,
            agent_uid=uid + 102,
            server_uid=uid + 103,
            policy_sha256="a" * 64,
            capability_manifest_sha256="b" * 64,
            key=b"K" * 32,
            manifest={},
        )
        socket_path = shared / "action-ledger.sock"
        server: Any = None
        thread: Any = None
        with mock.patch.object(ledger_module, "load_action_ledger_context", return_value=context):
            server = ActionLedgerServer(store, root, socket_path)
        def peer_credentials(connection):
            if connection.getsockname():
                return context.gateway_uid, context.operator_gid, None
            return context.operator_uid, context.operator_gid, None

        try:
            with mock.patch.object(ledger_module, "_peer_credentials", side_effect=peer_credentials):
                server.start()
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                client = ActionLedgerClient(
                    socket_path, uid, gid, context.gateway_uid, context.agent_uid, context.server_uid,
                    context.policy_sha256, context.capability_manifest_sha256, timeout_seconds=10.0,
                )
                metadata = _receipt_metadata(context)
                # Exclude first connection's hello handshake from per-action timings.
                client.verify_peer()
                for index in range(actions):
                    action_id = "{0:032x}".format(index + 1)
                    request = {"method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "/workspace/docs/README.md"}}}
                    response = {"jsonrpc": "2.0", "id": index + 1, "result": {"content": [{"type": "text", "text": "synthetic measured response"}]}}
                    started = time.perf_counter_ns()
                    intent = client.record_intent(action_id, metadata, request)
                    outcome = client.record_outcome(action_id, "completed", response, 1)
                    append_timings.append((time.perf_counter_ns() - started) / 1_000_000.0)
                    if not intent.get("committed") or not outcome.get("committed"):
                        raise RuntimeError("action ledger did not commit synthetic benchmark records")
            verify_started = time.perf_counter_ns()
            with mock.patch.object(ledger_module, "load_action_ledger_context", return_value=context):
                report = verify_action_ledger(store, root)
            verify_ms = (time.perf_counter_ns() - verify_started) / 1_000_000.0
            if not report.get("valid") or report.get("records") != actions * 2 or report.get("checkpoints") != actions * 2:
                raise RuntimeError("action receipt benchmark verification failed")
            receipt_bytes = sum(path.stat().st_size for path in (store / ledger_module.ACTION_LEDGER_RECORDS).glob("*.json"))
            checkpoint_count = report["checkpoints"]
        finally:
            if server is not None:
                server.close()
            if thread is not None:
                thread.join(timeout=3)
            socket_temporary.cleanup()

    return {
        "path": "operator ActionLedgerClient over local Unix socket; intent + outcome + per-record checkpoints",
        **_latency_summary(append_timings),
        "actions": actions,
        "receipts": actions * 2,
        "checkpoints": checkpoint_count,
        "receipt_bytes": receipt_bytes,
        "verify_all_ms": round(verify_ms, 4),
    }


def benchmark_http(iterations: int) -> Dict[str, Any]:

    with tempfile.TemporaryDirectory(prefix="http-") as temporary:
        root = Path(temporary)
        config = StreamableHTTPConfig(
            command=(sys.executable, "-c", "pass"),
            project_root=root,
            agent_id="benchmark-agent",
            profile_name=None,
            session_id="benchmark-session",
            trusted_policy_store=root / "trusted-policy",
            trusted_policy_sha256="a" * 64,
            capability_store=root / "capability-store",
            capability_lease_id="b" * 32,
            capability_state_dir=root / "state",
            task_id="benchmark-task",
            server_id="benchmark-server",
            agent_uid=os.geteuid() + 102,
            server_uid=os.geteuid() + 103,
            approval_store=None,
            approval_timeout_seconds=120,
            action_ledger_socket=root / "action-ledger.sock",
            tool_descriptor_store=root / "descriptor-store",
            bind="127.0.0.1",
            port=0,
            allowed_hosts=("127.0.0.1",),
            request_timeout=5.0,
            max_request_timeout=30.0,
        )
        config.validate()
        server = _BoundedThreadingHTTPServer((config.bind, config.port), StreamableHTTPHandler, config)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        server_thread_started = False
        timings: List[float] = []
        request_ids = 0

        def fake_proxy(handler, request, stdout, cancel_event):
            payload = {
                "jsonrpc": "2.0",
                "id": request.request_id,
                "result": {"resultType": "complete", "tools": [], "ttlMs": 0, "cacheScope": "private"},
            }
            stdout.write((json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8"))
            return 0

        params = {
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": MCP_HTTP_PROTOCOL_VERSION,
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": {"name": "FVK-Benchmark", "version": "1.19.0"},
            }
        }
        body = (json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": params}, separators=(",", ":")) + "\n").encode("utf-8")
        timings_bytes = 0
        try:
            with mock.patch.object(StreamableHTTPHandler, "_run_proxy", fake_proxy):
                thread.start()
                server_thread_started = True
                host, port = server.server_address[:2]
                for index in range(5 + iterations):
                    request_id = index + 1
                    params_copy = dict(params)
                    request_body = (json.dumps({"jsonrpc": "2.0", "id": request_id, "method": "tools/list", "params": params_copy}, separators=(",", ":")) + "\n").encode("utf-8")
                    connection = http.client.HTTPConnection(host, port, timeout=5.0)
                    started = time.perf_counter_ns()
                    connection.request(
                        "POST", config.endpoint, body=request_body,
                        headers={
                            "Content-Type": "application/json",
                            "Accept": "application/json, text/event-stream",
                            "MCP-Protocol-Version": MCP_HTTP_PROTOCOL_VERSION,
                            "Mcp-Method": "tools/list",
                        },
                    )
                    response = connection.getresponse()
                    payload = response.read()
                    elapsed = (time.perf_counter_ns() - started) / 1_000_000.0
                    connection.close()
                    if response.status != 200:
                        raise RuntimeError("HTTP transport benchmark returned status {0}".format(response.status))
                    decoded = json.loads(payload.decode("utf-8"))
                    if decoded.get("id") != request_id:
                        raise RuntimeError("HTTP transport benchmark response correlation failed")
                    if index >= 5:
                        timings.append(elapsed)
                        timings_bytes += len(request_body) + len(payload)
                    request_ids += 1
        finally:
            server.shutdown()
            server.server_close()
            if server_thread_started:
                thread.join(timeout=3)

    return {
        "path": "real loopback HTTP/1.1 framing, request validation, worker dispatch and response serialization; upstream proxy stubbed",
        **_latency_summary(timings),
        "requests": len(timings),
        "request_body_bytes": len(body),
        "mean_request_plus_response_bytes": round(timings_bytes / len(timings)) if timings else 0,
        "requests_per_second": round(len(timings) / (sum(timings) / 1000.0), 2) if timings else 0.0,
    }


def run_benchmark(policy_iterations: int, ledger_actions: int, http_iterations: int) -> Dict[str, Any]:
    if not 100 <= policy_iterations <= 1_000_000:
        raise ValueError("policy iterations must be between 100 and 1000000")
    if not 1 <= ledger_actions <= 500:
        raise ValueError("ledger actions must be between 1 and 500")
    if not 5 <= http_iterations <= 2_000:
        raise ValueError("HTTP iterations must be between 5 and 2000")
    policy_memory = _measure_memory(lambda: benchmark_policy(policy_iterations))
    policy = benchmark_policy(policy_iterations)
    policy["tracemalloc_current_bytes"] = policy_memory["tracemalloc_current_bytes"]
    policy["tracemalloc_peak_bytes"] = policy_memory["tracemalloc_peak_bytes"]
    policy["memory_measurement_repeat"] = "separate untimed repeat"

    ledger_memory = _measure_memory(lambda: benchmark_action_ledger(ledger_actions))
    ledger = benchmark_action_ledger(ledger_actions)
    ledger["tracemalloc_current_bytes"] = ledger_memory["tracemalloc_current_bytes"]
    ledger["tracemalloc_peak_bytes"] = ledger_memory["tracemalloc_peak_bytes"]
    ledger["memory_measurement_repeat"] = "separate untimed repeat"

    http_memory = _measure_memory(lambda: benchmark_http(http_iterations))
    http = benchmark_http(http_iterations)
    http["tracemalloc_current_bytes"] = http_memory["tracemalloc_current_bytes"]
    http["tracemalloc_peak_bytes"] = http_memory["tracemalloc_peak_bytes"]
    http["memory_measurement_repeat"] = "separate untimed repeat"

    return {
        "benchmark": "forgottenvaultkeys-v2-ops-microbench-v1",
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "policy": policy,
        "action_ledger": ledger,
        "http_transport": http,
        "limitations": [
            "Synthetic local microbenchmarks, not production repository or traffic distributions.",
            "Policy path measures the in-process v1 ProfilePolicyEngine only; it excludes config loading and transport.",
            "Action receipt path uses the real local Unix-socket, HMAC, fsync/checkpoint and verification code but simulates peer UID values in-process because the benchmark runs as one OS identity.",
            "HTTP path uses a real loopback HTTP server and real FVK request validation/framing/serialization but replaces the upstream proxy with a deterministic stub; it excludes TLS, OAuth introspection, provider startup, upstream process launch and remote network conditions.",
            "Tracemalloc peak is captured in a separate untimed repeat so instrumentation does not distort the reported latency samples; it still excludes complete RSS, kernel socket buffers, external provider processes and deployment-wide memory.",
            "No hard performance SLA is defined; compare repeated runs on the target deployment before choosing budgets.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy-iterations", type=int, default=20_000)
    parser.add_argument("--ledger-actions", type=int, default=15)
    parser.add_argument("--http-iterations", type=int, default=50)
    parser.add_argument("--json", type=Path, help="Optional JSON report path")
    args = parser.parse_args()
    report = run_benchmark(args.policy_iterations, args.ledger_actions, args.http_iterations)
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
