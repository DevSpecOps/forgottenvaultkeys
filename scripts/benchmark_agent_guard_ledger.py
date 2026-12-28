#!/usr/bin/env python3
"""Measure append/verification cost as a local Agent Guard ledger grows."""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import sys
import tempfile
import time
from pathlib import Path
from typing import Dict, List

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from fvk.agent_guard import inspect_agent_payload, verify_agent_audit_log  # noqa: E402


def benchmark(events: int) -> Dict[str, object]:
    append_ms: List[float] = []
    with tempfile.TemporaryDirectory(prefix="fvk-ledger-bench-") as temporary:
        root = Path(temporary)
        started = time.perf_counter()
        for index in range(events):
            event_started = time.perf_counter()
            inspect_agent_payload(
                "synthetic harmless benchmark event {0}".format(index),
                stage="tool_result",
                agent_id="ledger-benchmark",
                session_id="local-run",
                project_root=root,
            )
            append_ms.append((time.perf_counter() - event_started) * 1000.0)
        append_total_ms = (time.perf_counter() - started) * 1000.0

        verify_started = time.perf_counter()
        report = verify_agent_audit_log(root)
        verify_ms = (time.perf_counter() - verify_started) * 1000.0
        if not report.get("valid") or report.get("events") != events:
            raise RuntimeError("Ledger benchmark verification failed: {0}".format(report))
        ledger_bytes = (root / ".fvk-cache" / "agent-guard.jsonl").stat().st_size

    return {
        "events": events,
        "size_bytes": ledger_bytes,
        "total_ms": round(append_total_ms, 3),
        "mean_ms": round(statistics.mean(append_ms), 3),
        "median_ms": round(statistics.median(append_ms), 3),
        "p95_ms": round(sorted(append_ms)[max(0, int(len(append_ms) * 0.95) - 1)], 3),
        "verify_ms": round(verify_ms, 3),
        "rate_eps": round(events / (append_total_ms / 1000.0), 2),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sizes", default="10,25,50,100", help="Comma-separated event-count sizes")
    parser.add_argument("--out", type=Path, help="Optional JSON output path")
    args = parser.parse_args()

    try:
        sizes = sorted({int(item.strip()) for item in args.sizes.split(",")})
    except ValueError as exc:
        parser.error("--sizes must contain positive comma-separated integers")
        raise exc
    if not sizes or any(size < 1 or size > 10_000 for size in sizes):
        parser.error("--sizes values must be between 1 and 10000")

    report = {
        "benchmark": "fvk-agent-guard-ledger-v1",
        "python": platform.python_version(),
        "platform": platform.platform(),
        "notes": "Local synthetic microbenchmark; each append verifies the existing complete active segment before writing.",
        "results": [benchmark(size) for size in sizes],
    }
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered, encoding="utf-8")
    print(rendered, end="")


if __name__ == "__main__":
    main()
