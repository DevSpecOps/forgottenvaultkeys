"""Compare in-memory scanning with full local Agent Guard inspection overhead."""

from __future__ import annotations

import argparse
import tempfile
from pathlib import Path

from fvk.agent_guard import inspect_agent_payload, verify_agent_audit_log
from fvk.scanner import scan_content

PAYLOAD = (
    '{"tool":"read_file","arguments":{"path":"src/service.py",'
    '"purpose":"review implementation and summarize behavior"}}'
)


def run_scan(iterations: int) -> None:
    for _ in range(iterations):
        findings = scan_content(PAYLOAD, display_path="agent_guard_benchmark.json", project_root=Path.cwd())
        if findings:
            raise SystemExit("The harmless benchmark fixture unexpectedly triggered a detector")


def run_guard(iterations: int) -> None:
    with tempfile.TemporaryDirectory(prefix="fvk-agent-guard-bench-") as directory:
        root = Path(directory)
        for _index in range(iterations):
            report = inspect_agent_payload(
                PAYLOAD,
                stage="tool_arguments",
                agent_id="benchmark",
                session_id="hyperfine-run",
                project_root=root,
            )
            if report["blocked"] or report["finding_count"]:
                raise SystemExit("The harmless benchmark fixture unexpectedly triggered a detector")
        verified = verify_agent_audit_log(root)
        if not verified["valid"] or verified["events"] != iterations:
            raise SystemExit("Benchmark audit ledger did not verify")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("scan", "guard"))
    parser.add_argument("--iterations", type=int, default=25)
    args = parser.parse_args()
    if args.iterations < 1 or args.iterations > 1_000:
        parser.error("--iterations must be between 1 and 1000")
    if args.mode == "scan":
        run_scan(args.iterations)
    else:
        run_guard(args.iterations)
    print("PASS: {0} iterations ({1})".format(args.iterations, args.mode))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
