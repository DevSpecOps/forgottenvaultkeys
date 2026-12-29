"""CLI integration tests for the isolated policy-v2 command namespace."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict
from unittest import mock

from fvk.policy_trust_v2 import _require_linux as require_linux_trust_root
from fvk.policy_v2 import PolicyV2Error, require_v2_runtime

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = ROOT / "docs" / "policy-v2-contract.md"


def policy_example() -> Dict[str, Any]:
    match = re.search(r"```json\s*(\{.*?\})\s*```", CONTRACT.read_text(encoding="utf-8"), re.DOTALL)
    if match is None:
        raise AssertionError("policy-v2 contract has no JSON example")
    return json.loads(match.group(1))


def run_cli(*arguments: str) -> subprocess.CompletedProcess:
    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(ROOT) + os.pathsep + environment.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "fvk.scanner", "policy", "v2", *arguments],
        cwd=str(ROOT),
        env=environment,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


class PolicyV2CLITests(unittest.TestCase):
    def test_v2_runtime_gate_rejects_python_310_and_older(self) -> None:
        with mock.patch("fvk.policy_v2.sys.version_info", (3, 10, 99)):
            with self.assertRaisesRegex(PolicyV2Error, "Python 3.11"):
                require_v2_runtime()

    def test_trust_root_api_enforces_v2_python_runtime_before_platform_checks(self) -> None:
        with mock.patch("fvk.policy_trust_v2.sys.version_info", (3, 10, 99)):
            with self.assertRaisesRegex(PolicyV2Error, "Python 3.11"):
                require_linux_trust_root()

    @unittest.skipUnless(sys.version_info >= (3, 11), "v2 CLI runtime contract starts at Python 3.11")
    def test_validate_compile_verify_cli_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "policy.json"
            compiled = Path(directory) / "compiled.json"
            source.write_text(json.dumps(policy_example(), ensure_ascii=False), encoding="utf-8")

            validated = run_cli("validate", str(source), "--json")
            self.assertEqual(validated.returncode, 0, validated.stderr)
            validation = json.loads(validated.stdout)
            self.assertTrue(validation["valid"])
            self.assertEqual(validation["schema"], "fvk.policy-validation.v2")

            compiled_run = run_cli("compile", str(source), "--out", str(compiled), "--json")
            self.assertEqual(compiled_run.returncode, 0, compiled_run.stderr)
            compile_report = json.loads(compiled_run.stdout)
            self.assertTrue(compile_report["valid"])
            self.assertTrue(compiled.is_file())

            verified = run_cli(
                "verify", str(compiled), "--expected-digest", compile_report["policy_sha256"], "--json"
            )
            self.assertEqual(verified.returncode, 0, verified.stderr)
            verification = json.loads(verified.stdout)
            self.assertTrue(verification["valid"])
            self.assertFalse(verification["source_bytes_verified"])

    @unittest.skipUnless(sys.version_info >= (3, 11), "v2 CLI runtime contract starts at Python 3.11")
    def test_compile_cli_refuses_existing_destination_without_modifying_it(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "policy.json"
            output = Path(directory) / "compiled.json"
            source.write_text(json.dumps(policy_example()), encoding="utf-8")
            output.write_bytes(b"operator-owned-existing-content")
            before = output.read_bytes()
            result = run_cli("compile", str(source), "--out", str(output), "--json")
            self.assertEqual(result.returncode, 2)
            self.assertFalse(json.loads(result.stdout)["valid"])
            self.assertEqual(output.read_bytes(), before)

    @unittest.skipUnless(sys.version_info >= (3, 11), "v2 CLI runtime contract starts at Python 3.11")
    def test_explain_cli_returns_a_decision_without_echoing_arguments(self) -> None:
        policy = policy_example()
        policy["rules"][0]["actions"][0]["constraints"] = {
            "allowed_keys": ["path"],
            "required_keys": ["path"],
            "properties": {"path": {"op": "path_prefix", "value": "/workspace/docs"}},
        }
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "policy.json"
            arguments = Path(directory) / "arguments.json"
            source.write_text(json.dumps(policy), encoding="utf-8")
            arguments.write_text(json.dumps({"path": "/workspace/docs/private-name.md"}), encoding="utf-8")
            result = run_cli(
                "explain", str(source),
                "--principal", "agent:review",
                "--server", "mcp:workspace-files",
                "--method", "tools/call",
                "--target", "read_file",
                "--arguments-file", str(arguments),
                "--json",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report["decision"], "allow")
            self.assertFalse(report["arguments_included"])
            self.assertNotIn("private-name.md", result.stdout)

    @unittest.skipUnless(sys.version_info >= (3, 11), "v2 CLI runtime contract starts at Python 3.11")
    def test_v2_help_is_scoped_below_existing_policy_namespace(self) -> None:
        result = subprocess.run(
            [sys.executable, "-m", "fvk.scanner", "policy", "v2", "--help"],
            cwd=str(ROOT), capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        for command in ("validate", "compile", "verify", "explain", "test", "trust"):
            self.assertIn(command, result.stdout)

    @unittest.skipUnless(sys.version_info >= (3, 11), "v2 CLI runtime contract starts at Python 3.11")
    def test_v2_trust_help_exposes_install_and_verify_pins(self) -> None:
        result = subprocess.run(
            [sys.executable, "-m", "fvk.scanner", "policy", "v2", "trust", "--help"],
            cwd=str(ROOT), capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("install", result.stdout)
        self.assertIn("verify", result.stdout)
        install = subprocess.run(
            [sys.executable, "-m", "fvk.scanner", "policy", "v2", "trust", "install", "--help"],
            cwd=str(ROOT), capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(install.returncode, 0, install.stderr)
        for option in ("--compiled", "--store", "--root", "--expected-policy-digest", "--agent-uid", "--owner-uid", "--operator-gid"):
            self.assertIn(option, install.stdout)
        verify = subprocess.run(
            [sys.executable, "-m", "fvk.scanner", "policy", "v2", "trust", "verify", "--help"],
            cwd=str(ROOT), capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(verify.returncode, 0, verify.stderr)
        for option in ("--store", "--root", "--expected-policy-digest", "--expected-store-digest", "--agent-uid"):
            self.assertIn(option, verify.stdout)



if __name__ == "__main__":
    unittest.main()
