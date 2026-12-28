"""Regression tests for FVK v1.1 explainability and suppression governance."""

import contextlib
import io
import json
import tempfile
import unittest
from datetime import date
from pathlib import Path

from fvk.config import FVKConfigError, load_config, parse_toml_fallback
from fvk.explain import explain_finding, explain_why_not
from fvk.policy import audit_suppressions, filter_suppressions
from fvk.scanner import main, scan_file


class TestV11Governance(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
        return path

    @staticmethod
    def suppression(fingerprint, expires="2027-06-30", reason="Documented synthetic test fixture"):
        return {
            "fingerprint": fingerprint,
            "reason": reason,
            "owner": "platform-security",
            "expires": expires,
        }

    def config_text(self, *suppressions):
        text = "[scan]\nworkers = 1\n"
        for suppression in suppressions:
            text += (
                "\n[[suppressions]]\n"
                'fingerprint = "{fingerprint}"\n'
                'reason = "{reason}"\n'
                'owner = "{owner}"\n'
                'expires = "{expires}"\n'
            ).format(**suppression)
        return text

    def test_fallback_toml_supports_suppression_array_tables(self):
        first = self.suppression("a" * 64)
        second = self.suppression("b" * 64, expires="2027-09-30")
        text = self.config_text(first, second)
        parsed = parse_toml_fallback(text)
        self.assertEqual(len(parsed["suppressions"]), 2)
        self.write(".fvk.toml", text)
        loaded = load_config(self.root)
        self.assertEqual(loaded["suppressions"], [first, second])

    def test_suppression_config_rejects_missing_fields_bad_hash_date_and_duplicates(self):
        invalid = [
            '[[suppressions]]\nfingerprint = "' + "a" * 64 + '"\nreason = "fixture"\nowner = "team"\n',
            self.config_text(self.suppression("A" * 64)),
            self.config_text(self.suppression("a" * 64, expires="2027-02-30")),
            self.config_text(self.suppression("a" * 64)) + "\n" + self.config_text(self.suppression("a" * 64)),
        ]
        for content in invalid:
            self.write(".fvk.toml", content)
            with self.assertRaises(FVKConfigError):
                load_config(self.root)

    def test_only_unexpired_suppressions_hide_findings(self):
        finding = {"fingerprint": "a" * 64, "rule_id": "FVK-003"}
        future = self.suppression("a" * 64, expires="2026-12-29")
        expired = self.suppression("a" * 64, expires="2026-12-27")
        same_day = self.suppression("a" * 64, expires="2026-12-28")
        self.assertEqual(filter_suppressions([finding], [future], as_of=date(2026, 12, 28)), [])
        self.assertEqual(filter_suppressions([finding], [same_day], as_of=date(2026, 12, 28)), [])
        self.assertEqual(filter_suppressions([finding], [expired], as_of=date(2026, 12, 28)), [finding])

    def test_policy_audit_reports_expired_expiring_and_stale(self):
        findings = [{"fingerprint": "a" * 64}]
        entries = [
            self.suppression("a" * 64, expires="2026-12-30"),
            self.suppression("b" * 64, expires="2026-12-27"),
            self.suppression("c" * 64, expires="2027-06-30"),
        ]
        report = audit_suppressions(findings, entries, as_of=date(2026, 12, 28), warning_days=30)
        self.assertEqual(report["summary"], {"active": 0, "expiring": 1, "expired": 1, "stale": 1})
        self.assertEqual(report["exit_code"], 1)
        self.assertEqual(
            [item["status"] for item in report["suppressions"]],
            ["expiring", "expired", "stale"],
        )
        strict_report = audit_suppressions(
            findings,
            [entries[0], entries[2]],
            as_of=date(2026, 12, 28),
            warning_days=30,
            strict=True,
        )
        self.assertEqual(strict_report["exit_code"], 1)
        self.assertNotIn("fingerprint", repr(report))

    def test_finding_evidence_is_structured_and_contains_no_candidate_value(self):
        token = "x9K2mP8vQ4zL7wR1nB6jT3yF5hD0cG8s"  # fvk:ignore reason="synthetic test token fixture"
        path = self.write("settings.py", 'API_TOKEN = "' + token + '"\n')
        findings = scan_file(path, project_root=self.root)
        entropy_finding = next(item for item in findings if item["rule_id"] == "FVK-ENT")
        self.assertEqual(entropy_finding["finding_id"], entropy_finding["fingerprint"][:12])
        self.assertEqual(entropy_finding["evidence"]["kind"], "statistical_entropy_markov")
        self.assertEqual(entropy_finding["evidence"]["provider_prefix"], None)
        self.assertGreater(entropy_finding["evidence"]["signals"]["length_normalized_entropy"], 0.7)
        self.assertNotIn(token, repr(entropy_finding["evidence"]))
        explained = explain_finding(entropy_finding)
        self.assertEqual(explained["id"], entropy_finding["finding_id"])
        self.assertIn("rotate", explained["recommendation"].lower())
        self.assertNotIn(token, json.dumps(explained))

    def test_explain_finds_current_finding_by_short_id(self):
        token = "x9K2mP8vQ4zL7wR1nB6jT3yF5hD0cG8s"  # fvk:ignore reason="synthetic test token fixture"
        self.write(".fvk.toml", "[scan]\nworkers = 1\n")
        source = self.write("src/service.py", 'API_TOKEN = "' + token + '"\n')
        finding = next(item for item in scan_file(source, project_root=self.root) if item["rule_id"] == "FVK-ENT")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            with self.assertRaises(SystemExit) as status:
                main(["explain", finding["finding_id"], str(self.root), "--json"])
        self.assertEqual(status.exception.code, 0)
        payload = json.loads(output.getvalue())
        self.assertEqual(payload["id"], finding["finding_id"])
        self.assertIn("evidence", payload)
        self.assertNotIn(token, output.getvalue())

        # File-level explanation must preserve the same repository-relative path as a full scan.
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            with self.assertRaises(SystemExit) as status:
                main(["explain", finding["finding_id"], str(source), "--root", str(self.root), "--json"])
        self.assertEqual(status.exception.code, 0)
        self.assertEqual(json.loads(output.getvalue())["id"], finding["finding_id"])

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            with self.assertRaises(SystemExit) as status:
                main(["explain", finding["finding_id"], str(source), "--json"])
        self.assertEqual(status.exception.code, 0)
        self.assertEqual(json.loads(output.getvalue())["location"]["file"], "src/service.py")

    def test_why_not_explains_inline_ignore_and_binary_files(self):
        ignored = self.write("fixture.py", 'API_TOKEN = "syntheticfixture"  # fvk:ignore reason="test fixture"\n')
        report = explain_why_not(ignored, self.root, load_config(self.root))
        self.assertEqual(report["status"], "inline_ignore_present")
        self.assertEqual(report["inline_ignored_lines"], [1])
        self.assertEqual(report["inline_ignore_reason_lines"], [1])
        no_reason = self.write("ignored_without_reason.py", 'API_TOKEN = "syntheticfixture"  # fvk:ignore\n')
        no_reason_report = explain_why_not(no_reason, self.root, load_config(self.root))
        self.assertEqual(no_reason_report["inline_ignore_missing_reason_lines"], [1])
        binary = self.write("blob.dat", b"PASSWORD='x'\x00\xff")
        binary_report = explain_why_not(binary, self.root, load_config(self.root))
        self.assertEqual(binary_report["status"], "binary_nul_byte")  # fvk:ignore reason="static scan status label fixture"

    def test_why_not_identifies_policy_and_baseline_suppressions(self):
        token = "x9K2mP8vQ4zL7wR1nB6jT3yF5hD0cG8s"  # fvk:ignore reason="synthetic test token fixture"
        source = self.write("service.py", 'API_TOKEN = "' + token + '"\n')
        findings = scan_file(source, project_root=self.root)
        suppressions = [self.suppression(item["fingerprint"]) for item in findings]
        self.write(".fvk.toml", self.config_text(*suppressions))
        policy_report = explain_why_not(source, self.root, load_config(self.root), as_of=date(2026, 12, 28))
        self.assertEqual(policy_report["status"], "findings_suppressed")
        self.assertTrue(all(item["hidden_by"] == "policy_suppression" for item in policy_report["suppressed_findings"]))

        # Expired exceptions must not hide the same results; a baseline still may.
        expired = [self.suppression(item["fingerprint"], expires="2026-12-27") for item in findings]
        self.write(".fvk.toml", self.config_text(*expired))
        expired_report = explain_why_not(source, self.root, load_config(self.root), as_of=date(2026, 12, 28))
        self.assertEqual(expired_report["status"], "findings_detected")
        (self.root / ".fvk-baseline.json").write_text(
            json.dumps({"schema_version": 1, "algorithm": "sha256", "fingerprints": [item["fingerprint"] for item in findings]}),
            encoding="utf-8",
        )
        baseline_report = explain_why_not(source, self.root, load_config(self.root), as_of=date(2026, 12, 28))
        self.assertEqual(baseline_report["status"], "findings_suppressed")
        self.assertEqual(baseline_report["suppressed_findings"][0]["hidden_by"], "baseline")

    def test_policy_audit_cli_and_expired_policy_do_not_hide_new_finding(self):
        token = "x9K2mP8vQ4zL7wR1nB6jT3yF5hD0cG8s"  # fvk:ignore reason="synthetic test token fixture"
        source = self.write("service.py", 'API_TOKEN = "' + token + '"\n')
        finding = next(item for item in scan_file(source, project_root=self.root) if item["rule_id"] == "FVK-ENT")
        self.write(".fvk.toml", self.config_text(self.suppression(finding["fingerprint"], expires="2026-12-27")))

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            with self.assertRaises(SystemExit) as status:
                main(["policy", "audit", str(self.root), "--json"])
        self.assertEqual(status.exception.code, 1)
        self.assertEqual(json.loads(output.getvalue())["summary"]["expired"], 1)

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            with self.assertRaises(SystemExit) as status:
                main([str(self.root), "--json", "--no-baseline"])
        self.assertEqual(status.exception.code, 1)
        self.assertIn(finding["finding_id"], output.getvalue())
        self.assertNotIn(token, output.getvalue())

    def test_why_not_reports_exclusion_reasons_and_file_limits(self):
        ignored_dir = self.write(".mycodex/supervisor.log", 'API_TOKEN = "syntheticmetadatafixture"\n')  # fvk:ignore reason="synthetic scanner exclusion fixture"
        report = explain_why_not(ignored_dir, self.root, load_config(self.root))
        self.assertEqual(report["status"], "excluded_directory")

        binary = self.write("image.png", b"\x89PNG\x00")
        self.assertEqual(explain_why_not(binary, self.root, load_config(self.root))["status"], "known_binary_extension")
        empty = self.write("empty.py", "")
        self.assertEqual(explain_why_not(empty, self.root, load_config(self.root))["status"], "empty_file")
        invalid_utf8 = self.write("invalid.py", b"\xff\xfe")
        self.assertEqual(explain_why_not(invalid_utf8, self.root, load_config(self.root))["status"], "non_utf8_file")

        self.write(".fvk.toml", "[scan]\nmax_file_size = 4\n")
        oversized = self.write("large.py", "VALUE = 12345\n")
        self.assertEqual(explain_why_not(oversized, self.root, load_config(self.root))["status"], "file_too_large")

    def test_scan_directory_skips_local_workstate_directory(self):
        metadata = self.write(".workstate/WORKLOG.md", "PASSWORD = \"synthetic-workstate-fixture\"\n")
        from fvk.scanner import scan_directory

        findings = scan_directory(self.root)
        self.assertFalse(any(item["file"] == str(metadata) for item in findings))
        report = explain_why_not(metadata, self.root, load_config(self.root))
        self.assertEqual(report["status"], "excluded_directory")

    def test_scan_directory_skips_container_metadata_directory(self):
        metadata = self.write(".mycodex/supervisor.log", 'API_TOKEN = "syntheticmetadatafixture"\n')  # fvk:ignore reason="synthetic scanner exclusion fixture"
        from fvk.scanner import scan_directory

        findings = scan_directory(self.root)
        self.assertFalse(any(item["file"] == str(metadata) for item in findings))

    def test_root_cli_help_lists_governance_commands(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            with self.assertRaises(SystemExit) as status:
                main(["--help"])
        self.assertEqual(status.exception.code, 0)
        self.assertIn("explain <finding-id>", output.getvalue())
        self.assertIn("policy audit", output.getvalue())

    def test_why_not_cli_returns_secret_safe_json(self):
        source = self.write("plain.py", "VALUE = 1\n")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            with self.assertRaises(SystemExit) as status:
                main(["explain", "--why-not", str(source), "--root", str(self.root), "--json"])
        self.assertEqual(status.exception.code, 0)
        report = json.loads(output.getvalue())
        self.assertEqual(report["status"], "scanned_no_findings")
        self.assertIn("does not prove", report["disclaimer"])


if __name__ == "__main__":
    unittest.main()
