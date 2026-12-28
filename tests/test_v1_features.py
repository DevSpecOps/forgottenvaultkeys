"""Regression tests for the ForgottenVaultKeys v1.3, v1.2, v1.1 and v1.0 release features."""

import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from fvk.baseline import filter_baseline, load_baseline, write_baseline
from fvk.config import FVKConfigError, initialize_project, load_config, parse_toml_fallback
from fvk.diff_scanner import scan_git_diff
from fvk.ml_filter import (
    is_likely_secret,
    is_noise_token,
    length_normalized_entropy,
    markov_log_likelihood,
    strip_known_prefix,
)
from fvk.scanner import main, scan_directory, scan_file, shannon_entropy


class TestV1ReleaseFeatures(unittest.TestCase):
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

    def test_prefilter_rejects_uuid_and_git_sha_noise(self):
        self.assertTrue(is_noise_token("550e8400-e29b-41d4-a716-446655440000"))
        self.assertTrue(is_noise_token("a" * 40))
        self.assertTrue(is_noise_token("sha256:" + "b" * 64))
        self.assertFalse(is_noise_token("c" * 39))

    def test_known_prefix_is_removed_before_entropy_and_markov(self):
        payload = "x9K2mP8vQ4zL7wR1nB6jT3yF5hD0cG8s"  # fvk:ignore reason="synthetic detector fixture"
        self.assertEqual(strip_known_prefix("ghp_" + payload), payload)
        self.assertAlmostEqual(
            markov_log_likelihood("ghp_" + payload),
            markov_log_likelihood(payload),
        )
        self.assertTrue(is_likely_secret("ghp_" + payload, shannon_entropy(payload)))

    def test_length_normalized_entropy_uses_log2_length(self):
        token = "aB3dE6fG9hJ2"  # fvk:ignore reason="synthetic short-password fixture"
        self.assertAlmostEqual(length_normalized_entropy(token), 1.0)
        self.assertEqual(length_normalized_entropy("x"), 0.0)
        self.assertTrue(is_likely_secret(token, shannon_entropy(token)))


    def test_scanner_detects_short_high_entropy_dsn_value(self):
        token = "aB3dE6fG9hJ2"  # fvk:ignore reason="synthetic high-entropy DSN fixture"
        path = self.write("settings.py", 'DATABASE_DSN = "' + token + '"\n')
        findings = scan_file(path)
        self.assertTrue(any(item["rule_id"] == "FVK-ENT" for item in findings))
        self.assertNotIn(token, repr(findings))


    def test_ast_context_and_unquoted_env_token_detection(self):
        token = "x9K2mP8vQ4zL7wR1nB6jT3yF5hD0cG8s"  # fvk:ignore reason="synthetic AST context test"
        python_file = self.write("settings.py", 'settings = {"database_dsn": "' + token + '"}\n')
        findings = scan_file(python_file)
        self.assertTrue(any(item["rule_id"] == "FVK-ENT" for item in findings))
        self.assertNotIn(token, repr(findings))

        env_token = "ghp_" + "x9K2mP8vQ4zL7wR1nB6jT3yF5hD0cG8s"  # fvk:ignore reason="synthetic provider-token fixture"
        env_file = self.write(".env", "API_TOKEN=" + env_token + "\n")  # fvk:ignore reason="synthetic .env fixture"
        env_findings = scan_file(env_file)
        self.assertTrue(env_findings)
        self.assertNotIn(env_token, repr(env_findings))

    def test_binary_files_are_skipped(self):
        path = self.write("payload.txt", b"PASSWORD='should-not-be-read'\x00\xff")  # fvk:ignore reason="binary-skip fixture"
        self.assertEqual(scan_file(path), [])

    def test_lockfile_integrity_hashes_are_suppressed_but_other_rules_remain(self):
        content = '{"integrity": "sha512-' + ("A" * 44) + '"}\n'
        self.write("package-lock.json", content)
        findings = scan_directory(self.root)
        self.assertFalse(any(item["rule_id"] == "FVK-ENT" for item in findings))



    def test_lockfile_and_svg_prefilters_preserve_neighbouring_secrets(self):
        token = "x9K2mP8vQ4zL7wR1nB6jT3yF5hD0cG8s"  # fvk:ignore reason="synthetic neighbour-token fixture"
        lock_line = '{"integrity":"sha512-' + ("A" * 44) + '\", "api_token":"' + token + '\"}'
        lock = self.write("package-lock.json", lock_line + "\n")
        lock_findings = scan_file(lock)
        self.assertTrue(any(item["rule_id"] == "FVK-003" for item in lock_findings))
        self.assertNotIn(token, repr(lock_findings))

        svg_line = '<svg><path d="M0 0 L1024 512 ' + ("A" * 40) + '"/><metadata api_token="' + token + '"/></svg>'
        svg = self.write("assets/vector.svg", svg_line + "\n")
        svg_findings = scan_file(svg)
        self.assertTrue(any(item["rule_id"] == "FVK-003" for item in svg_findings))
        self.assertNotIn(token, repr(svg_findings))
        geometry = self.write("assets/geometry-only.svg", '<svg><path d="M0 0 L' + ("A" * 80) + '"/></svg>\n')
        self.assertEqual(scan_file(geometry), [])

    def test_lockfile_whitespace_integrity_and_typed_context(self):
        lock_line = "integrity sha512-" + ("A" * 44)
        self.write("yarn.lock", "some-package@^1.0.0:\n  " + lock_line + "\n")
        self.assertEqual(scan_file(self.root / "yarn.lock"), [])

        token = "aB3dE6fG9hJ2"  # fvk:ignore reason="synthetic typed context test"
        typed = self.write("typed.py", 'DATABASE_DSN: str = "' + token + '"\n')
        findings = scan_file(typed)
        self.assertTrue(any(item["rule_id"] == "FVK-ENT" for item in findings))

    def test_inline_ignore_directive_supports_reason(self):
        path = self.write("fixture.py", 'API_PASSWORD = "legacyfixturepass"  # fvk:ignore reason="test fixture"\n')
        self.assertEqual(scan_file(path), [])

    def test_toml_fallback_parser_and_config_validation(self):
        parsed = parse_toml_fallback(
            '[scan]\nworkers = 2\nexclude_dirs = [".git", "build"]\n'
            '[baseline]\npath = ".fvk-baseline.json"\n'
        )
        self.assertEqual(parsed["scan"]["workers"], 2)
        self.assertEqual(parsed["scan"]["exclude_dirs"], [".git", "build"])
        self.write(".fvk.toml", '[scan]\nworkers = 2\nexclude_dirs = [".git"]\n')
        config = load_config(self.root)
        self.assertEqual(config["scan"]["workers"], 2)
        self.write(".fvk.toml", '[scan]\nunknown_key = true\n')
        with self.assertRaises(FVKConfigError):
            load_config(self.root)


    def test_invalid_entropy_thresholds_are_rejected(self):
        self.write(".fvk.toml", '[scan]\nnormalized_entropy_threshold = 1.5\n')
        with self.assertRaises(FVKConfigError):
            load_config(self.root)
        self.write(".fvk.toml", '[scan]\nentropy_threshold = nan\n')
        with self.assertRaises(FVKConfigError):
            load_config(self.root)

    def test_init_creates_config_hook_and_cache_ignore(self):
        created = initialize_project(self.root)
        self.assertIn(".fvk.toml", created)
        self.assertIn(".pre-commit-config.yaml", created)
        hook_config = (self.root / ".pre-commit-config.yaml").read_text(encoding="utf-8")
        self.assertIn("rev: v1.1.0", hook_config)
        self.assertIn("pass_filenames: false", hook_config)
        self.assertIn(".fvk-cache/", (self.root / ".gitignore").read_text(encoding="utf-8"))
        with self.assertRaises(FVKConfigError):
            initialize_project(self.root)


    def test_init_appends_repos_to_existing_precommit_file(self):
        self.write(".pre-commit-config.yaml", "default_stages: [pre-commit]\n")
        initialize_project(self.root)
        text = (self.root / ".pre-commit-config.yaml").read_text(encoding="utf-8")
        self.assertIn("default_stages:", text)
        self.assertIn("repos:", text)
        self.assertIn("forgotten-vault-keys", text)


    def test_init_handles_empty_repos_array_without_duplicate_yaml_keys(self):
        self.write(".pre-commit-config.yaml", "repos: []\n")
        initialize_project(self.root)
        content = (self.root / ".pre-commit-config.yaml").read_text(encoding="utf-8")
        self.assertEqual(content.count("repos:"), 1)
        self.assertIn("forgotten-vault-keys", content)

    def test_baseline_contains_only_sha256_fingerprints_and_is_safe(self):
        secret_text = 'API_TOKEN = "this_is_a_dummy_secret_value"\n'  # fvk:ignore reason="baseline redaction fixture"
        self.write("config.py", secret_text)
        findings = scan_directory(self.root)
        self.assertTrue(findings)
        baseline_path = self.root / ".fvk-baseline.json"
        count = write_baseline(findings, baseline_path)
        self.assertEqual(count, len(findings))
        baseline_text = baseline_path.read_text(encoding="utf-8")
        self.assertNotIn("this_is_a_dummy_secret_value", baseline_text)
        payload = json.loads(baseline_text)
        self.assertEqual(set(payload), {"schema_version", "algorithm", "fingerprints"})
        self.assertTrue(all(len(item) == 64 for item in payload["fingerprints"]))
        self.assertEqual(len(filter_baseline(findings, load_baseline(baseline_path))), 0)
        with self.assertRaises(FVKConfigError):
            write_baseline(findings, baseline_path)
        write_baseline(findings, baseline_path, force=True)

    def test_process_pool_scans_large_directory(self):
        self.write("file-00.py", 'PASSWORD = "legacyfixturepass"\n')  # fvk:ignore reason="parallel scan fixture"
        for index in range(1, 36):
            self.write("tree/file-{0:02d}.py".format(index), "VALUE = {0}\n".format(index))
        config = load_config(self.root)
        config["scan"]["workers"] = 2
        config["scan"]["parallel_threshold"] = 1
        findings = scan_directory(self.root, workers=2, config=config)
        self.assertTrue(any(item["rule_id"] == "FVK-003" for item in findings))



    def test_cli_init_baseline_and_no_overwrite(self):
        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit) as init_status:
                main(["init", str(self.root)])
        self.assertEqual(init_status.exception.code, 0)
        self.write("service.py", 'API_PASSWORD = "legacyfixturepass"\n')  # fvk:ignore reason="baseline CLI regression fixture"
        baseline_path = self.root / ".fvk-baseline.json"

        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit) as baseline_status:
                main(["baseline", str(self.root)])
        self.assertEqual(baseline_status.exception.code, 0)
        baseline_text = baseline_path.read_text(encoding="utf-8")
        self.assertNotIn("legacyfixturepass", baseline_text)

        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit) as clean_status:
                main([str(self.root), "--quiet"])
        self.assertEqual(clean_status.exception.code, 0)

        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as overwrite_status:
                main(["baseline", str(self.root)])
        self.assertEqual(overwrite_status.exception.code, 2)

        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit) as force_status:
                main(["baseline", str(self.root), "--force"])
        self.assertEqual(force_status.exception.code, 0)

    def test_staged_and_revision_diff_scan_only_added_lines(self):
        subprocess.run(["git", "init", str(self.root)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(self.root), "config", "user.name", "FVK Test"], check=True)
        subprocess.run(["git", "-C", str(self.root), "config", "user.email", "fvk-test@example.invalid"], check=True)
        source = self.write("service.py", "VALUE = 1\n")
        subprocess.run(["git", "-C", str(self.root), "add", "service.py"], check=True)
        subprocess.run(["git", "-C", str(self.root), "commit", "-m", "initial"], check=True, capture_output=True)
        source.write_text('API_TOKEN = "x9K2mP8vQ4zL7wR1nB6jT3yF5hD0cG8s"\n', encoding="utf-8")  # fvk:ignore reason="synthetic staged diff fixture"
        subprocess.run(["git", "-C", str(self.root), "add", "service.py"], check=True)
        staged = scan_git_diff(self.root, staged=True, config=load_config(self.root))
        self.assertTrue(staged)
        self.assertTrue(all(item["file"] == "service.py" for item in staged))
        self.assertTrue(all(item["line"] == 1 for item in staged))
        working = scan_git_diff(self.root, staged=False, diff_ref="HEAD", config=load_config(self.root))
        self.assertTrue(working)

    def test_strict_cli_exit_codes_and_json_output(self):
        clean = self.root / "clean"
        clean.mkdir()
        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit) as exit_info:
                main([str(clean), "--quiet"])
        self.assertEqual(exit_info.exception.code, 0)

        findings_dir = self.root / "findings"
        findings_dir.mkdir()
        (findings_dir / "config.py").write_text('API_TOKEN = "legacyfixturepass"\n', encoding="utf-8")  # fvk:ignore reason="CLI findings fixture"
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            with self.assertRaises(SystemExit) as exit_info:
                main([str(findings_dir), "--json", "--no-baseline"])
        self.assertEqual(exit_info.exception.code, 1)
        self.assertTrue(json.loads(output.getvalue()))
        self.assertNotIn("legacyfixturepass", output.getvalue())

        invalid = self.root / "invalid"
        invalid.mkdir()
        (invalid / ".fvk.toml").write_text("[scan]\nunknown = true\n", encoding="utf-8")
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as exit_info:
                main([str(invalid), "--quiet"])
        self.assertEqual(exit_info.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
