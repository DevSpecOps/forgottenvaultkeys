"""
Unit tests for ForgottenVaultKeys (fvk) scanner and active remediation engine.
All test fixtures are constructed dynamically at runtime so external crawlers
and secret scanners never trigger false positives on this repository.
"""

import json
import os
import string
import tempfile
import unittest
from pathlib import Path

from fvk.scanner import (
    apply_remediation,
    export_sarif,
    generate_strong_secret,
    scan_file,
    shannon_entropy,
)


class TestForgottenVaultKeys(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.base_path = Path(self.temp_dir.name)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def _write_temp_file(self, filename: str, content: str) -> Path:
        file_path = self.base_path / filename
        file_path.write_text(content, encoding="utf-8")
        return file_path

    def test_shannon_entropy_calculation(self) -> None:
        self.assertEqual(shannon_entropy(""), 0.0)
        self.assertEqual(shannon_entropy("aaaaaaaaaaaa"), 0.0)

        low_entropy = shannon_entropy("hello_world_configuration_value")
        self.assertLess(low_entropy, 4.2)

        token_part_1 = "x9K2mP8vQ4zL7wR1"
        token_part_2 = "nB6jT3yF5hD0cG8s"
        high_entropy = shannon_entropy(token_part_1 + token_part_2)
        self.assertGreater(high_entropy, 4.6)

    def test_4class_csprng_secret_generator(self) -> None:
        secret = generate_strong_secret(24)
        self.assertEqual(len(secret), 24)
        self.assertTrue(any(c in string.ascii_uppercase for c in secret))
        self.assertTrue(any(c in string.ascii_lowercase for c in secret))
        self.assertTrue(any(c in string.digits for c in secret))
        self.assertTrue(any(c in "!@#$%^&*_-+=" for c in secret))

    def test_detect_aws_access_key(self) -> None:
        fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
        test_file = self._write_temp_file("config.py", f'AWS_ACCESS_KEY = "{fake_aws}"\n')
        findings = scan_file(test_file)
        self.assertIn("FVK-001", [f["rule_id"] for f in findings])

    def test_detect_private_key_header(self) -> None:
        header = "-----BEGIN OPENSSH " + "PRIVATE KEY-----"
        test_file = self._write_temp_file("id_rsa.pem", f"{header}\nb3BlbnNzaC1rZXktdjEAAAA...\n")
        findings = scan_file(test_file)
        self.assertIn("FVK-002", [f["rule_id"] for f in findings])

    def test_detect_hardcoded_weak_passwords(self) -> None:
        var_1 = "DB_" + "PASSWORD"
        var_2 = "ADMIN_" + "PASS"
        content = f'{var_1} = "qwerty"\n{var_2} = "123456"\n'
        test_file = self._write_temp_file(".env", content)
        findings = scan_file(test_file)
        self.assertEqual([f["rule_id"] for f in findings].count("FVK-003"), 2)

    def test_detect_chmod_777(self) -> None:
        cmd = "chmod " + "-R 777"
        test_file = self._write_temp_file("deploy.sh", f"#!/bin/bash\n{cmd} /var/www/html\n")
        findings = scan_file(test_file)
        self.assertIn("FVK-004", [f["rule_id"] for f in findings])

    def test_detect_exposed_database(self) -> None:
        bind_addr = "0.0.0.0" + ":6379:6379"
        test_file = self._write_temp_file("docker-compose.yml", f'ports:\n  - "{bind_addr}"\n')
        findings = scan_file(test_file)
        self.assertIn("FVK-005", [f["rule_id"] for f in findings])

    def test_detect_forgotten_temporary_bypass(self) -> None:
        comment = "# " + "TODO: disable auth check temporarily for demo" # fvk:ignore
        test_file = self._write_temp_file("auth.py", f"{comment}\n")
        findings = scan_file(test_file)
        self.assertIn("FVK-006", [f["rule_id"] for f in findings])

    def test_detect_high_entropy_unknown_secret(self) -> None:
        random_secret = "aB9kL2mP8vQ4zL7" + "wR1nB6jT3yF5hD0c" # fvk:ignore
        test_file = self._write_temp_file(
            "settings.json", f'{{"custom_vault_id": "{random_secret}"}}\n'
        )
        findings = scan_file(test_file)
        self.assertIn("FVK-ENT", [f["rule_id"] for f in findings])

    def test_active_remediation_patches_file_and_exports_outside_git(self) -> None:
        var_name = "API_" + "SECRET"
        weak_val = "qwerty123"
        app_file = self._write_temp_file("app.py", f'{var_name} = "{weak_val}"\n')

        findings = scan_file(app_file)
        self.assertEqual(len(findings), 1)

        apply_remediation(findings, self.base_path, secret_len=32)

        patched_content = app_file.read_text(encoding="utf-8")
        self.assertIn(f'os.environ.get("{var_name}")', patched_content)
        self.assertNotIn(weak_val, patched_content)

        gitignore = self.base_path / ".gitignore"
        self.assertTrue(gitignore.exists())
        self.assertIn(".env", gitignore.read_text(encoding="utf-8"))

        vault_dir = Path.home() / ".fvk-vault" / self.base_path.resolve().name
        vault_env = vault_dir / "rotated_secrets.env"
        script_name = "purge_git_history.ps1" if os.name == "nt" else "purge_git_history.sh"
        purge_script = vault_dir / script_name

        self.assertTrue(vault_env.exists())
        self.assertTrue(purge_script.exists())
        self.assertIn(var_name, vault_env.read_text(encoding="utf-8"))

        # Cleanup external test artifacts
        vault_env.unlink(missing_ok=True)
        purge_script.unlink(missing_ok=True)
        vault_dir.rmdir()

    def test_clean_code_has_zero_findings(self) -> None:
        clean_lines = [
            "import os",
            'API_ENDPOINT = "https://example.com"',
            "TIMEOUT_SECONDS = 30",
            'APP_KEY = os.environ.get("APP_SECRET_KEY")',
        ]
        test_file = self._write_temp_file("clean_app.py", "\n".join(clean_lines) + "\n")
        findings = scan_file(test_file)
        self.assertEqual(len(findings), 0)
    
    def test_active_remediation_supports_env_and_yaml(self) -> None:
        env_key = "REDIS_" + "PASSWORD"
        yml_key = "JWT_" + "SECRET"
        env_file = self._write_temp_file(".env", f'{env_key}="qwerty123"\n')
        yml_file = self._write_temp_file("config.yml", f'auth:\n  {yml_key}: "password123"\n')

        findings = scan_file(env_file) + scan_file(yml_file)
        self.assertEqual(len(findings), 2)

        apply_remediation(findings, self.base_path, secret_len=24)

        # Verify .env was redacted and .env.example template created
        self.assertIn("REDACTED_SEE_FVK_VAULT", env_file.read_text(encoding="utf-8"))
        env_example = self.base_path / ".env.example"
        self.assertTrue(env_example.exists())
        self.assertIn(f"{env_key}=", env_example.read_text(encoding="utf-8"))

        # Verify YAML was parameterized with ${VAR_NAME}
        yml_content = yml_file.read_text(encoding="utf-8")
        self.assertIn(f'${{{yml_key}}}', yml_content)
        self.assertNotIn("password123", yml_content)

        # Cleanup external vault artifacts
        vault_dir = Path.home() / ".fvk-vault" / self.base_path.resolve().name
        for f in vault_dir.iterdir():
            f.unlink(missing_ok=True)
        vault_dir.rmdir()
    
    def test_sarif_export_schema_and_findings(self) -> None:
        sarif_path = self.base_path / "results.sarif"

        # 1. Clean scan should still produce a valid empty SARIF v2.1.0 file
        export_sarif([], sarif_path)
        self.assertTrue(sarif_path.exists())
        clean_sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
        self.assertEqual(clean_sarif["version"], "2.1.0")
        self.assertEqual(clean_sarif["runs"][0]["tool"]["driver"]["name"], "ForgottenVaultKeys")
        self.assertEqual(len(clean_sarif["runs"][0]["results"]), 0)

        # 2. Scan with findings should map ruleId, line number, and URI accurately
        cmd = "chmod " + "-R 777"
        vuln_file = self._write_temp_file("deploy.sh", f"#!/bin/bash\n{cmd} /var/www\n")
        findings = scan_file(vuln_file)

        export_sarif(findings, sarif_path)
        populated_sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
        results = populated_sarif["runs"][0]["results"]

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["ruleId"], "FVK-004")
        self.assertEqual(results[0]["level"], "error")
        loc = results[0]["locations"][0]["physicalLocation"]
        self.assertEqual(loc["region"]["startLine"], 2)
        self.assertTrue(loc["artifactLocation"]["uri"].endswith("deploy.sh"))

    def test_cross_platform_chmod_patch_and_purge_script(self) -> None:
        cmd = "chmod " + "-R 777"
        deploy_file = self._write_temp_file("deploy.sh", f"#!/bin/bash\n{cmd} /var/www\n")

        findings = scan_file(deploy_file)
        self.assertEqual(len(findings), 1)

        apply_remediation(findings, self.base_path)

        # Verify 'chmod -R 777' was downgraded to least-privilege 'chmod -R 750' # fvk:ignore
        patched_sh = deploy_file.read_text(encoding="utf-8")
        self.assertIn("chmod -R 750 /var/www", patched_sh)
        self.assertNotIn("777", patched_sh)

        # Verify OS-native purge script (.ps1 on Windows, .sh on Linux/macOS)
        vault_dir = Path.home() / ".fvk-vault" / self.base_path.resolve().name
        expected_script = "purge_git_history.ps1" if os.name == "nt" else "purge_git_history.sh"
        script_path = vault_dir / expected_script
        self.assertTrue(script_path.exists())

        # Cleanup external vault artifacts
        for f in vault_dir.iterdir():
            f.unlink(missing_ok=True)
        vault_dir.rmdir()




if __name__ == "__main__":
    unittest.main()
