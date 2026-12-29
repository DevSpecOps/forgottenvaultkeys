"""
Comprehensive unit tests for ForgottenVaultKeys (fvk) v1.17.0.
Dynamic test fixtures prevent false positives from external secret crawlers.
"""

import base64
import json
import string
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import fvk
from fvk.attestation import (
    detect_semantic_drift,
    generate_attestation,
    verify_attestation,
)
from fvk.auditor import inspect_jwt
from fvk.blast_radius import analyze_blast_radius
from fvk.git_shield import build_commit_trailer, verify_head_commit
from fvk.ml_filter import is_likely_secret, markov_log_likelihood
from fvk.runtime import run_with_vault
from fvk.scanner import (
    apply_remediation,
    export_sarif,
    generate_strong_secret,
    scan_file,
    shannon_entropy,
)


class TestForgottenVaultKeysV2(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.base_path = Path(self.temp_dir.name)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def _write(self, name: str, content: str) -> Path:
        fpath = self.base_path / name
        fpath.write_text(content, encoding="utf-8")
        return fpath

    def test_public_exports_and_version(self) -> None:
        self.assertEqual(fvk.__version__, "1.17.0")
        for sym in (
            "scan_directory",
            "analyze_blast_radius",
            "generate_attestation",
            "run_with_vault",  # fvk:ignore reason="public API symbol fixture, not a credential"
            "AgentGuardAdapter",
            "AgentGuardBlockedError",
        ):
            self.assertTrue(hasattr(fvk, sym))

    def test_ml_markov_bigram_filter(self) -> None:
        camel = "getUserAuthenticationTokenFromCache"
        ent = shannon_entropy(camel)
        self.assertGreater(markov_log_likelihood(camel), -4.3)
        self.assertFalse(is_likely_secret(camel, ent, entropy_threshold=4.2))

        real_key = "x9K2mP8vQ4zL7wR1" + "nB6jT3yF5hD0cG8s"  # fvk:ignore reason="synthetic entropy fixture"
        self.assertTrue(is_likely_secret(real_key, shannon_entropy(real_key)))

    def test_core_detection_rules(self) -> None:
        aws = "AKIA" + "IOSFODNN7EXAMPLE"  # fvk:ignore reason="AWS detector fixture"
        pem = "-----BEGIN OPENSSH " + "PRIVATE KEY-----"
        addr = "0.0.0.0" + ":6379"
        cmd = "chmod " + "-R 777"
        todo = "# " + "TODO: disable auth temporarily" # fvk:ignore

        f_path = self._write(
            "bad.txt",
            f'K="{aws}"\n{pem}\nDB_PASS="qwerty"\n{cmd} /var\n{addr}\n{todo}\n', # fvk:ignore
        )
        ids = [x["rule_id"] for x in scan_file(f_path)]
        for expected in ("FVK-001", "FVK-002", "FVK-003", "FVK-004", "FVK-005", "FVK-006"):
            self.assertIn(expected, ids)

    def test_ast_blast_radius(self) -> None:
        self._write(
            "config.py",
            'import os\nACTIVE_KEY = os.environ.get("ACTIVE_KEY")\nDEAD_KEY = "unused_legacy"\n',
        )
        self._write(
            "worker.py",
            "import boto3\nimport config\ndef run():\n    return config.ACTIVE_KEY\n",
        )
        by_var = {i["variable"]: i for i in analyze_blast_radius(self.base_path)}
        self.assertIn("CRITICAL / ACTIVE", by_var["ACTIVE_KEY"]["impact"])
        self.assertIn("boto3", by_var["ACTIVE_KEY"]["reachable_sinks"])
        self.assertIn("DEAD / FORGOTTEN", by_var["DEAD_KEY"]["impact"])

    def test_runtime_vault_injection(self) -> None:
        v_dir = Path.home() / ".fvk-vault" / self.base_path.resolve().name
        v_dir.mkdir(parents=True, exist_ok=True)
        v_file = v_dir / "rotated_secrets.env"
        v_file.write_text('RAM_SECRET="ZeroDisk42"\n', encoding="utf-8") # fvk:ignore
        try:
            code = run_with_vault(
                [sys.executable, "-c", 'import os,sys;sys.exit(0 if os.getenv("RAM_SECRET")=="ZeroDisk42" else 1)'],
                self.base_path,
            )
            self.assertEqual(code, 0)
        finally:
            v_file.unlink(missing_ok=True)
            v_dir.rmdir()

    def test_offline_jwt_auditor(self) -> None:
        def _jwt(h: dict, p: dict) -> str:
            hb = base64.urlsafe_b64encode(json.dumps(h).encode()).decode().rstrip("=")
            pb = base64.urlsafe_b64encode(json.dumps(p).encode()).decode().rstrip("=")
            return f"{hb}.{pb}.sig"

        old = int(time.time()) - 100 * 86400
        issues = inspect_jwt(_jwt({"alg": "none"}, {"iat": old}))
        self.assertTrue(any("alg: none" in i for i in issues))
        self.assertTrue(any("no 'exp'" in i for i in issues))

    def test_merkle_attestation_and_semantic_drift(self) -> None:
        app = self._write("app.py", 'import os\nAPI_KEY = os.environ.get("API_KEY")\n')
        base_att = generate_attestation(self.base_path, signing_key="secret_hmac_key")
        self.assertEqual(base_att["status"], "PASS_ZERO_LEAK")
        self.assertEqual(base_att["tool_version"], fvk.__version__)

        ok, _ = verify_attestation(base_att, self.base_path, signing_key="secret_hmac_key")
        self.assertTrue(ok)

        # Introduce TLS bypass & hardcoded secret -> detect semantic drift
        app.write_text('import requests\nAPI_KEY = "hardcoded123"\nrequests.get("https://x", verify=False)\n') # fvk:ignore

        cand_att = generate_attestation(self.base_path, signing_key="secret_hmac_key")
        drifts = detect_semantic_drift(base_att, cand_att)
        self.assertTrue(any("Hardcoded secrets increased" in d for d in drifts))
        self.assertTrue(any("verify=False" in d for d in drifts))

    def test_fvk_shield_git_trailer(self) -> None:
        subprocess.run(["git", "init"], cwd=self.base_path, stdout=subprocess.DEVNULL, check=True)
        subprocess.run(["git", "config", "user.email", "a@b.c"], cwd=self.base_path, check=True)
        subprocess.run(["git", "config", "user.name", "Dev"], cwd=self.base_path, check=True)
        self._write("ok.py", "X = 1\n")
        subprocess.run(["git", "add", "."], cwd=self.base_path, check=True)

        ok, trailer = build_commit_trailer(self.base_path)
        self.assertTrue(ok)
        subprocess.run(
            ["git", "commit", "-m", f"feat: clean\n\n{trailer}"],
            cwd=self.base_path,
            stdout=subprocess.DEVNULL,
            check=True,
        )
        verified, _ = verify_head_commit(self.base_path)
        self.assertTrue(verified)

    def test_remediation_and_sarif(self) -> None:
        secret = generate_strong_secret(20)
        self.assertEqual(len(secret), 20)
        self.assertTrue(any(c in string.ascii_uppercase for c in secret))

        py_f = self._write("cfg.py", 'API_PASS = "qwerty123"\n') # fvk:ignore
        findings = scan_file(py_f)
        sarif_f = self.base_path / "out.sarif"
        export_sarif(findings, sarif_f)
        sarif = json.loads(sarif_f.read_text(encoding="utf-8"))
        first_run = next(iter(sarif["runs"]))
        self.assertEqual(len(first_run["results"]), 1)
        self.assertEqual(sarif["$schema"], "https://json.schemastore.org/sarif-2.1.0.json")
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(first_run["tool"]["driver"]["version"], "1.17.0")
        self.assertEqual(first_run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "cfg.py")
        self.assertNotIn("qwerty123", repr(findings))
        self.assertNotIn("qwerty123", sarif_f.read_text(encoding="utf-8"))

        apply_remediation(findings, self.base_path, secret_len=24)
        self.assertIn('os.environ.get("API_PASS")', py_f.read_text(encoding="utf-8"))

        v_dir = Path.home() / ".fvk-vault" / self.base_path.resolve().name
        for f in v_dir.iterdir():
            f.unlink(missing_ok=True)
        v_dir.rmdir()
    
    def test_adaptive_dirichlet_markov_training(self) -> None:
        from fvk.adaptive_ml import load_local_markov_profile, train_local_markov_profile

        self._write(
            "ml_model.py",
            "def compute_tensor_logits_grad(qk_matmul_softmax_scale): return qk_matmul_softmax_scale\n",
        )
        prof_path = train_local_markov_profile(self.base_path)
        try:
            self.assertTrue(prof_path.exists())
            self.assertEqual(prof_path.parent.name, ".fvk-cache")
            prof = load_local_markov_profile(self.base_path)
            self.assertIsNotNone(prof)
            self.assertGreater(prof["transitions_observed"], 10)
        finally:
            prof_path.unlink(missing_ok=True)
            prof_path.parent.rmdir()

    def test_cryptographic_canary_generation_and_inspection(self) -> None:
        from fvk.canary import generate_canary_token, inspect_canary_token

        decoy = generate_canary_token("payments-service")
        self.assertTrue(decoy.startswith("AKIAFVK"))
        self.assertEqual(len(decoy), 20)

        meta = inspect_canary_token(decoy)
        self.assertTrue(meta["is_fvk_canary"])
        self.assertIsNone(meta["integrity_verified"])  # generated with an ephemeral key
        stable = generate_canary_token("payments-service", signing_secret="unit-test-signing-key")  # fvk:ignore reason="canary signing-key test fixture"
        self.assertTrue(inspect_canary_token(stable, signing_secret="unit-test-signing-key")["integrity_verified"])  # fvk:ignore reason="canary verification test fixture"
        self.assertFalse(inspect_canary_token(stable, signing_secret="wrong-signing-key")["integrity_verified"])  # fvk:ignore reason="canary invalid-key test fixture"
        self.assertEqual(len(meta["repo_fingerprint"]), 4)
        self.assertRegex(meta["issued_utc_date"], r"^\d{4}-\d{2}-\d{2}$")

    def test_cross_layer_iac_and_ast_blast_radius(self) -> None:
        self._write(".env", 'STRIPE_API_KEY="sk_live_dummy"\nUNUSED_IAC_KEY="old_val"\n')  # fvk:ignore
        self._write(
            "payment.py",
            'import os, stripe\nSTRIPE_API_KEY = os.environ.get("STRIPE_API_KEY")\ndef charge(): return STRIPE_API_KEY\n',
        )
        by_var = {i["variable"]: i for i in analyze_blast_radius(self.base_path)}
        self.assertIn(".env:1", by_var["STRIPE_API_KEY"]["iac_sources"])
        self.assertIn("CRITICAL / ACTIVE", by_var["STRIPE_API_KEY"]["impact"])
        self.assertIn("DEAD / FORGOTTEN", by_var["UNUSED_IAC_KEY"]["impact"])

    def test_pqc_crypto_agility_auditor(self) -> None:
        from fvk.pqc_auditor import audit_crypto_agility

        self._write(
            "legacy_crypto.py",
            "import hashlib\nh = hashlib.md5(b'data')\nrsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
        )
        self._write("nginx.conf", "ssl_protocols TLSv1.1 TLSv1.2;\n")
        issues = audit_crypto_agility(self.base_path)
        prims = {i["primitive"] for i in issues}
        self.assertIn("MD5", prims)
        self.assertIn("RSA-2048", prims)
        self.assertIn("TLSv1.1", prims)

    def test_incremental_staged_diff_scanner(self) -> None:
        from fvk.diff_scanner import scan_git_diff

        subprocess.run(["git", "init"], cwd=self.base_path, stdout=subprocess.DEVNULL, check=True)
        subprocess.run(["git", "config", "user.email", "a@b.c"], cwd=self.base_path, check=True)
        subprocess.run(["git", "config", "user.name", "Dev"], cwd=self.base_path, check=True)

        f = self._write("app.py", "X = 1\n")
        subprocess.run(["git", "add", "."], cwd=self.base_path, check=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=self.base_path, stdout=subprocess.DEVNULL, check=True)

        f.write_text('X = 1\nSTAGED_PASSWORD = "qwerty123"\n', encoding="utf-8") # fvk:ignore
        subprocess.run(["git", "add", "app.py"], cwd=self.base_path, check=True)

        diff_findings = scan_git_diff(self.base_path, staged=True)
        self.assertEqual(len(diff_findings), 1)
        self.assertEqual(diff_findings[int(0)]["line"], 2)


if __name__ == "__main__":
    unittest.main()
