"""
ForgottenVaultKeys (fvk) v0.4.0 — Zero-dependency secret scanner, adaptive
Markov false-positive suppressor, AST blast-radius analyzer, runtime vault
injector, cryptographic canary generator, and Merkle commit shield.
"""
from fvk.diff_scanner import scan_git_diff
from fvk.pqc_auditor import audit_crypto_agility
from fvk.adaptive_ml import load_local_markov_profile, train_local_markov_profile
from fvk.attestation import (
    compute_merkle_root,
    detect_semantic_drift,
    generate_attestation,
    verify_attestation,
)
from fvk.auditor import audit_local_machine, inspect_jwt
from fvk.blast_radius import analyze_blast_radius
from fvk.canary import generate_canary_token, inspect_canary_token
from fvk.git_shield import build_commit_trailer, verify_head_commit
from fvk.ml_filter import is_likely_secret, markov_log_likelihood
from fvk.runtime import load_vault_env, run_with_vault
from fvk.scanner import (
    apply_remediation,
    export_sarif,
    generate_strong_secret,
    scan_directory,
    scan_file,
    scan_git_history,
    shannon_entropy,
)

__version__ = "0.4.0"

__all__ = [
    "__version__",
    "analyze_blast_radius",
    "apply_remediation",
    "audit_local_machine",
    "build_commit_trailer",
    "compute_merkle_root",
    "detect_semantic_drift",
    "export_sarif",
    "generate_attestation",
    "generate_canary_token",
    "generate_strong_secret",
    "inspect_canary_token",
    "inspect_jwt",
    "is_likely_secret",
    "load_local_markov_profile",
    "load_vault_env",
    "markov_log_likelihood",
    "run_with_vault",
    "scan_directory",
    "scan_file",
    "scan_git_history",
    "shannon_entropy",
    "train_local_markov_profile",
    "verify_attestation",
    "verify_head_commit",
    "audit_crypto_agility",
    "scan_git_diff",
]
