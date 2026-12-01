"""
ForgottenVaultKeys (fvk) — Zero-dependency programmatic API & CLI for secret
detection, ML false-positive suppression, AST blast-radius analysis, runtime
secret injection, and cryptographic commit attestation.
"""

from fvk.attestation import (
    compute_merkle_root,
    detect_semantic_drift,
    generate_attestation,
    verify_attestation,
)
from fvk.auditor import audit_local_machine, inspect_jwt
from fvk.blast_radius import analyze_blast_radius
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

__version__ = "0.2.0"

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
    "generate_strong_secret",
    "inspect_jwt",
    "is_likely_secret",
    "load_vault_env",
    "markov_log_likelihood",
    "run_with_vault",
    "scan_directory",
    "scan_file",
    "scan_git_history",
    "shannon_entropy",
    "verify_attestation",
    "verify_head_commit",
]
