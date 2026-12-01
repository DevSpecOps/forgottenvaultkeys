"""
Privacy-Preserving Adaptive Bigram Learner (`fvk train`).
Updates first-order Markov character transition probabilities using a local
Dirichlet-Multinomial MAP estimator over repository-specific identifiers,
suppressing domain-specific false positives without cloud telemetry.
"""

import json
import math
import os
import re
from collections import Counter
from pathlib import Path

IGNORED_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".idea", ".vscode", "dist", "build"} 
IGNORED_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz", ".tar", ".exe", ".bin", ".woff", ".woff2"}

ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"
VOCAB_SIZE = len(ALPHABET) * len(ALPHABET)
ALPHA_PRIOR = 0.25


def _profile_path(project_root: Path) -> Path:
    return Path.home() / ".fvk-vault" / project_root.resolve().name / "markov_profile.json"


def train_local_markov_profile(project_root: Path) -> Path:
    """
    Scan source files locally to extract domain-specific lexical tokens and
    compute smoothed log2 bigram probabilities via Dirichlet-Multinomial MAP.
    """
    bigram_counts: Counter[str] = Counter()
    total_transitions = 0

    files_to_read: list[Path] = []
    if project_root.is_file():
        files_to_read.append(project_root)
    else:
        for root, dirs, files in os.walk(project_root):
            dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
            for fname in files:
                fpath = Path(root) / fname
                if fpath.suffix.lower() not in IGNORED_EXTS:
                    files_to_read.append(fpath)

    # Extract camelCase / snake_case identifiers (excluding quoted strings)
    ident_re = re.compile(r"\b[a-zA-Z_][a-zA-Z0-9_]{3,40}\b")
    for fpath in files_to_read:
        try:
            text = fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        # Strip quoted literals so potential secrets are never learned as benign
        no_literals = re.sub(r"(['\"]).*?\1", " ", text)
        for ident in ident_re.findall(no_literals):
            cleaned = re.sub(r"[^a-zA-Z0-9]", "", ident).lower()
            for i in range(len(cleaned) - 1):
                bg = cleaned[i : i + 2]
                if len(bg) == 2:
                    bigram_counts[bg] += 1
                    total_transitions += 1

    # Dirichlet-Multinomial MAP log2 probabilities: (count + alpha) / (N + alpha * |V|)
    denom = total_transitions + ALPHA_PRIOR * VOCAB_SIZE
    default_unseen_log2 = math.log2(ALPHA_PRIOR / denom)

    learned_log2: dict[str, float] = {}
    for bg, cnt in bigram_counts.items():
        prob = (cnt + ALPHA_PRIOR) / denom
        learned_log2[bg] = round(math.log2(prob), 4)

    out_file = _profile_path(project_root)
    out_file.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema": "fvk-dirichlet-markov-v1",
        "project": project_root.resolve().name,
        "transitions_observed": total_transitions,
        "default_unseen_log2": round(default_unseen_log2, 4),
        "bigram_log2": learned_log2,
    }
    out_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return out_file


def load_local_markov_profile(project_root: Path) -> dict | None:
    """Load locally trained Markov profile if available."""
    p = _profile_path(project_root)
    if not p.is_file():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return None
