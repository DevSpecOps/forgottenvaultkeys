"""
First-Order Markov Bigram Language Model with Optional Local Bayesian Adaptation.
"""

import re
from pathlib import Path

from fvk.adaptive_ml import load_local_markov_profile

COMMON_BIGRAMS = {
    "th", "he", "in", "er", "an", "re", "on", "at", "en", "nd",
    "ti", "es", "or", "te", "of", "ed", "is", "it", "al", "ar",
    "st", "to", "nt", "ng", "se", "ha", "as", "ou", "io", "le",
    "ve", "co", "me", "de", "hi", "ri", "ro", "ic", "ne", "ea",
    "ra", "ce", "li", "ch", "ll", "be", "ma", "si", "om", "ur",
    "ge", "et", "us", "au", "ut", "id", "ke", "ey", "pa", "ss",
    "po", "rt", "ho", "da", "ta", "fi", "il", "lo", "ca", "pr",
    "ex", "ap", "pi", "rl", "ht", "tp",
}

P_FREQUENT = -2.35
P_ALPHA_LOWER = -3.85
P_UNSEEN = -5.65


def markov_log_likelihood(token: str, custom_profile: dict | None = None) -> float:
    """Compute length-normalized bigram log2-likelihood L(S)."""
    cleaned = re.sub(r"[^a-zA-Z0-9]", "", token).lower()
    if len(cleaned) < 2:
        return P_UNSEEN

    learned_map = custom_profile.get("bigram_log2", {}) if custom_profile else {}
    total_log_prob = 0.0
    transitions = len(cleaned) - 1

    for i in range(transitions):
        bigram = cleaned[i : i + 2]
        if bigram in learned_map:
            # Blend domain-specific Dirichlet MAP estimate with baseline prior
            base_p = P_FREQUENT if bigram in COMMON_BIGRAMS else P_ALPHA_LOWER
            total_log_prob += max(base_p, float(learned_map[bigram]))
        elif bigram in COMMON_BIGRAMS:
            total_log_prob += P_FREQUENT
        elif bigram.isalpha():
            total_log_prob += P_ALPHA_LOWER
        else:
            total_log_prob += P_UNSEEN

    return total_log_prob / transitions


def is_likely_secret(
    token: str,
    entropy: float,
    entropy_threshold: float = 4.6,
    ll_threshold: float = -4.45,
    project_root: Path | None = None,
) -> bool:
    """2D Decision Boundary: High Shannon entropy AND low Markov bigram likelihood."""
    if entropy < entropy_threshold:
        return False
    profile = load_local_markov_profile(project_root) if project_root else None
    return markov_log_likelihood(token, custom_profile=profile) <= ll_threshold
