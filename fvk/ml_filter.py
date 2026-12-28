"""Length-aware Shannon entropy and first-order Markov secret filtering."""

from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path
from typing import Dict, Optional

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
P_ALPHA_LOWER = -5.30
P_UNSEEN = -5.65

# Prefer longer, provider-specific prefixes before their shorter shared prefixes.
TOKEN_PREFIX_RE = re.compile(
    r"^(?:github_pat_|ghp_|gho_|ghu_|ghs_|ghr_|AKIA|sk-proj-|sk-|"
    r"xox[baprs]-|npm_|glpat-|hf_|eyJ)",
    re.IGNORECASE,
)
UUID_V4_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
HEX_DIGEST_RE = re.compile(r"^(?:sha256:)?(?:[0-9a-f]{40}|[0-9a-f]{64})$", re.IGNORECASE)


def known_token_prefix(token: str) -> Optional[str]:
    """Return a recognized public provider marker without exposing its payload."""
    match = TOKEN_PREFIX_RE.match(token)
    return match.group(0) if match else None


def strip_known_prefix(token: str) -> str:
    """Remove a known provider marker before measuring its random payload."""
    return TOKEN_PREFIX_RE.sub("", token, count=1)


def is_noise_token(token: str) -> bool:
    """Deterministically reject UUIDv4 identifiers and common Git/SHA digests."""
    candidate = token.strip()
    return bool(UUID_V4_RE.fullmatch(candidate) or HEX_DIGEST_RE.fullmatch(candidate))


def _entropy(data: str) -> float:
    if not data:
        return 0.0
    length = float(len(data))
    return -sum((count / length) * math.log2(count / length) for count in Counter(data).values())


def length_normalized_entropy(token: str, entropy: Optional[float] = None) -> float:
    """Return H / log2(L), where H is per-character Shannon entropy and L is length."""
    if len(token) < 2:
        return 0.0
    score = _entropy(token) if entropy is None else float(entropy)
    return score / math.log2(len(token))


def markov_log_likelihood(token: str, custom_profile: Optional[Dict[str, object]] = None) -> float:
    """Compute mean bigram log2-likelihood over the unprefixed candidate payload."""
    payload = strip_known_prefix(token)
    cleaned = re.sub(r"[^a-zA-Z0-9]", "", payload).lower()
    if len(cleaned) < 2:
        return P_UNSEEN

    learned_value = custom_profile.get("bigram_log2", {}) if custom_profile else {}
    learned_map = learned_value if isinstance(learned_value, dict) else {}
    total_log_prob = 0.0
    transitions = len(cleaned) - 1

    for index in range(transitions):
        bigram = cleaned[index : index + 2]
        if bigram in learned_map:
            base_probability = P_FREQUENT if bigram in COMMON_BIGRAMS else P_ALPHA_LOWER
            total_log_prob += max(base_probability, float(learned_map[bigram]))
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
    project_root: Optional[Path] = None,
    normalized_entropy_threshold: float = 0.72,
    context_hint: bool = False,
    custom_profile: Optional[Dict[str, object]] = None,
) -> bool:
    """Apply deterministic noise filtering, length-aware entropy and Markov scoring."""
    if is_noise_token(token):
        return False

    payload = strip_known_prefix(token)
    if len(payload) < 2:
        return False
    payload_entropy = _entropy(payload) if payload != token else float(entropy)
    normalized = length_normalized_entropy(payload, payload_entropy)

    raw_gate = payload_entropy >= entropy_threshold
    normalized_gate = (
        len(payload) >= 12
        and payload_entropy >= 3.0
        and normalized >= normalized_entropy_threshold
    )
    if context_hint:
        normalized_gate = (
            len(payload) >= 10
            and payload_entropy >= 2.8
            and normalized >= normalized_entropy_threshold - 0.08
        )
    if not (raw_gate or normalized_gate):
        return False

    profile = custom_profile
    if profile is None and project_root is not None:
        profile = load_local_markov_profile(project_root)
    effective_ll_threshold = ll_threshold + (0.25 if context_hint else 0.0)
    return markov_log_likelihood(payload, custom_profile=profile) <= effective_ll_threshold
