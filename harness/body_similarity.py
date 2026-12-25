"""How alike two response bodies are, and from where on they count as the same answer."""
from __future__ import annotations

from typing import Optional

# Similarity at/above this is treated as "materially the same response".
# Same value and same calibration rationale as the Java original: a
# same-resource response differing only in one volatile token (session id,
# CSRF token, timestamp) scores 0.77-0.92 trigram-Jaccard depending on body
# length, while two genuinely different resources sharing the same JSON
# shape/boilerplate score 0.43-0.50.
MATCH_THRESHOLD = 0.70


def _shingles(s: str) -> set[str]:
    n = 3
    if len(s) < n:
        return {s}
    return {s[i:i + n] for i in range(len(s) - n + 1)}


def similarity(a: Optional[str], b: Optional[str]) -> float:
    """Trigram Jaccard similarity, chosen over a prefix/length-ratio
    heuristic (tolerant of a single differing token like a CSRF/session
    value anywhere in the body, without scoring two different bodies of
    equal length as automatically 50% similar)."""
    if a is None:
        a = ""
    if b is None:
        b = ""
    if a == b:
        return 1.0
    if not a or not b:
        return 0.0
    ga = _shingles(a)
    gb = _shingles(b)
    if not ga or not gb:
        return 0.0
    inter = ga & gb
    union = ga | gb
    return len(inter) / len(union) if union else 0.0
