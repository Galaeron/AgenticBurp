"""Segment-glob path matching and the (host, port) target of a URL.

The matching half of protected_routes' pattern language (see its docstring for the
syntax): `*` within one segment, `**` across zero or more whole segments. Shared by
protected_routes and the ownership ledger in principals; standard library only.
"""
from __future__ import annotations

from urllib.parse import urlsplit

_DEFAULT_PORTS = {"http": 80, "https": 443}


def _segment_matches(glob: str, text: str) -> bool:
    """`*` matches any run of characters within one segment. Linear two-pointer
    wildcard match: one remembered star, so no exponential backtracking."""
    g = t = 0
    star = mark = -1
    while t < len(text):
        if g < len(glob) and glob[g] != "*" and glob[g] == text[t]:
            g += 1
            t += 1
        elif g < len(glob) and glob[g] == "*":
            star, mark = g, t
            g += 1
        elif star != -1:
            g = star + 1
            mark += 1
            t = mark
        else:
            return False
    while g < len(glob) and glob[g] == "*":
        g += 1
    return g == len(glob)


def _path_matches(pattern: tuple[str, ...], path: tuple[str, ...]) -> bool:
    """Segment-level match with `**` spanning zero or more segments. Dynamic
    programming over (pattern index, path index): at most len(pattern) * len(path)
    states."""
    n, m = len(pattern), len(path)
    # reach[j]: pattern[:i] matches path[:j]
    reach = [True] + [False] * m
    for i in range(n):
        seg = pattern[i]
        nxt = [False] * (m + 1)
        if seg == "**":
            seen = False
            for j in range(m + 1):
                seen = seen or reach[j]
                nxt[j] = seen
        else:
            for j in range(m):
                if reach[j] and _segment_matches(seg, path[j]):
                    nxt[j + 1] = True
        reach = nxt
    return reach[m]


def _target_of(url: str) -> tuple[str, int] | None:
    """(lower-cased host, effective port) of a URL, or None when it has neither a
    host nor a known port."""
    try:
        parts = urlsplit(url or "")
        host = (parts.hostname or "").lower()
        port = parts.port or _DEFAULT_PORTS.get((parts.scheme or "").lower())
    except ValueError:
        return None
    if not host or port is None:
        return None
    return host, port
