"""What a role crawl reports without having requested it: the operations it withheld, with
why, and a session that ended on the way.

Split out of harness.role_crawl. Import these names from harness.role_crawl, the facade,
not from this module.
"""
from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from harness import crawler, destructive_urls


def mutating_policy_reason(run_context=None) -> str:
    """Why this run's gate refuses every write, or "" when writes are allowed."""
    from harness.safety_gate import run_gate
    cfg = getattr(run_gate(run_context), "config", None)
    if not getattr(cfg, "active_enabled", False):
        return "active_testing_disabled"
    if not getattr(cfg, "allow_mutating_replay", False):
        return "mutating_replay_disabled"
    return ""


def _withheld_address(url: str) -> str:
    """A withheld address as listed: its path, with the (redacted) query only when it is
    the query that looks state-changing, since the bare path may well be covered."""
    parts = urlsplit(url)
    path = parts.path or url
    if not parts.query or destructive_urls.state_change(path):
        return path
    from harness import security
    return security.redact_secrets_in_url(f"{path}?{parts.query}")


def _suppressed_as_withheld(suppressed) -> list[dict]:
    """The destructive/session-setup guard's suppressions as withheld operations.
    An entry is "METHOD /path" (an operation) or a bare path/URL (a link, form or
    JS reference dropped before any method was known: method "*")."""
    out = []
    for entry in sorted(suppressed or ()):
        method, _, rest = str(entry).partition(" ")
        if rest and method.isupper():
            path = rest
        else:
            method, path = "*", str(entry)
        path = _withheld_address(path)
        reason = ("state_changing_not_requested" if method == "GET" else
                  "destructive_path_guard" if crawler._DESTRUCTIVE_NAVIGATION.search(path)
                  or method == "*" else "session_setup_guard")
        out.append({"method": method, "path": path, "reason": reason})
    return out


def _note_session_end(result: Any, role: Any, paths, when: str) -> None:
    """Report routes a session was served and then refused, so a dead session is not read
    as access control. Listed with the run's errors and its discovery bounds."""
    paths = sorted(paths)
    if not paths:
        return
    note = (f"session of {role.name or role.role!r} may have ended during the run: {len(paths)} route(s) "
            f"answered 2xx and were refused {when} ({', '.join(paths[:5])}); "
            "routes missing or denied for it after that are not a result")
    result.errors.append(note)
    result.discovery_bounds.append(note)
