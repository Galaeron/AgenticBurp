"""Whether an answer to a probe came from the thing under test at all.

A probe that is turned away in front of the code it is aimed at (the session is gone, a
filter refuses the value, a limiter answers) tested nothing, however clean the answer looks.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from urllib.parse import urlsplit

from harness.intermediary_block import throttled

_LOGIN_PATH = re.compile(r"(?:^|[/_-])(?:log-?in|sign-?in|log-?on|sso|auth(?:enticate|orize)?|session/new)(?:[/._-]|$)", re.I)


def login_redirect(status, headers: Mapping[str, str] | None, url: str = "") -> str:
    """The login address a redirect leads to, or "". A redirect of the login page itself, or
    back to the address asked for, is not one."""
    if status not in (301, 302, 303, 307, 308):
        return ""
    location = next((v for k, v in (headers or {}).items() if k.lower() == "location"), "") or ""
    path = urlsplit(location).path.lower()
    asked = urlsplit(url).path.lower()
    return path if _LOGIN_PATH.search(path) and path != asked and not _LOGIN_PATH.search(asked) else ""


def turned_away(status, headers: Mapping[str, str] | None, captured_status, url: str = "") -> str:
    """Why this answer says nothing about the probed code, or "": a limiter, a 401/403/407 or
    a redirect to the login where the captured request was answered otherwise."""
    if blocked := throttled(status):
        return blocked
    if status in (401, 403, 407) and status != captured_status:
        return f"HTTP {status}, where the captured request got {captured_status or 'no recorded status'}"
    if (page := login_redirect(status, headers, url)) and captured_status != status:
        return f"HTTP {status} to {page}"
    return ""
