"""The `__Host-` and `__Secure-` cookie prefixes (RFC 6265bis, 4.1.3; from memory), read from captured
Set-Cookie headers. Nothing is sent. Off unless validators.session_identity.cookie_prefixes is on.

A browser refuses a cookie whose attributes break its prefix, so the protection the name promises, and
often the login, does not work: CWE-614, because the missing piece is the Secure attribute or a scope
that a Secure-only cookie must have; CWE-1275 is about SameSite, which no prefix asks for.
A session cookie without `__Host-` where another host of the run shares its parent domain is a lead only:
that host can set a cookie of the same name for both.
"""
from __future__ import annotations

import re
from collections.abc import Iterable

_SESSION = re.compile(r"sess|sid\b|token|auth|jwt|connect", re.I)


def _parts(cookie: str) -> tuple[str, dict[str, str]]:
    first, *rest = cookie.split(";")
    attributes = {}
    for item in rest:
        name, _, value = item.partition("=")
        attributes[name.strip().lower()] = value.strip()
    return first.split("=", 1)[0].strip(), attributes


def broken_prefixes(set_cookies: Iterable[str], scheme: str) -> list[str]:
    """What is wrong with each prefixed cookie. Browsers compare the prefix without regard to case."""
    out = []
    for cookie in set_cookies:
        name, attributes = _parts(cookie)
        low = name.lower()
        if not low.startswith(("__host-", "__secure-")):
            continue
        wrong = [] if "secure" in attributes else ["it has no Secure attribute"]
        if scheme != "https":
            wrong.append("it is set over plain HTTP")
        if low.startswith("__host-"):
            if attributes.get("path") != "/":
                wrong.append("its Path is not /")
            if attributes.get("domain"):
                wrong.append("it has a Domain")
        if wrong:
            out.append(f"{name}: {', '.join(wrong)}")
    return out


def _parent(host: str) -> str:
    """The domain a host shares with its siblings; "" for an address or a name too short to have one."""
    labels = host.lower().rstrip(".").split(".")
    if len(labels) < 3 or labels[-1].isdigit() or ":" in host:
        return ""
    parent = labels[1:]
    short_public = len(parent) == 2 and len(parent[1]) == 2 and len(parent[0]) <= 3     # co.uk, com.au
    return "" if short_public else ".".join(parent)


def exposed_to_siblings(set_cookies: Iterable[str], host: str, known_hosts: Iterable[str]) -> str:
    """The lead about a session cookie that a sibling host of the run could overwrite, or ""."""
    parent = _parent(host)
    siblings = sorted({h.lower() for h in known_hosts if parent and h.lower() != host.lower()
                       and h.lower().endswith("." + parent)})
    names = [n for n, _ in map(_parts, set_cookies) if _SESSION.search(n) and not n.lower().startswith("__host-")]
    if not siblings or not names:
        return ""
    return (f"the session cookie {names[0]} has no __Host- prefix, and {siblings[0]}, which is in scope too, could set a "
            f"cookie of that name for {parent}")


__all__ = ["broken_prefixes", "exposed_to_siblings"]
