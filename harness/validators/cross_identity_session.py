"""Does a refusal of the other identity come from access control, or from a session that has
ended? An expired session is refused everywhere, so its refusal says nothing about the object.

A refusal counts when it shows that the application still knew the identity: it differs from
what an anonymous request gets, in its status or in words that a second read repeats (1 GET),
and does not speak of the login. Otherwise one page of the identity's own is read, with the
identity and without it (2 GETs, 3 when no answer of it was captured): the session works when
the identity still gets it and the anonymous request does not.
"""
from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urljoin, urlsplit

from harness.access_shown import access_shown, markers, refusal, visible_text, words
from harness.run_context import ScopePolicy
from .probe_refusal import login_redirect

_ABOUT_LOGIN = re.compile(r"expired|(?:session|token|credential)s?\b.{0,40}\b(?:invalid|ended|unknown|revoked|missing)|"
                          r"(?:invalid|unknown|missing|no)\s+(?:session|token|credential)|"
                          r"\b(?:log|sign)[ -]?(?:in|on)\b|log ?in required|not logged in|unauthenticated", re.I)


# What an answer can say only of an account it knows. "Forbidden", "access denied" and "you do
# not have permission" are said to strangers too.
_ABOUT_ACCOUNT = re.compile(r"\b(?:another|different|other) (?:user|customer|account|owner|tenant|member|person)\b|"
                            r"\b(?:not|only) (?:the|its|an?) owner\b|"
                            r"(?:\bnot|n['’]t) (?:yours|your own|belong to you)\b|\bbelongs? to someone else\b|"
                            r"\byour (?:role|account|plan|group|team|subscription)\b|"
                            r"\binsufficient[ _](?:role|scope|privileges?)\b", re.I)


def speaks_of_login(body: str) -> bool:
    """Whether the visible text of an answer is about logging in, or a session that ended."""
    return bool(_ABOUT_LOGIN.search(visible_text(body)[:2000]))


def _speaks_of_login(probe: Any) -> bool:
    return (probe.status in (401, 407) or bool(login_redirect(probe.status, getattr(probe, "headers", None)))
            or speaks_of_login(probe.body))


async def _recognised(leg: Any, url: str, ident: dict, refused: Any, anon: Any) -> bool:
    """Whether the refusal itself shows that the application knew the identity: another status
    than the anonymous answer, or words of its own that a second read repeats. With no
    anonymous answer (`anon` None: a write is never sent without a login) only words about the
    account count. A clock, a
    request id and the identity's own name, echoed, are no such words."""
    if _speaks_of_login(refused):
        return False
    if anon is None:
        return bool(_ABOUT_ACCOUNT.search(_said(refused.body)))
    if refused.status != anon.status:
        return True
    own = _own_words(refused, anon, ident)
    if not own:
        return False
    try:
        again = await leg._probe_identity(url, ident)
    except Exception:  # boundary: no second answer, so nothing says the words are stable
        return False
    return again.status == refused.status and bool(own & _own_words(again, anon, ident))


def _said(body: str) -> str:
    """What an answer says: the values of a JSON one (its field names are no message), else its text."""
    try:
        doc = json.loads(body or "")
    except (ValueError, RecursionError):
        return visible_text(body)
    left: list[Any] = [doc]
    out: list[str] = []
    while left:
        item = left.pop()
        left += item.values() if isinstance(item, dict) else item if isinstance(item, list) else ()
        if isinstance(item, str):
            out.append(item)
    return " ".join(out)


def _own_words(answer: Any, anon: Any, ident: dict) -> set[str]:
    named = words(f"{ident.get('name') or ''} {ident.get('principal_id') or ''} {ident.get('role') or ''}")
    return {w for w in markers(_said(answer.body), [_said(anon.body)]) - named if re.search(r"[^\W\d_]{3}", w)}


def _own_reads(leg: Any, url: str, ident: dict) -> list[tuple[str, tuple | None]]:
    """(address, the answer captured from it or None) of pages only this identity should get:
    its declared session probe, then its own captured reads of the same origin."""
    run = leg.run_context
    origin = ScopePolicy.origin_of(url)
    found: list[tuple[str, tuple | None]] = []
    session = run.sessions.get(ident.get("session_ref")) if run is not None else None
    if session is not None:
        path = (session.login or {}).get("session_probe")
        if isinstance(path, str) and path:
            found.append((urljoin(session.login_base or url, path), None))
        if (cfg := run.transport_settings().session_probe) is not None and cfg.path:
            found.append((urljoin(url, cfg.path), None))
    from harness.run_tokens import issued_identity
    context = getattr(run, "experiment_context", None) or {}
    for item in (context.get("captured") or ())[:600]:
        def field(name: str, item: Any = item) -> Any:
            return item.get(name) if isinstance(item, dict) else getattr(item, name, None)
        address, status, body = str(field("url") or ""), field("response_status"), field("response_body") or ""
        if (str(field("method") or "GET").upper() == "GET" and urlsplit(address)[:4] != urlsplit(url)[:4]
                and not refusal(status, body)
                and issued_identity([ident], field("request_headers"), run.sessions if run else None)):
            found.append((address, (status, body)))
    return [(a, seen) for a, seen in found if ScopePolicy.origin_of(a) == origin]


async def _still_works(leg: Any, address: str, seen: tuple | None, ident: dict) -> str:
    """"" when `ident` still gets its own page at `address`; else what the read showed."""
    page = urlsplit(address).path
    own = await leg._probe_identity(address, ident)
    if not own.status or (why := refusal(own.status, own.body)):
        return f"its own page {page} did not answer it (" + (why if own.status else "not sent") + ")"
    if _speaks_of_login(own):
        return f"its own page {page} asks for a login"
    other = await leg._probe(address, {}, leg._anonymous_session_ref())
    if not other.status:
        return f"{page} could not be read without the identity"
    if not access_shown((own.status, own.body), seen or (own.status, own.body), [(other.status, other.body)]):
        return f"{page} does not show the identity: it looks the same without it, or no longer as captured"
    if seen is None and other.status == own.status:
        # No captured answer to hold it against: what sets the page apart must be there twice.
        again = await leg._probe_identity(address, ident)
        if not markers(own.body, [other.body]) & markers(again.body, [other.body]):
            return f"{page} looks the same without the identity"
    return ""


async def refusal_doubt(leg: Any, url: str, ident: dict, refused: Any, anon: Any) -> str:
    """Why `refused` is no evidence that access control held, or "" when it counts."""
    if await _recognised(leg, url, ident, refused, anon):
        return ""
    alone = f"{ident.get('name')!r} was refused as a request without a login may be (HTTP {refused.status})"
    for address, seen in _own_reads(leg, url, ident)[:1]:
        try:
            why = await _still_works(leg, address, seen, ident)
        except Exception as exc:  # boundary: no answer, so nothing shows the session works
            why = f"the control read of {urlsplit(address).path} failed ({type(exc).__name__})"
        return f"{alone}, and {why}" if why else ""
    return f"{alone}, and no page is known that shows whether its session still works"
