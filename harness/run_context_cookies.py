"""Cookies of anonymous sends, split from run_context.py (ARC-9).

The run's anonymous principal never carries a cookie an earlier response set.
Before 2026-11-30 the run's default client (used for every send with no session,
and for a session's hop off its own origin) kept one cookie jar for the whole run:
a cookie-based login sent anonymously (session refresh, owned_login, a SAML ACS
post) left its session in that jar, and every later "anonymous" control rode it.

The run's "anonymous" session (a registered identity with no credential) had the
same defect through its own persistent jar. Granularity is one send:
`TargetTransport._execute` builds a jar per call (`send_cookies`), so a redirect
chain inside one send carries the cookies its own hops set -- as a browser
following the redirect would -- and nothing survives the call. The default
client's own jar stores nothing (`no_store`).

A caller whose anonymous steps must share cookies (read a form, then submit it
with the CSRF token bound to the pre-session cookie) asks for it by name:

    with anonymous_cookie_flow("form_baseline"):
        ...   # anonymous sends here share one jar, dropped when the block ends

A flow applies only to the anonymous principal: a send with no session, or with a
run session that carries no credential (`keeps_cookies`). An identity's client keeps
no cookie between sends; an ephemeral credential-less session a check registered for
its own steps uses its own jar (`private_jar`, ManagedSession.client). Flows nest (the inner one wins) and follow the
asyncio task context, so tasks created inside the block share its jar.
"""
from __future__ import annotations

import contextlib
import contextvars
from dataclasses import dataclass, field
from http.cookiejar import CookieJar

import httpx


class _NoStoreCookieJar(CookieJar):
    """A cookie jar that never stores anything (every Set-Cookie is dropped)."""

    def set_cookie(self, cookie):
        return None

    def set_cookie_if_ok(self, cookie, request):
        return None

    def extract_cookies(self, response, request):
        return None


def no_store(client: httpx.AsyncClient) -> httpx.AsyncClient:
    """`client` with a jar that never keeps a cookie between sends (the run's
    default client). Returns the same client."""
    client.cookies = _NoStoreCookieJar()   # httpx wraps a bare CookieJar as is
    return client


@dataclass
class AnonymousCookieFlow:
    """A named sequence of anonymous sends that share one cookie jar."""
    name: str
    jar: httpx.Cookies = field(default_factory=httpx.Cookies, repr=False)


_flow: contextvars.ContextVar = contextvars.ContextVar("anonymous_cookie_flow", default=None)


@contextlib.contextmanager
def anonymous_cookie_flow(name: str):
    """Opt in: the anonymous sends inside this block share one cookie jar."""
    if not str(name or "").strip():
        raise ValueError("an anonymous cookie flow needs a name")
    flow = AnonymousCookieFlow(str(name))
    token = _flow.set(flow)
    try:
        yield flow
    finally:
        _flow.reset(token)


def current_flow() -> AnonymousCookieFlow | None:
    return _flow.get()


def keeps_cookies(session) -> bool:
    """True when `session` sends on its own client, not as the anonymous principal: it
    carries identity credentials, or it is an ephemeral session a check registered for
    its own steps (see private_jar). A run identity with no
    credential (the run's "anonymous" session, an anonymous role) is the anonymous
    principal: its sends go out like a send with no session."""
    from harness.security import is_identity_credential_header
    return session is not None and (bool(session.ephemeral) or any(
        is_identity_credential_header(k) for k in (session.headers or {})))


def private_jar(session) -> bool:
    """True when `session` is an ephemeral, credential-less session a check registered
    for its own steps (nosql's pre-auth login): the only session whose client stores
    cookies. An identity's client stores none (harness.target_cookies); its redirect
    hops carry a cookie within one call (SendCall.carry)."""
    from harness.security import is_identity_credential_header
    return session is not None and bool(session.ephemeral) and not any(
        is_identity_credential_header(k) for k in (session.headers or {}))


def send_cookies(session) -> tuple[bool, httpx.Cookies]:
    """(keeps_cookies(session), the jar of this execute() call): the open flow's
    jar for the anonymous principal, else a fresh one that lives only for this
    call's redirect hops (and for a session's hops off its own origin)."""
    keeps = keeps_cookies(session)
    flow = _flow.get()
    return keeps, (flow.jar if flow is not None and not keeps else httpx.Cookies())


def with_jar_cookies(jar: httpx.Cookies, anonymous: bool, method: str, url: str,
                     headers: dict) -> dict:
    """`headers` plus a Cookie header from `jar` for `url` (domain/path/secure
    rules applied) when this hop goes out on the default client (`anonymous`).
    A Cookie header already present is kept as it is."""
    if (not anonymous or not len(jar)
            or any((k or "").lower() == "cookie" for k in headers)):
        return headers
    probe = httpx.Request(method, url)
    jar.set_cookie_header(probe)
    value = probe.headers.get("cookie")
    return {**headers, "Cookie": value} if value else headers


def keep_cookies(jar: httpx.Cookies, anonymous: bool, response) -> None:
    """Store a default-client hop's Set-Cookie in this send's (or flow's) jar.
    A session's own hop is not stored here: its cookies stay in its own jar."""
    if not anonymous:
        return
    try:
        response.request   # httpx raises RuntimeError on a response built without one
    except (AttributeError, RuntimeError):
        return
    jar.extract_cookies(response)
