"""An anti-forgery token that is not tied to the session it was given to (WSTG-SESS-05),
`validators.csrf.other_session_token`, off by default.

Asked only after the csrf leg saw the form refused without its token, so a token is checked.
Another identity of the run opens the same form page and is given its own token. The captured
request is then sent twice as the captured user: with a made-up token of the same shape, which
must be refused, and with the other identity's token. If that one is accepted, any holder of an
account can supply a token that works in someone else's session.

An observation with a hand check, never a confirmation: as everywhere in this leg, the harness
attaches the session cookie itself, so only a real cross-site page proves the attack. Both posts
are writes and pass the leg's own write gate and write limit.
"""
from __future__ import annotations

import re
import secrets
import string
from urllib.parse import parse_qsl, urlencode, urlsplit

from harness.form_prerequisites import answer_fields
from harness.intermediary_block import throttled
from harness.models import HttpExchange

_MAX_OTHERS = 3


def _made_up(token: str) -> str:
    """A random token of the same length and character classes."""
    def like(c: str) -> str:
        if c in string.digits:
            return secrets.choice(string.digits)
        if c in string.hexdigits.lower():
            return secrets.choice("abcdef")
        if c in string.ascii_lowercase:
            return secrets.choice(string.ascii_lowercase)
        return secrets.choice(string.ascii_uppercase) if c in string.ascii_uppercase else c
    return "".join(like(c) for c in token)


def _sent_token(exchange: HttpExchange, names: re.Pattern) -> tuple[str, str, str] | None:
    """("body" | "header", name, value) of the one token the captured request carried."""
    for name, value in parse_qsl(exchange.request_body or "", keep_blank_values=True):
        if value and names.search(name):
            return "body", name, value
    return next((("header", k, str(v)) for k, v in (exchange.request_headers or {}).items()
                 if v and names.search(str(k)) and str(k).lower() != "cookie"), None)


def _page_token(body: str, sent: tuple[str, str, str], names: re.Pattern) -> str:
    """The token the form page gives out for the submitted field, or for a header token the
    one value its token-named fields share."""
    found = {k: str(v) for k, v in answer_fields(body or "").items()}
    if sent[0] == "body":
        return found.get(sent[1], "")
    named = {v for k, v in found.items() if names.search(k)}
    return named.pop() if len(named) == 1 else ""


def _form_page(exchange: HttpExchange) -> str:
    """The page that posted the form: its Referer on the same origin, else the form's own URL."""
    referer = next((str(v) for k, v in (exchange.request_headers or {}).items() if str(k).lower() == "referer"), "")
    a, b = urlsplit(referer), urlsplit(exchange.url)
    return referer if (a.scheme, a.netloc) == (b.scheme, b.netloc) else exchange.url


async def other_session_note(ctx, exchange: HttpExchange, method: str, names: re.Pattern, *,
                             capability: str, case_ref: str = "") -> tuple[bool, str]:
    """(accepted, what was seen). `accepted` is True only when the made-up token was refused
    and another identity's token was accepted in the captured user's session."""
    from harness.run_context import TypedRequest
    from .injection_targets import replay_headers
    from .transport import bind_session
    sent = _sent_token(exchange, names)
    if sent is None:
        return False, "another user's token was not tried: the request carries no token field or header"
    where, name, value = sent
    own_ref, headers = bind_session(ctx, replay_headers(exchange))
    run = ctx.executor()

    async def execute(verb, url, body, hdrs, ref):
        return await run.execute(TypedRequest(verb, url, headers=hdrs, body=body), capability=capability,
                                 session_ref=ref, case_ref=case_ref, max_redirects=0)

    other, others = "", [i for i in ctx.sessions.identities() if i.session_id != own_ref and i.headers][:_MAX_OTHERS]
    for ident in others:
        page = await execute("GET", _form_page(exchange), None, {}, ident.session_id)
        other = _page_token(page.body or "", sent, names) if page.ok and page.status == 200 else ""
        if other and other != value:
            break
        other = ""
    if not other:
        return False, ("another user's token was not tried: " + (
            "no other signed-in identity" if not others else "the form page gave no other identity a token of its own"))

    async def post(token: str):
        if where == "header":
            return await execute(method, exchange.url, exchange.request_body or None,
                                 {**headers, name: token}, own_ref)
        pairs = [(k, token if k == name else v)
                 for k, v in parse_qsl(exchange.request_body or "", keep_blank_values=True)]
        return await execute(method, exchange.url, urlencode(pairs), headers, own_ref)

    answers = []
    for token in (_made_up(other), other):
        got = await post(token)
        if not got.executed or got.status is None or throttled(got.status):
            return False, f"another user's token was not decided: {got.outcome if not got.executed else got.status}"
        answers.append(got.status)
        if token != other and got.status < 400:
            return False, f"another user's token was not tried: a made-up token is not refused (HTTP {got.status})"
    seen = f"made-up token: HTTP {answers[0]}; another user's token: HTTP {answers[1]}"
    return answers[1] < 400, seen
