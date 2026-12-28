"""Does the session a retest was given still work? One request, before the validator runs.

A session that has ended is refused everywhere, and a validator reads that refusal as the
defence holding: a retest would call the issue fixed. `check` sends one GET through the run's
transport with the session, to `transport.session_probe` when the operator named one, else to
the recorded request's own address (a recorded write is never repeated for this), and says

  refused   the session was turned away or a login page came back;
  works     the probe answered as expected, or the recorded read was served again;
  unclear   anything else. A 403 on the recorded address may be the very defence the retest
            looks for, and an answer to a GET says little about a recorded write, so a
            verdict that rests on a refusal needs a session_probe then.

An address that looks as if reading it changes something (/orders/7/delete, /logout) is not
requested for this: the check says `unclear` and sends nothing.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

WORKS, REFUSED, UNCLEAR = "works", "refused", "unclear"
_PASSWORD_FIELD = re.compile(r"<input\b[^>]{0,500}\btype\s*=\s*[\"']?password", re.I)
_SCAN = 200_000


@dataclass(frozen=True)
class SessionCheck:
    verdict: str
    why: str
    requests: int = 0   # what the check sent


def _judge(status, headers, body: str, url: str, *, expected: tuple[int, ...] | None, recorded) -> tuple[str, str]:
    """(verdict, why) for one answer. `expected`: the statuses the operator's probe names;
    None when the recorded request's address was read instead."""
    from harness.access_shown import refusal
    from harness.validators.cross_identity_session import speaks_of_login
    from harness.validators.probe_refusal import login_redirect
    page, body = urlsplit(url).path or "/", (body or "")[:_SCAN]
    if login := login_redirect(status, headers, url):
        return REFUSED, f"{page} redirects to {login}"
    if status in (401, 407):
        return REFUSED, f"HTTP {status} from {page}"
    if status is None or status >= 500 or status == 429:
        return UNCLEAR, f"{page} answered HTTP {status}"
    login_form = bool(_PASSWORD_FIELD.search(body))
    if expected is not None:
        if status not in expected:
            return REFUSED, f"HTTP {status} from the session probe {page}"
        if login_form or (refusal(status, body) and speaks_of_login(body)):
            return REFUSED, f"the session probe {page} answers with a login page"
        return WORKS, ""
    before = (recorded.response_body or "")[:_SCAN]
    if login_form and not _PASSWORD_FIELD.search(before):
        return REFUSED, f"{page} answers with a login page"
    why = refusal(status, body)
    if why and 200 <= status < 300 and refusal(status, before):
        why = ""   # the captured page said that too
    if why and speaks_of_login(body):
        return REFUSED, f"{page} asks for a login ({why})"
    if why or (recorded.method or "GET").upper() not in ("GET", "HEAD") or (
            speaks_of_login(body) and not speaks_of_login(before)):
        return UNCLEAR, why or f"a GET of {page} does not show whether the session still works"
    return WORKS, ""


async def check(run_context, exchange, session_ref: str | None) -> SessionCheck:
    """Send the one request and judge its answer. `exchange` is the recorded request with
    its live values."""
    from harness.destructive_urls import state_change
    from harness.run_context import ScopePolicy, TypedRequest
    from harness.run_context_send import _HEALTH_CAPABILITY   # its answers feed no session bookkeeping: no second request
    probe = run_context.transport_settings().session_probe
    method, url, expected, headers = "GET", exchange.url, None, {}
    if probe is not None and probe.path:
        named = (200,) if probe.expect_status is None else probe.expect_status
        expected = (named,) if isinstance(named, int) else tuple(named)
        method = (probe.method or "GET").upper()
        url = (ScopePolicy.origin_of(exchange.url) or "") + probe.path
    else:
        # A GET of a recorded write's address is the harness's own idea: every verb in it counts.
        found = state_change(url, guessed=(exchange.method or "GET").upper() not in ("GET", "HEAD"))
        if found is not None:
            return SessionCheck(UNCLEAR, f"{urlsplit(url).path or '/'} was not requested to find out: "
                                         f"reading it may change something ({found.word})")
        headers = {k: v for k, v in exchange.request_headers.items() if k.lower() != "content-type"}
    before = run_context.budget.used
    out = await run_context.target_transport().execute(
        TypedRequest(method, url, headers=headers), capability=_HEALTH_CAPABILITY,
        session_ref=session_ref, max_redirects=0)
    sent = run_context.budget.used - before
    if not out.ok or out.status is None:
        return SessionCheck(UNCLEAR, f"the request that checks it got no answer ({out.error or out.outcome})", sent)
    verdict, why = _judge(out.status, out.headers, out.body, url, expected=expected, recorded=exchange)
    return SessionCheck(verdict, why, sent)
