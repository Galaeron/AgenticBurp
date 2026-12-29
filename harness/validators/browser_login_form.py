"""browser_storage's `login_form` part: what a page keeps once its own login form was filled in.

Many single-page applications store their token only when somebody signs in by the form, so a page load with the
captured login shows nothing. This part types the login an identity of the run declares into that form, once.

- One attempt for a site in a run, whatever comes of it: no second one after a refusal, a captcha, a second factor or
  a sign of a lockout, and then no other login of this check there either. No value is guessed.
- Only on the declared login's own origin. The page: `role.login.page`, else a captured page with a password field.
- The one login request passes the gate as a write under `mutating_ceiling_by_check.browser_storage`
  (browser_driver_login); whatever else the page writes is held, and so is a password that goes anywhere else.
- The proof is browser_storage's own. The operator's captured session is looked at again afterwards, and the
  result says that the session this check made stays signed in.

`v` is the BrowserStorageValidator and `s` its Visits; neither is imported, because that module imports this one.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, replace
from typing import Any
from urllib.parse import urljoin, urlsplit

from harness import destructive_urls
from harness.browser_driver_login import FormLogin
from harness.models import HttpExchange
from harness.run_context import ScopePolicy

from .base import ValidationResult
from .owned_login import OwnedLogin, owned_logins
from .page_loads import NotLoaded, OutOfPages, RunPages
from .probe_inputs import captured, write_refusal
from .probe_leg import Stopped

STORED = "stored_credential"
ENDED = "sessions_ended"            # RunPages.kept: why no further login is made on a site in this run
TRIED = "login_form_tried"
_PASSWORD_FIELD = re.compile(r"<input\b[^>]*\btype\s*=\s*[\"']?password\b", re.I)


@dataclass(frozen=True)
class Plan:
    """The login and the page of its form, or why there is none."""
    login: OwnedLogin | None = None
    page: str = ""
    why: str = ""


def plan(v: Any, exchange: HttpExchange, loads: RunPages, case_ref: str) -> Plan | None:
    """What to do for this address; None when the form of this site had its attempt."""
    run, origin = v.run_context, ScopePolicy.origin_of(exchange.url)
    netloc = urlsplit(exchange.url).netloc
    if (TRIED, origin) in loads.kept:
        return None if STORED in v.parts else Plan(why="the login form of this site was already tried in this run")
    login = next((x for x in owned_logins(run) if ScopePolicy.origin_of(x.url) == origin), None)
    if login is None:
        return Plan(why="no identity of this run declares its login for this site")
    if ended := loads.kept.get((ENDED, netloc)):
        return Plan(why=ended)
    if login.method not in ("POST", "PUT", "PATCH"):
        return Plan(why="the declared login is no request a form writes with")
    if why := write_refusal(run, "POST", v.name, case_ref, 1)[0]:
        return Plan(why=why)
    page, why = _page_of(run, login, exchange)
    return Plan(login, page, why)


def _page_of(run, login: OwnedLogin, exchange: HttpExchange) -> tuple[str, str]:
    """(the page of the login form, "") or ("", why there is none)."""
    origin = ScopePolicy.origin_of(login.url)
    named = str((getattr(login.session, "login", None) or {}).get("page") or "")
    if named:
        page = urljoin(login.url, named)
        if ScopePolicy.origin_of(page) != origin:
            return "", "the declared login page is on another origin than the login"
    else:
        page = next((x.url for x in (exchange, *captured(run))
                     if (x.method or "GET").upper() == "GET" and ScopePolicy.origin_of(x.url) == origin
                     and _PASSWORD_FIELD.search(x.response_body or "")), "")
        if not page:
            return "", "the declared login names no page (role.login.page), and no captured page of this site has a password field"
    if destructive_urls.state_change(page) is not None:
        return "", "the address of the login page looks as if opening it changes something"
    return page.split("#", 1)[0] if not named else page, ""


async def after(v: Any, s: Any, form: Plan | None, before: ValidationResult | None) -> ValidationResult:
    """The result of this part, joined with what the page load showed `before`."""
    if before is not None and before.status == "confirmed":
        return before
    if form is None or form.login is None or form.why:
        result = v._skipped(STORED, f"the login form: {form.why if form else 'already tried in this run'}")
    else:
        result = await _run(v, s, form.login, form.page)
    return _joined(before, result)


def _joined(before: ValidationResult | None, form: ValidationResult) -> ValidationResult:
    if before is None or form.status in ("confirmed", "inconclusive"):
        return form
    if form.status == "supported" and before.status != "supported":
        return form
    # Not tested by the form: what the page load showed stands, but it refutes nothing any more.
    held = before.control_outcome if form.status == "not_confirmed" else ""
    return replace(before, summary=f"{before.summary}. {form.summary}", control_outcome=held)


async def _run(v: Any, s: Any, login: OwnedLogin, page: str) -> ValidationResult:
    netloc = urlsplit(s.exchange.url).netloc
    s.pages.kept[(TRIED, ScopePolicy.origin_of(login.url))] = True
    order = FormLogin(login.url, login.method, str(login.fields.get(login.user_key) or ""), login.password, v.name, s.case_ref)
    try:
        s.captured = await v._captured_session(s, login)
        obs, failed = await s.take_any(s.probe.kept(page, {}, order))
        if not order.sent:
            why = f"a page load failed: {failed}" if failed and not order.why else order.why
            return v._skipped(STORED, f"the login form on {urlsplit(page).path}: {why}")
        if refused := _refused(order):
            s.pages.kept[(ENDED, netloc)] = (f"the login form was filled in once with the declared login of {login.label} and "
                                             f"{refused}; no further login is made on this site in this run")
            return v._open(STORED, s.pages.kept[(ENDED, netloc)])
        out = await v._operator_out(s)
        if out:
            s.pages.kept[(ENDED, netloc)] = (f"on {netloc} signing in through the form ended the operator's captured session: it worked "
                                             f"before and no longer does. Sign in again; no further login is made in this run")
        result = v._open(STORED, f"after the login form was used a page load failed: {failed}") if failed else \
            await _judged(v, s, login, order, obs, page)
        if out:
            result = replace(result, summary=f"{result.summary}. Note: {s.pages.kept[(ENDED, netloc)]}")
    except (OutOfPages, NotLoaded, Stopped) as stop:
        result = v._open(STORED, f"the login form: stopped before a decision: {stop}")
    return replace(result, summary=f"{result.summary}. The session this check made stays signed in") if order.sent else result


def _refused(order: FormLogin) -> str:
    """How the login did not work, or ""."""
    if order.code_asked:
        return "the page then asked for a second factor"
    if order.locked:
        return f"the site then spoke of a locked account or too many attempts (HTTP {order.status})"
    if not order.status:
        return order.why or "the login was not answered"
    if order.status >= 400:
        return f"was refused (HTTP {order.status})"
    return "the page still asks for the password" if order.form_left else ""


async def _judged(v: Any, s: Any, login: OwnedLogin, order: FormLogin, obs, page: str) -> ValidationResult:
    mine = v._session_of(s, login, order.status, order.body, order.headers)
    account, headers = None, mine.headers if mine else {}
    if mine is not None:
        account = await v._account_page(s, headers)
    if account is None and s.captured is not None:
        account, known = s.captured
        headers = headers or known
    result = await v._judged(
        s, obs, headers, f"The declared login of {login.label} was typed once into the page's own login form on "
                         f"{urlsplit(page).path}. After that", account)
    if result.status == "not_confirmed" and mine is None:
        result = v._open(STORED, "the login form was used, but the answer gave no session its declaration names, so whether it signed in "
                                 "is not known")
    if order.again:
        result = replace(result, summary=f"{result.summary}. The page tried to sign in {order.again} more time(s); that was held")
    if obs.with_password and result.status not in ("confirmed", "supported"):
        places = "; ".join(sorted({one.place for one in obs.with_password}))
        return v._lead(STORED, f"after the login form was used the typed password itself lies in {places}, where any script of the "
                               f"site reads it")
    return replace(result, summary=f"{result.summary} (after the page's own login form was filled in)")


__all__ = ["ENDED", "Plan", "after", "plan"]
