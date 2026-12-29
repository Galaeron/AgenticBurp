"""Walks an authorization request step by step, as the browser of an account the run owns.

Every redirect is followed by hand, and the walk ends before a request leaves for a redirect
address: that `Location` is read, never visited. On the way it can sign in once with the login
the operator declared, on that login's own origin, and agree to a consent page that asks for no
more than the captured request did. A failed login, a lockout, a captcha or a second factor ends
the check for that account.

Codes, tokens and passwords go to the check's keeper (private_sends) as soon as they are read.
"""
from __future__ import annotations

import json
import re
import secrets
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit

import httpx

from harness import private_sends
from harness.access_shown import refusal
from harness.run_context_requests import TypedRequest
from harness.run_context_scope import ScopePolicy
from harness.security import is_identity_credential_header
from .oauth_known import KnownClient, bare
from .owned_login import OwnedLogin
from .probe_leg import Sender, Stopped

LEG = "oauth_flow"
OURS = ".invalid"       # reserved (RFC 2606): it resolves nowhere, and nothing is sent to it
_REDIRECTS = (301, 302, 303, 307, 308)
_ALLOW = re.compile(r"\b(?:allow|accept|approve|authori[sz]e|agree|grant|yes|consent|continue|confirm)\b", re.I)
_DENY = re.compile(r"\b(?:deny|decline|cancel|reject|refuse|no|disallow|don.?t|back)\b", re.I)
_ASKS_CONSENT = re.compile(r"consent|authori[sz]|permission|wants to|would like to|grant|allow", re.I)
_CAPTCHA = re.compile(r"captcha|cf-turnstile", re.I)
_SECOND_FACTOR = re.compile(r"otp|totp|mfa|2fa|two.?factor|one.?time|verification.?code|authenticator", re.I)
_LOCKED = re.compile(r"(?:account|user)[^.<]{0,40}(?:locked|disabled|suspended|blocked)|too many[^.<]{0,30}(?:attempt|login|tr(?:y|ies))", re.I)
_SCOPE_FIELD = re.compile(r"scope", re.I)
_USER_FIELD = re.compile(r"user|email|login|identifier|account", re.I)


class AccountEnded(Stopped):
    """This account takes no further part in the check."""


class Note:
    """What evidence keeps of an answer that may hold a code or a token."""
    withheld = "[body withheld: it may hold a code or a token] "

    def __call__(self, status: int, body: str) -> str:
        doc = _json(body)
        if doc is not None:
            error = str(doc.get("error") or "")
            return (f"JSON object with {len(doc)} fields"
                    + (", an access token among them" if doc.get("access_token") else "")
                    + (f", error {error}" if re.fullmatch(r"[a-z_]{3,40}", error) else ""))
        return f"{len(body)} characters" + (", a page with a form" if "<form" in body.lower() else "")


def _json(body: str | None) -> dict | None:
    try:
        doc = json.loads(body or "")
    except (ValueError, RecursionError):
        return None
    return doc if isinstance(doc, dict) else None


# -- pages ---------------------------------------------------------------------------------------

@dataclass
class Form:
    action: str = ""
    method: str = "GET"
    fields: list[tuple[str, str, str, bool]] = field(default_factory=list)      # name, value, type, on
    buttons: list[tuple[str, str, str]] = field(default_factory=list)           # name, value, text

    def of_type(self, *types: str) -> list[str]:
        return [name for name, _, kind, _ in self.fields if kind in types]

    def filled(self, button: tuple[str, str, str] | None, values: dict[str, str]) -> list[tuple[str, str]]:
        """What a browser submits; a box that offers a scope counts as ticked."""
        out = [(n, values.get(n, v)) for n, v, kind, on in self.fields
               if n and (on or n in values or kind == "checkbox" and _SCOPE_FIELD.search(n))]
        return out + ([(button[0], button[1])] if button and button[0] else [])


class _Forms(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[Form] = []
        self._form: Form | None = None
        self._button: list[str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        got = {k: v or "" for k, v in attrs}
        if tag == "form":
            self._form = Form(got.get("action", ""), (got.get("method") or "GET").upper())
            self.forms.append(self._form)
        elif self._form is not None and tag == "input":
            kind = (got.get("type") or "text").lower()
            if kind in ("submit", "image"):
                self._form.buttons.append((got.get("name", ""), got.get("value", ""), got.get("value", "")))
            elif kind not in ("button", "reset", "file"):
                on = "checked" in got if kind in ("checkbox", "radio") else True
                self._form.fields.append((got.get("name", ""), got.get("value", ""), kind, on))
        elif self._form is not None and tag == "button" and (got.get("type") or "submit").lower() == "submit":
            self._button = [got.get("name", ""), got.get("value", ""), ""]

    def handle_data(self, data: str) -> None:
        if self._button is not None:
            self._button[2] += data

    def handle_endtag(self, tag: str) -> None:
        if tag == "button" and self._button is not None and self._form is not None:
            name, value, text = self._button
            self._form.buttons.append((name, value, text.strip()))
            self._button = None
        elif tag == "form":
            self._form = None


def forms_of(body: str) -> list[Form]:
    parser = _Forms()
    parser.feed(body[:500_000])
    return parser.forms


# -- the end of a walk -------------------------------------------------------------------------------

@dataclass
class Landing:
    """Where the server sent the browser with its answer. Read from `Location`, never visited."""
    address: str                    # without query and fragment
    params: dict[str, str]          # the query's and the fragment's, in memory only
    out: Any                        # the outcome that carried it

    @property
    def code(self) -> str:
        return self.params.get("code", "")

    @property
    def token(self) -> str:
        return self.params.get("access_token") or self.params.get("id_token") or ""

    @property
    def error(self) -> str:
        said = self.params.get("error", "")
        return said if re.fullmatch(r"[a-z_]{3,40}", said) else "an error" if said else ""


# -- an account's browser ------------------------------------------------------------------------------

@dataclass
class Writes:
    """What one client has cost in this run, over its examination and every proof."""
    most: int
    used: int = 0


class Wire(Sender):
    """The check's way out: probe_leg's sender, every answer withheld from evidence.

    `writes` is the client's total. An undo goes out even when it is used up: something would stay
    changed otherwise. While `revoking` is set (the address and the tokens this flow was issued) nothing but
    their revocation goes out, at most twice a token, and it is not part of the total."""
    writes: Writes | None = None
    revoking: tuple[str, dict[str, int]] | None = None

    def _count(self, method: str, url: str, changes: bool, restore: str, revoked: str) -> None:
        if self.revoking is not None:
            address, tokens = self.revoking
            if method != "POST" or url != address or tokens.get(revoked, 0) < 1:
                raise Stopped("only the tokens of this flow are revoked now")
            tokens[revoked] -= 1
        elif self.writes is not None and (method != "GET" or changes):
            if self.writes.used >= self.writes.most and not restore:
                raise Stopped(f"this client's total of {self.writes.most} writes in one run is used up "
                              "(validators.oauth.max_writes)")
            self.writes.used += 1

    async def send_as(self, method: str, url: str, credential: dict[str, str], *, headers: dict | None = None,
                      body: str | None = None, restore: str = "", changes: bool = False, revoked: str = "") -> Any:
        """One request with these credentials, and with no other. No redirect is followed.
        `changes`: a GET that is a write all the same; `revoked`: the digest of the token it revokes."""
        self._count(method, url, changes, restore, revoked)
        request = TypedRequest(method, url, headers=dict(headers or {}), body=body, restore_ref=restore,
                               answer_note=Note())
        sessions, ref = self.run.sessions, None
        if credential:
            ref = f"{LEG}-{secrets.token_hex(6)}"
            sessions.register(ref, ref, headers=credential, allowed_origins=[url], ephemeral=True)
        try:
            return await self.request(request, ref)
        finally:
            if ref:
                await sessions.unregister(ref)


class Account:
    """One identity of the run: its cookies at the server, and at most one login."""

    def __init__(self, session: Any, login: OwnedLogin | None):
        self.session, self.login = session, login
        self.jar = httpx.Cookies()
        self.stored = {k: v for k, v in (session.headers or {}).items() if is_identity_credential_header(k)}
        self.fresh: dict[str, str] = {}         # what the declared login handed out as a header
        self.signed_in = False
        self.ended = ""                         # why it takes no further part

    @property
    def name(self) -> str:
        return self.session.name or self.session.principal_id

    @property
    def login_name(self) -> str:
        return str(self.login.fields.get(self.login.user_key) or "") if self.login else self.session.name or ""

    def credential(self, url: str) -> dict[str, str]:
        """The credential headers this account's browser sends to `url`."""
        out = dict(self.stored) if ScopePolicy.origin_of(url) in self.session.allowed_origins else {}
        if self.login and self.fresh and ScopePolicy.origin_of(url) == ScopePolicy.origin_of(self.login.url):
            out.update(self.fresh)
        probe = httpx.Request("GET", url)
        self.jar.set_cookie_header(probe)
        fresh = probe.headers.get("cookie", "")
        name = next((k for k in out if k.lower() == "cookie"), "Cookie")
        if fresh:
            newer = {pair.split("=", 1)[0].strip() for pair in fresh.split(";")}
            old = [p.strip() for p in out.get(name, "").split(";")
                   if p.strip() and p.split("=", 1)[0].strip() not in newer]
            out[name] = "; ".join([*old, fresh])
        return out

    def learn(self, method: str, url: str, out: Any, keeper: private_sends.Keeper) -> None:
        self.jar.extract_cookies(out.to_httpx_response(method, url))
        keeper.keep(*(c.value for c in self.jar.jar))


class Walk:
    """Authorization requests of one client, as one account."""

    def __init__(self, wire: Wire, client: KnownClient, account: Account, keeper: private_sends.Keeper, max_steps: int):
        self.wire, self.client, self.account, self.keeper, self.max_steps = wire, client, account, keeper, max_steps
        self.scope = wire.run.scope

    async def authorize(self, changed: dict[str, str | None] | None = None,
                        redirects: list[str] | None = None) -> Landing | None:
        """The landing of the client's authorization request, with these parameters changed (None:
        left out) and `redirects` in place of its address. None: the server ended on a page of its own."""
        asked: dict[str, str | None] = {**self.client.asked, **(changed or {})}
        for name in ("state", "nonce"):
            if self.client.asked.get(name):
                asked[name] = secrets.token_urlsafe(24)
        addresses = redirects or [self.client.redirect]
        pairs = [(k, v) for k, v in asked.items() if v is not None and k != "redirect_uri"]
        pairs += [("redirect_uri", a) for a in addresses]
        url = f"{self.client.authorize_url}?{urlencode(pairs)}"
        watched = {bare(a) for a in addresses} | {bare(r) for r in self.client.redirects}
        return await self._walk(url, watched, asked.get("state") or "")

    def _landing(self, url: str, watched: set[str], state: str, out: Any) -> Landing | None:
        parts = urlsplit(url)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        params.update(parse_qsl(parts.fragment, keep_blank_values=True))
        self.keeper.keep(*(params.get(k) for k in ("code", "access_token", "id_token", "refresh_token")))
        host = (parts.hostname or "").lower()
        answers = any(params.get(k) for k in ("code", "access_token", "id_token", "error"))
        if (bare(url) in watched or parts.scheme.lower() not in ("http", "https") or host.endswith(OURS)
                or answers and (state and params.get("state") == state
                                or ScopePolicy.origin_of(url) != self.client.server)):
            return Landing(bare(url), params, out)
        return None

    async def _walk(self, start: str, watched: set[str], state: str) -> Landing | None:
        method, url, body = "GET", start, None
        for _ in range(self.max_steps):
            if (urlsplit(url).hostname or "").lower().endswith(OURS):    # never reached: _landing ends first
                raise Stopped("a redirect address of ours is never visited")
            out = await self._send(method, url, body)
            location = next((v for k, v in out.headers.items() if k.lower() == "location"), "")
            if out.status in _REDIRECTS and location:
                target = urljoin(url, location)
                if landing := self._landing(target, watched, state, out):
                    return landing
                if not self.scope.in_scope(target):
                    raise Stopped(f"the server sends the browser to {urlsplit(target).hostname}, "
                                  "which is not in the allowed hosts")
                if out.status not in (307, 308):
                    method, body = "GET", None
                elif ScopePolicy.origin_of(target) != ScopePolicy.origin_of(url):
                    raise Stopped("the server passes a form on to another origin")
                url = target
                continue
            step = await self._answer(url, out, start)
            if step is None:
                return None
            method, url, body = step
        raise Stopped(f"the flow did not end within {self.max_steps} steps")

    async def _send(self, method: str, url: str, body: str | None) -> Any:
        headers = {"Content-Type": "application/x-www-form-urlencoded"} if body is not None else {}
        out = await self.wire.send_as(method, url, self.account.credential(url), headers=headers, body=body)
        self.account.learn(method, url, out, self.keeper)
        return out

    def _end(self, why: str) -> AccountEnded:
        self.account.ended = why
        return AccountEnded(f"{self.account.name}: {why}")

    async def _answer(self, url: str, out: Any, start: str) -> tuple[str, str, str | None] | None:
        """The next request after a page, or None when the page is the server's last word."""
        text = out.body or ""
        forms = forms_of(text)
        if _LOCKED.search(text):
            raise self._end("the server says that the account is locked or was tried too often")
        login = next((f for f in forms if f.of_type("password")), None)
        if login is not None or forms and _CAPTCHA.search(text):
            if _CAPTCHA.search(text):
                raise self._end("the login asks for a captcha")
        if login is not None:
            return self._sign_in(url, login)
        if any(_SECOND_FACTOR.search(name) for f in forms for name in f.of_type("text", "tel", "number")):
            raise self._end("the login asks for a second factor")
        if out.status == 200 and (consent := self._consent(url, text, forms)):
            return consent
        if out.status in (401, 403) or out.status == 200 and not forms and not self.account.signed_in:
            if self.account.login is not None and not self.account.signed_in and self._login_here():
                await self._declared_login()
                return "GET", start, None
            if out.status == 401:
                raise self._end("the server does not take the stored session, and there is no declared login for it")
        return None

    def _login_here(self) -> bool:
        login = self.account.login
        return login is not None and ScopePolicy.origin_of(login.url) == self.client.server

    def _sign_in(self, url: str, form: Form) -> tuple[str, str, str | None]:
        """The declared login typed into the server's own form, once and on the login's own origin."""
        account, login = self.account, self.account.login
        target = urljoin(url, form.action or url)
        if account.signed_in:
            raise self._end("the declared login did not sign it in")
        if login is None:
            raise self._end("the server asks for a login, and this identity has no declared one")
        origin = ScopePolicy.origin_of(login.url)
        if origin != ScopePolicy.origin_of(url) or origin != ScopePolicy.origin_of(target) or form.method != "POST":
            raise self._end("the login form is not on the origin of the declared login")
        names = form.of_type("text", "email", "tel")
        user = next((n for n in names if n == login.user_key), None) or next(
            (n for n in names if _USER_FIELD.search(n)), None)
        if user is None:
            raise self._end("the login form names no user field")
        account.signed_in = True
        self.keeper.keep(login.password)
        filled = form.filled(form.buttons[0] if form.buttons else None,
                             {user: str(login.fields[login.user_key]), form.of_type("password")[0]: login.password})
        return "POST", target, urlencode(filled)

    async def _declared_login(self) -> None:
        """The login request the operator declared, for a server whose login is no form."""
        account, login = self.account, self.account.login
        assert login is not None
        account.signed_in = True
        self.keeper.keep(login.password)
        before = len(list(account.jar.jar))
        request = login.request()
        out = await self.wire.send_as(request.method, request.url, {}, headers=request.headers, body=request.body)
        account.learn(request.method, request.url, out, self.keeper)
        account.fresh = login.credential_headers(out.status, out.body, out.headers) or {}
        self.keeper.keep(*(v.split(" ", 1)[-1] for v in account.fresh.values()))
        if _LOCKED.search(out.body or ""):
            raise self._end("the server says that the account is locked or was tried too often")
        given = account.fresh or len(list(account.jar.jar)) > before
        if not given or out.status not in _REDIRECTS and refusal(out.status, out.body or ""):
            raise self._end("the declared login did not sign it in")

    def _consent(self, url: str, text: str, forms: list[Form]) -> tuple[str, str, str | None] | None:
        """The agreeing button of a consent page that asks for no more than the capture shows."""
        if not _ASKS_CONSENT.search(text):
            return None
        for form in forms:
            said = [b for b in form.buttons if _ALLOW.search(" ".join(b)) and not _DENY.search(b[2] or b[1])]
            if not said:
                continue
            allowed = set(self.client.asked.get("scope", "").split())
            shown = {part for name, value, _, _ in form.fields if _SCOPE_FIELD.search(name)
                     for part in value.split()}
            if shown - allowed:
                raise Stopped("the consent page asks for more scopes than the capture shows; it was not agreed to")
            target = urljoin(url, form.action or url)
            if ScopePolicy.origin_of(target) != ScopePolicy.origin_of(url):
                raise Stopped("the consent form goes to another origin")
            filled = urlencode(form.filled(said[0], {}))
            if form.method == "POST":
                return "POST", target, filled
            return "GET", f"{bare(target)}?{filled}", None
        return None


__all__ = ["LEG", "OURS", "Account", "AccountEnded", "Landing", "Note", "Walk", "Wire", "Writes", "forms_of"]
