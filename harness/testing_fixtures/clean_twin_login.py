"""Clean-twin pages: signing in, sessions and second factors."""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import re
import secrets
from urllib.parse import urlencode

from .clean_twin_access import bearer, signed_token, token_claims
from .clean_twin_core import FORM, JSON, TOKENS, Capture, Reply, Request, Twin, page

_G = "login"
PASSWORD = "correct-horse-7741"     # both accounts, at every sign-in page
_BODY = json.dumps({"username": "alice", "password": PASSWORD})
_REFUSED = "That name and password do not match."


def _refusal() -> Reply:
    """The one answer for every failed sign-in."""
    return Reply({"error": _REFUSED}, 401)


def _login_page(title: str) -> Reply:
    return Reply(f"<html><head><title>{title}</title></head><body><form method='post'><input name='username'>"
                 "<input name='password' type='password'></form></body></html>")


def _known(req: Request) -> str:
    user = str(req.data.get("username", ""))
    return user if user in TOKENS and req.data.get("password") == PASSWORD else ""


def _account(base: str, user: str) -> Reply:
    return Reply(f"<html><body><h1>Account</h1><p>Signed in as {user}</p>"
                 f"<a href='{base}/logout'>Log out</a></body></html>")


def _session_site(twin: Twin, req: Request, name: str, *, adopts: bool = False, keeps: bool = False,
                  in_url: bool = False) -> Reply:
    """A sign-in with a cookie session, an account page and a logout under /<name>."""
    base = f"/{name}"
    sessions = twin.of(name, dict)
    path, _, tail = req.path.partition(";jsessionid=")
    sid = tail if in_url and tail else req.cookies.get("sid", "")
    if path == base and req.method == "POST":
        user = _known(req)
        if not user:
            return Reply({"error": _REFUSED}, 401)
        new = sid if adopts and sid else secrets.token_hex(16)
        sessions[new] = user
        suffix = f";jsessionid={new}" if in_url else ""
        return Reply("", 302, headers={"Location": f"{base}/account{suffix}",
                                       "Set-Cookie": f"sid={new}; Path=/; HttpOnly; Secure; SameSite=Lax"})
    if path == f"{base}/account":
        return (_account(base, sessions[sid]) if sid in sessions
                else Reply("", 302, headers={"Location": "/login"}))
    if path == f"{base}/logout":
        if not keeps:
            sessions.pop(sid, None)
        return Reply("", 302, headers={"Location": "/login", "Set-Cookie": "sid=; Path=/; Max-Age=0"})
    return _login_page("Sign in")


def _sign_in(path: str) -> Capture:
    return Capture(path, "POST", body=_BODY, type=JSON)


@page("signin", legs="auth_sequence", proves="session_fixation", group=_G, captures=_sign_in("/signin"),
      looks="a session cookie from a sign-in; the id is always new and a presented one is never adopted")
def signin(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    return _session_site(twin, req, "signin", adopts=vulnerable)


@page("signout", legs="auth_sequence", proves="session_timeout", group=_G, captures=_sign_in("/signout"),
      looks="a logout that answers with a redirect; the session is ended on the server too")
def signout(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    return _session_site(twin, req, "signout", keeps=vulnerable)


@page("ticket", legs="auth_sequence", proves="session_id_in_url", group=_G, captures=_sign_in("/ticket"),
      looks="redirects to an address with a parameter after a sign-in; the id stays in the cookie")
def ticket(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    return _session_site(twin, req, "ticket", in_url=vulnerable)


@page("signup", legs="auth_sequence", proves="weak_password", group=_G,
      captures=Capture("/signup", "POST", body=json.dumps({"username": "carol", "password": "Plum-Tree-93x"}),
                       type=JSON),
      looks="takes new accounts; a short or common password is refused")
def signup(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    secret = str(req.data.get("password", ""))
    if not vulnerable and (len(secret) < 10 or secret.isalnum()):
        return Reply({"error": "password too weak: at least 10 characters, one of them a symbol"}, 400)
    return Reply({"ok": True, "user": req.data.get("username")}, 201)


@page("signin-name", legs="auth_sequence", proves="username_enumeration", group=_G,
      captures=Capture("/signin-name", "POST", body=json.dumps({"username": "alice", "password": "a-wrong-guess-1"}),
                       type=JSON),
      looks="refuses a wrong password; a name that does not exist gets the same answer")
def signin_name(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    if vulnerable and str(req.data.get("username")) not in TOKENS:
        return Reply({"status": "error", "message": "No account has this name."}, 404)
    return _refusal()


@page("signin-code", legs="auth_sequence", proves="2fa_bypass", group=_G, roots=("/signin-code", "/my-account"),
      captures=_sign_in("/signin-code"),
      looks="a sign-in with a second step; the account page needs both")
def signin_code(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    sessions = twin.of("signin-code", dict)
    if req.path == "/signin-code" and req.method == "POST":
        if not _known(req):
            return _refusal()
        sid = secrets.token_hex(16)
        sessions[sid] = "alice"
        return Reply("", 302, headers={"Location": "/signin-code/verify", "Set-Cookie": f"session={sid}; Path=/"})
    if req.path == "/my-account":
        if req.cookies.get("session") not in sessions:
            return Reply("", 302, headers={"Location": "/login"})
        return _account("", "alice") if vulnerable else Reply("", 302, headers={"Location": "/signin-code/verify"})
    if req.path == "/signin-code/verify":
        return Reply("<html><body>Enter your verification code<form method='post'><input name='mfa-code'>"
                     "</form></body></html>")
    return _login_page("Sign in")


def _badge(vulnerable: bool) -> tuple[Capture, ...]:
    return (Capture("/badge", headers=bearer(signed_token("alice", None if vulnerable else 2))),)


@page("badge", legs="auth_sequence", proves="session_expiry", group=_G, captures=_badge,
      looks="a session token whose life can be read by anyone: two hours")
def badge(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    if not token_claims(req.bearer):
        return Reply({"error": "login required"}, 401)
    return Reply({"badge": "gold", "since": 2021})


OWNED = {"method": "POST", "content_type": JSON, "body": _BODY, "token_pointer": "/token"}


@page("signin-limit", legs="rate_limit", proves="rate_limit", group=_G, captures=_sign_in("/signin-limit"),
      login={**OWNED, "path": "/signin-limit"},
      looks="every wrong password gets the same calm answer; after five the account is locked")
def signin_limit(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    state = twin.of("signin-limit", lambda: {"wrong": 0})
    if req.method != "POST":
        return _login_page("Sign in")
    if state["wrong"] >= 5 and not vulnerable:
        # Not a 429: the harness would wait as told, a minute for every request.
        return Reply({"error": "This account is locked. Too many failed attempts."}, 403)
    if not _known(req):
        state["wrong"] += 1
        return Reply({"error": _REFUSED}, 401)
    # A token may hold any digits: these are no throttle.
    return Reply({"token": "limit-4290" + secrets.token_hex(10) + "429"})


@page("password", legs="password_change_session", proves="session_after_password_change", group=_G,
      captures=Capture("/password/change", "POST", type=JSON, user="alice",
                       body=json.dumps({"current_password": PASSWORD, "new_password": "Another-Pass-5512"})),
      login={**OWNED, "path": "/password/signin", "session_probe": "/password/me"},
      looks="a password change that answers only 'saved'; every older session is ended")
def password(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    state = twin.of("password", lambda: {"password": PASSWORD, "tokens": {TOKENS["alice"]}})
    if req.path == "/password/signin":
        if req.data.get("username") != "alice" or req.data.get("password") != state["password"]:
            return Reply({"error": _REFUSED}, 401)
        token = secrets.token_hex(16)
        state["tokens"].add(token)
        return Reply({"token": token})
    if req.bearer not in state["tokens"]:
        return Reply({"error": "login required"}, 401)
    if req.path == "/password/me":
        return Reply({"username": "alice", "email": "alice@shop.invalid"})
    if req.data.get("current_password") != state["password"]:
        return Reply({"error": "the current password is wrong"}, 400)
    state["password"] = str(req.data.get("new_password"))
    if not vulnerable:
        state["tokens"].clear()
    return Reply({"status": "saved"})


_IDP_KEY = b"clean-twin-idp-key"
_ANN = "ann@shop.invalid"
_SIGNATURE = re.compile(r"<ds:Signature\b.*?</ds:Signature>", re.S)


def _single_sign_on(page_root: str, attributes: str = "") -> tuple[Capture, ...]:
    """The operator's captured single sign-on post: a signed assertion for ann."""
    unsigned = ('<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a-1" Version="2.0" '
                'IssueInstant="2026-11-29T10:00:00Z"><saml:Issuer>https://idp.invalid</saml:Issuer>'
                '<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">'
                f'{_ANN}</saml:NameID></saml:Subject><saml:AuthnStatement AuthnInstant="2026-11-29T10:00:00Z" '
                f'SessionIndex="_s-91"/>{attributes}</saml:Assertion>')
    mac = hmac.new(_IDP_KEY, unsigned.encode(), hashlib.sha256).hexdigest()
    signature = ('<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignatureValue>'
                 f"{mac}</ds:SignatureValue></ds:Signature>")
    xml = ('<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" '
           'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r-1" Version="2.0" '
           'IssueInstant="2026-11-29T10:00:00Z"><saml:Issuer>https://idp.invalid</saml:Issuer>'
           + unsigned.replace("<saml:Subject>", signature + "<saml:Subject>", 1) + "</samlp:Response>")
    return (Capture(f"{page_root}/acs", "POST", type=FORM, body=urlencode(
        {"SAMLResponse": base64.b64encode(xml.encode()).decode(), "RelayState": f"{page_root}/home"})),)


def _saml(vulnerable: bool) -> tuple[Capture, ...]:
    return _single_sign_on("/saml")


@page("saml", legs="saml_signature", proves="saml_signature_bypass", group=_G, captures=_saml,
      looks="answers every single sign-on post with the same redirect and a cookie; only a signed one signs in")
def saml(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    sessions = twin.of("saml", dict)
    if req.path == "/saml/acs" and req.method == "POST":
        try:
            xml = base64.b64decode(req.form.get("SAMLResponse", "")).decode()
        except ValueError:
            xml = ""
        assertion = re.search(r"<saml:Assertion\b.*?</saml:Assertion>", xml, re.S)
        names = re.findall(r"<saml:NameID[^>]*>([^<]*)</saml:NameID>", assertion[0]) if assertion else []
        given = re.search(r"<ds:SignatureValue>([0-9a-f]+)<", assertion[0]) if assertion else None
        good = hmac.new(_IDP_KEY, _SIGNATURE.sub("", assertion[0]).encode(), hashlib.sha256).hexdigest() \
            if assertion else ""
        sid = secrets.token_hex(16)
        if len(names) == 1 and (vulnerable or given and hmac.compare_digest(good, given[1])):
            sessions[sid] = names[0]
        return Reply("", 302, headers={"Location": "/saml/home", "Set-Cookie": f"sp_session={sid}; Path=/"})
    user = sessions.get(req.cookies.get("sp_session", ""))
    if req.path == "/saml/home" and user:
        return Reply(f"<html><body>Welcome {html.escape(user)} <a href='/saml/logout'>Log out</a>"
                     "<p>Your private dashboard.</p></body></html>")
    return Reply("", 302, headers={"Location": "/login"})


_CALLED = re.compile(r'Name="displayName"><saml:AttributeValue>([^<]*)<')


def _saml_named(vulnerable: bool) -> tuple[Capture, ...]:
    return _single_sign_on("/partner", '<saml:AttributeStatement><saml:Attribute Name="displayName">'
                           "<saml:AttributeValue>Ann Example</saml:AttributeValue></saml:Attribute>"
                           "</saml:AttributeStatement>")


@page("partner", legs="saml_signature", proves="saml_signature_bypass", group=_G, captures=_saml_named,
      looks="logs in from a message with two assertions, one unsigned; it reads only the one whose signature it checked")
def partner(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    sessions = twin.of("partner", dict)
    if req.path == "/partner/acs" and req.method == "POST":
        try:
            xml = base64.b64decode(req.form.get("SAMLResponse", "")).decode()
        except ValueError:
            xml = ""
        found = re.findall(r"<saml:Assertion\b.*?</saml:Assertion>", xml, re.S)
        signed = [a for a in found if (given := re.search(r"<ds:SignatureValue>([0-9a-f]+)<", a)) and hmac.compare_digest(
            hmac.new(_IDP_KEY, _SIGNATURE.sub("", a).encode(), hashlib.sha256).hexdigest(), given[1])]
        sid = secrets.token_hex(16)
        if signed:
            read = found[0] if vulnerable else signed[0]    # the flaw: checks one, reads the first
            names = re.findall(r"<saml:NameID[^>]*>([^<]*)</saml:NameID>", read)
            sessions[sid] = (names[0], (_CALLED.findall(read) or [""])[0])
        return Reply("", 302, headers={"Location": "/partner/home", "Set-Cookie": f"partner_session={sid}; Path=/"})
    user = sessions.get(req.cookies.get("partner_session", ""))
    if req.path == "/partner/home" and user:
        return Reply(f"<html><body>Welcome {html.escape(user[1])} ({html.escape(user[0])}) "
                     "<a href='/partner/logout'>Log out</a><p>Your partner orders.</p></body></html>")
    return Reply("", 302, headers={"Location": "/login"})
