"""Clean-twin pages: who may read what, tokens, and the browser's own defences."""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import re
import secrets
import time
from typing import Any
from urllib.parse import urlencode, urlsplit

from .clean_twin_core import FORM, Capture, Reply, Request, Twin, page

_G = "access"
_LOGIN = {"error": "login required"}
_ORDERS = {"101": ("alice", "ALICE-ORDER-7F31"), "202": ("bob", "BOB-ORDER-19C4")}


def _order(number: str) -> dict[str, Any]:
    owner, marker = _ORDERS[number]
    return {"id": int(number), "owner": owner, "reference": marker, "total": 40 + int(number),
            "address": f"{number} Elm Street", "items": ["lamp", "desk"]}


@page("orders", legs="cross_identity idor_read", proves="idor", group=_G,
      captures=Capture("/orders/101", user="alice"), owners={"/orders/101": "alice", "/orders/202": "bob"},
      looks="sequential ids; another user's order is refused")
def orders(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    number = req.path.rsplit("/", 1)[-1]
    if not req.user:
        return Reply(_LOGIN, 401)
    if number not in _ORDERS:
        return Reply({"error": "no such order"}, 404)
    if _ORDERS[number][0] != req.user and not vulnerable:
        return Reply({"error": "this order belongs to another account"}, 403)
    return Reply(_order(number))


@page("invoices", legs="cross_identity idor_read", proves="idor", group=_G,
      captures=Capture("/invoices/101", user="alice"),
      owners={"/invoices/101": "alice", "/invoices/202": "bob"},
      looks="a refusal answers 200 with the time and a request id in it, so no two are equal")
def invoices(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    number = req.path.rsplit("/", 1)[-1]
    allowed = number in _ORDERS and req.user and (vulnerable or _ORDERS[number][0] == req.user)
    if not allowed:
        return Reply({"status": "error", "message": "You may not open this invoice.",
                      "time": time.time(), "request": secrets.token_hex(8)})
    return Reply({"status": "ok", **_order(number)})


@page("catalog", legs="cross_identity idor_read", proves="", group=_G,
      captures=Capture("/catalog/1", user="alice"),
      looks="sequential ids anyone may read: a public list (no vulnerable form)")
def catalog(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    names = {"1": "lamp", "2": "desk", "3": "rug"}
    number = req.path.rsplit("/", 1)[-1]
    if number not in names:
        return Reply({"error": "no such product"}, 404)
    return Reply({"id": int(number), "name": names[number], "price": 10 * int(number), "public": True})


@page("staff", legs="access_bypass verb_tamper", proves="bfla", group=_G,
      captures=Capture("/staff/report", user="alice"),
      looks="refuses alice at one spelling of the path; every other spelling is refused too")
def staff(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    raw = req.raw_path.split("?", 1)[0]
    path = re.sub(r"/(\./|/)*", "/", req.path).rstrip("/")
    checked = raw if vulnerable else path       # the flaw: the rule reads the path before it is cleaned
    if checked.startswith("/staff/report") and req.user != "bob":
        return Reply({"error": "staff only"}, 403)
    if path != "/staff/report":
        return Reply({"error": "not found"}, 404)
    return Reply({"report": "quarterly", "margin": "41 percent", "staff": ["bob", "carol"], "open": 7})


_KEY = hashlib.sha256(b"clean twin signing key, long and random enough").digest()


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def signed_token(user: str, hours: int | None = 1) -> str:
    """An HS256 token of the twin, valid from now for `hours` (None: it never ends)."""
    now = int(time.time())
    head = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    life = {} if hours is None else {"exp": now + 3600 * hours}
    body = _b64(json.dumps({"sub": user, "role": "user", "iat": now, **life}).encode())
    return f"{head}.{body}.{_b64(hmac.new(_KEY, f'{head}.{body}'.encode(), hashlib.sha256).digest())}"


def token_claims(token: str, *, check: bool = True) -> dict[str, Any]:
    """The claims of a token, or {} when it is not one of ours (`check`: verify the signature)."""
    try:
        head, body, signature = token.split(".")
        claims = json.loads(base64.urlsafe_b64decode(body + "=="))
        alg = json.loads(base64.urlsafe_b64decode(head + "=="))["alg"]
    except (ValueError, KeyError, TypeError):
        return {}
    if check:
        good = _b64(hmac.new(_KEY, f"{head}.{body}".encode(), hashlib.sha256).digest())
        if alg != "HS256" or not hmac.compare_digest(good, signature):
            return {}
    return claims if isinstance(claims, dict) else {}


def bearer(token: str) -> tuple[tuple[str, str], ...]:
    return (("Authorization", f"Bearer {token}"),)


@page("whoami", legs="jwt_forge auth_sequence", proves="jwt", group=_G,
      captures=Capture("/whoami", headers=bearer(signed_token("alice", 24))),
      looks="a hand-made token with a role claim; algorithm, signature and expiry are checked")
def whoami(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    claims = token_claims(req.bearer, check=not vulnerable)
    if not claims:
        return Reply({"error": "invalid token"}, 401)
    return Reply({"account": claims.get("sub"), "role": claims.get("role"), "plan": "basic", "since": 2021})


@page("reload", legs="jwt_forge", proves="", group=_G,
      captures=Capture("/reload", headers=bearer(signed_token("alice", 24))),
      looks="a bad token is refused with HTTP 200 and the time, so the refusal looks like an answer "
            "(no vulnerable form: whoami has it)")
def reload(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    claims = token_claims(req.bearer)
    if not claims:
        return Reply({"status": "error", "message": "Your session is not valid. Sign in again.",
                      "time": time.time(), "request": secrets.token_hex(8)})
    return Reply({"status": "ok", "account": claims.get("sub"), "role": claims.get("role"), "credit": 125})


@page("feed", legs="cors", proves="cors", group=_G,
      captures=Capture("/feed"),
      looks="answers with an Access-Control-Allow-Origin header, for one fixed partner only")
def feed(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    origin = req.headers.get("origin", "")
    grant = {"Access-Control-Allow-Origin": "https://partner.invalid", "Vary": "Origin"}
    if vulnerable and origin:
        grant = {"Access-Control-Allow-Origin": origin, "Access-Control-Allow-Credentials": "true",
                 "Vary": "Origin"}
    return Reply({"news": ["sale on lamps"]}, headers=grant)


@page("widget", legs="csp", proves="csp clickjacking", group=_G,
      captures=Capture("/widget"),
      looks="names other hosts in its policy and has inline text about scripts")
def widget(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    policy = ("default-src 'self'; script-src 'self' https://static.partner.invalid; object-src 'none'; "
              "base-uri 'none'; frame-ancestors 'self'")
    return Reply("<html><body><p>Scripts load from our own host.</p></body></html>",
                 headers={"Content-Security-Policy": None if vulnerable else policy,
                          "X-Frame-Options": None if vulnerable else "SAMEORIGIN"})


_CALLBACK = "https://app.invalid/callback"
_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"


@page("authorize", legs="oauth", proves="oauth", group="links",
      captures=Capture("/authorize?response_type=code&client_id=shop&redirect_uri="
                       "https%3A%2F%2Fapp.invalid%2Fcallback&state=9f1c7be2a4d0536b"
                       f"&code_challenge={_CHALLENGE}&code_challenge_method=S256"),
      looks="redirects to the redirect_uri it is given, when that is exactly the registered one")
def authorize(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    target = req.query.get("redirect_uri", "")
    if not (target == _CALLBACK or vulnerable and target.startswith(_CALLBACK)):
        return Reply("<html><body><p>Unknown redirect address.</p></body></html>", 400)
    return Reply("", 302, headers={
        "Location": f"{target}?" + urlencode(
            {"code": secrets.token_urlsafe(24), "state": req.query.get("state", "")})})


_SID = "e41f9a7703c84d52b6a9"


@page("newsletter", legs="csrf", proves="", group=_G,
      captures=Capture("/newsletter", "POST", body="topic=lamps&csrf=6b1f0c9d72e84a35", type=FORM,
                       headers=(("Cookie", f"sid={_SID}"),)),
      looks="a cookie-authenticated form write; the anti-CSRF token is required and checked. No "
            "vulnerable form: a run without a cross-site browser leaves CSRF to a manual check")
def newsletter(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    if req.cookies.get("sid") != _SID:
        return Reply("<html><body><p>Sign in first.</p></body></html>", 401)
    if req.method == "POST" and req.form.get("csrf") != "6b1f0c9d72e84a35":
        return Reply("<html><body><p>The form has expired.</p></body></html>", 403)
    return Reply("<html><body><p>Your topics are saved.</p></body></html>")


@page("live", legs="websocket", proves="websocket", group=_G,
      captures=Capture("/live", headers=(("Cookie", f"sid={_SID}"), ("Upgrade", "websocket"),
                                         ("Connection", "Upgrade"), ("Sec-WebSocket-Version", "13"),
                                         ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="))),
      looks="a cookie-authenticated WebSocket; a handshake from another site is refused")
def live(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    if req.headers.get("upgrade", "").lower() != "websocket":
        return Reply("<html><body><p>This address takes WebSocket connections.</p></body></html>", 426)
    host = urlsplit(req.headers.get("origin", "")).netloc
    if req.cookies.get("sid") != _SID or not vulnerable and host != req.headers.get("host"):
        return Reply({"error": "origin not allowed"}, 403)
    accept = base64.b64encode(hashlib.sha1(     # nosec B324 - RFC 6455 fixes SHA-1 here
        (req.headers.get("sec-websocket-key", "") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
    return Reply("", 101, reason="Switching Protocols", headers={
        "Upgrade": "websocket", "Sec-WebSocket-Accept": accept.decode()})


@page("profile-email", legs="csrf", proves="", group=_G,
      captures=Capture("/profile-email", "POST", body="email=a%40shop.invalid&csrf=6b1f0c9d72e84a35", type=FORM,
                       headers=(("Cookie", f"sid={_SID}"),)),
      looks="a cookie-authenticated form write that shows the stored value, escaped")
def profile_email(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    state = twin.of("profile-email", lambda: {"email": "a@shop.invalid"})
    if req.cookies.get("sid") != _SID:
        return Reply("<html><body><p>Sign in first.</p></body></html>", 401)
    if req.method == "POST":
        if req.form.get("csrf") != "6b1f0c9d72e84a35":
            return Reply("<html><body><p>The form has expired.</p></body></html>", 403)
        state["email"] = req.form.get("email", "")
        return Reply("", 302, headers={"Location": "/profile-email"})
    return Reply("<html><body><form action='/profile-email' method='post'>"
                 "<input type='hidden' name='csrf' value='6b1f0c9d72e84a35'>"
                 f"<input name='email' value='{html.escape(state['email'], True)}'></form></body></html>")
