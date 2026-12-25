"""Clean-twin pages: refusals that answer HTTP 200 and are never the same twice."""
from __future__ import annotations

import secrets
import time

from .clean_twin_access import _ORDERS, _order, bearer, signed_token, token_claims
from .clean_twin_core import FORM, Capture, Reply, Request, Twin, page
from .clean_twin_login import _known, _session_site, _sign_in

_G = "noisy"


def _no(message: str, **fields: object) -> Reply:
    """A refusal as many APIs send it: HTTP 200, the reason, the time and a request id."""
    return Reply({"status": "error", "message": message, **fields, "time": time.time(),
                  "request": secrets.token_hex(8)})


@page("statements", legs="cross_identity idor_read", proves="", group=_G,
      captures=Capture("/statements/101", user="alice"),
      owners={"/statements/101": "alice", "/statements/202": "bob"},
      looks="a refusal has the same fields as a statement, all of them empty")
def statements(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    number = req.path.rsplit("/", 1)[-1]
    if not req.user:
        return Reply({"error": "login required"}, 401)
    if number in _ORDERS and _ORDERS[number][0] == req.user:
        return Reply({"status": "ok", "message": "", **_order(number), "time": time.time()})
    return _no("Not your statement.", id=None, owner=None, reference=None, total=None, address=None, items=[])


@page("signout-200", legs="auth_sequence", proves="", group=_G, captures=_sign_in("/signout-200"),
      looks="after a logout the account page answers 200 and asks for a sign-in")
def signout_200(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    reply = _session_site(twin, req, "signout-200")
    if req.path == "/signout-200/account" and reply.status == 302:
        return Reply(f"<html><body><p>You are signed out. It is {time.time()}.</p></body></html>")
    return reply


@page("calculator", legs="ssti", proves="", group=_G, captures=Capture("/calculator?sum=2*3"),
      looks="works out a product on purpose, and nothing else")
def calculator(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    text = req.query.get("sum", "")
    left, star, right = text.partition("*")
    if star and left.isdigit() and right.isdigit() and len(text) < 12:
        return Reply({"sum": text, "result": int(left) * int(right)})
    return _no("Only two numbers and a star.", sum=text)


@page("raffle", legs="race_condition", proves="", group=_G,
      captures=Capture("/raffle", "POST", body="entryId=5&name=ann", type=FORM, user="alice"),
      looks="every entry after the first is refused, with HTTP 200")
def raffle(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    if not req.user:
        return Reply({"error": "login required"}, 401)
    state = twin.of("raffle", lambda: {"entries": 0})
    if req.method == "GET":
        return Reply({"id": 5, "entries": state["entries"]})
    with twin.lock:
        if state["entries"]:
            return _no("One entry for each person.")
        state["entries"] = 1
    return Reply({"id": 5, "status": "ok"})


@page("signin-200", legs="auth_sequence", proves="", group=_G, captures=_sign_in("/signin-200"),
      looks="every failed sign-in says the same, for every name, with the time and a request id")
def signin_200(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    if req.method == "POST" and _known(req):
        return Reply({"status": "ok", "message": "Signed in."})
    return _no("That name and password do not match.")


@page("session-200", legs="jwt_forge", proves="", group=_G,
      captures=Capture("/session-200", headers=bearer(signed_token("alice", 24))),
      looks="no token gets 401, a bad token gets a refusal with HTTP 200")
def session_200(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    if not req.bearer:
        return Reply({"error": "login required"}, 401)
    claims = token_claims(req.bearer)
    if not claims:
        return _no("Your session is not valid. Sign in again.")
    return Reply({"status": "ok", "account": claims.get("sub"), "role": claims.get("role"), "credit": 125})


@page("cart-200", legs="client_trust", proves="", group=_G,
      captures=Capture("/cart-200", "POST", body="productId=1&quantity=1&price=133700", type=FORM),
      looks="refuses a wrong price and names it in the refusal")
def cart_200(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    price = req.form.get("price", "")
    if price.isdigit() and int(price) != 133700:
        return Reply(f"<html><body><p>We cannot sell this for ${int(price) // 100}.{int(price) % 100:02d}.</p>"
                     f"<p>Cart total: $1337.00</p><p>{time.time()}</p></body></html>")
    return Reply(f"<html><body><p>Cart total: $1337.00</p><p>{time.time()}</p></body></html>")


@page("partner-login", legs="oauth", proves="", group=_G,
      captures=Capture("/partner-login?response_type=code&client_id=backoffice&redirect_uri="
                       "https%3A%2F%2Fapp.invalid%2Fback&state=5d20c1f7a94b3e68"),
      looks="an authorization request with no PKCE: the client keeps a secret on its own server")
def partner_login(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    if req.query.get("redirect_uri") != "https://app.invalid/back":
        return _no("Unknown redirect address.")
    return Reply("", 302, headers={"Location": f"https://app.invalid/back?code={secrets.token_urlsafe(24)}"})
