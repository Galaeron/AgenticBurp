"""Clean-twin pages: refusals that answer HTTP 200 and are never the same twice."""
from __future__ import annotations

import secrets
import time
from html import escape

from .clean_twin_access import _ORDERS, _order, bearer, signed_token, token_claims
from .clean_twin_core import FORM, JSON, Capture, Reply, Request, Twin, page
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


# Pages for hidden_inputs: each looks as if it read a parameter or a field nobody mentions.
# Their vulnerable form does read one; test_hidden_inputs uses both forms.

def _hidden(req: Request, vulnerable: bool) -> str:
    """The parameter the vulnerable form reads, as page text."""
    return f"<section>Draft view {escape(req.query['preview'])}</section>" if vulnerable and "preview" in req.query else ""


@page("wishlist", legs="ssti", proves="", group=_G, captures=Capture("/wishlist?sort=name"),
      looks="repeats every parameter it was sent, name and value")
def wishlist(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    rows = "".join(f"<li>{escape(k)} = {escape(v)}</li>" for k, v in req.query.items())
    titles = ", ".join(escape(k.replace("_", " ").title()) for k in req.query)
    return Reply(f"<html><body><ul>{rows}</ul><p>Filters: {titles}</p>{_hidden(req, vulnerable)}</body></html>")


@page("offers", legs="ssti", proves="", group=_G, captures=Capture("/offers?sort=name"),
      looks="shows one of two offers by chance, and a new number each time")
def offers(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    offer = secrets.choice(["<b>Tea, half price</b>", "<b>Cups, two for one</b>"])
    status = secrets.choice([200, 200, 200, 400])
    return Reply(f"<html><body>{offer}<i>{secrets.token_hex(8)}</i>{_hidden(req, vulnerable)}</body></html>", status)


@page("few-filters", legs="ssti", proves="", group=_G, captures=Capture("/few-filters?sort=name"),
      looks="refuses a request with more than six parameters")
def few_filters(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    if len(req.query) > 6:
        return Reply({"error": "too many parameters"}, 400)
    return Reply(f"<html><body><p>Three products.</p>{_hidden(req, vulnerable)}</body></html>")


@page("known-filters", legs="ssti", proves="", group=_G, captures=Capture("/known-filters?sort=name"),
      looks="refuses any parameter it does not know, and says which it was")
def known_filters(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    unknown = [k for k in req.query if k != "sort"]
    if unknown:
        return Reply({"error": f"unknown parameter {unknown[0]}", "count": len(unknown)}, 400)
    return Reply("<html><body><p>Three products.</p></body></html>")


@page("tired", legs="ssti", proves="", group=_G, captures=Capture("/tired?sort=name"),
      looks="refuses every request after the eighth")
def tired(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    state = twin.of("tired", lambda: {"seen": 0})
    with twin.lock:
        state["seen"] += 1
        if state["seen"] > 8:
            return Reply("<html><body><p>Try again tomorrow.</p></body></html>", 403)
    return Reply(f"<html><body><p>Three products.</p>{_hidden(req, vulnerable)}</body></html>")


@page("suggestions", legs="inband_injection", proves="", group=_G,
      captures=Capture("/suggestions", "POST", body='{"text": "More tea"}', type=JSON),
      looks="refuses a body without its field and does not say which field")
def suggestions(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    if isinstance(req.data.get("text"), str) and req.data["text"]:
        return Reply({"status": "thank you"}, 201)
    if vulnerable:
        return Reply({"errors": [{"field": "text", "message": "is required"}]}, 422)
    return Reply({"error": "invalid request"}, 422)
