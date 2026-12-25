"""Clean-twin pages: refusals that answer HTTP 200 and are never the same twice."""
from __future__ import annotations

import secrets
import time

from .clean_twin_access import _ORDERS, _order
from .clean_twin_core import FORM, Capture, Reply, Request, Twin, page
from .clean_twin_login import _session_site, _sign_in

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
