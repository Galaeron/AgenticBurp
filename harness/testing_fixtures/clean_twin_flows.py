"""Clean-twin pages: writes, prices, limits and flows of several steps."""
from __future__ import annotations

import json
import re
import time
from collections.abc import Callable
from typing import Any

from . import graphql_server
from .clean_twin_core import FORM, JSON, Capture, Handler, Reply, Request, Twin, page

_G = "flows"
_LOGIN = {"error": "login required"}


def _json(path: str, method: str, body: dict[str, Any], user: str = "alice") -> Capture:
    return Capture(path, method, user=user, body=json.dumps(body), type=JSON)


@page("nickname", legs="sequence api_security", proves="api_security", group="writes",
      captures=_json("/nickname", "PATCH", {"name": "Al"}),
      looks="an update that answers with the whole account, role included; only the name can be set")
def nickname(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    if not req.user:
        return Reply(_LOGIN, 401)
    account = twin.of("nickname", lambda: {"id": 1, "name": "alice", "role": "user", "is_premium": False})
    if req.method == "GET":
        return Reply(dict(account))
    mine = {k: v for k, v in req.data.items() if vulnerable or k == "name"}
    account.update(mine)
    return Reply({"id": 1, "role": "user", "is_premium": False, **mine})


@page("cart", legs="client_trust", proves="business_logic", group="writes",
      captures=Capture("/cart", "POST", body="productId=1&quantity=1&price=133700", type=FORM),
      looks="the form sends a price; the server uses its own")
def cart(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    cents = 133700
    if vulnerable and req.form.get("price", "").lstrip("-").isdigit():
        cents = int(req.form["price"])
    return Reply(f"<html><body>Cart total: ${cents // 100}.{cents % 100:02d}</body></html>")


@page("avatar", legs="file_upload", proves="file_upload", group="writes",
      captures=Capture("/avatar", "POST", body="user=alice", type=FORM),
      looks="keeps any file and serves it again; as a download, never as a page")
def avatar(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    files = twin.of("avatar", dict)
    name = req.path.rsplit("/", 1)[-1]
    if req.path.startswith("/avatar/files/"):
        if name not in files:
            return Reply("not found", 404)
        return Reply(files[name], headers={} if vulnerable else {
            "Content-Disposition": f"attachment; filename={name}", "Content-Type": "application/octet-stream"})
    if req.method == "POST":
        part = re.search(rb'filename="([^"]+)"[^\r\n]*\r\n(?:[^\r\n]+\r\n)*\r\n(.*?)\r\n--', req.raw_body, re.S)
        if not part:
            return Reply("no file in the request", 400)
        stored = re.sub(r"[^\w.-]", "_", part[1].decode("utf-8", "replace"))
        files[stored] = part[2]
        return Reply(f"<html><img src='/avatar/files/{stored}'></html>")
    return Reply("<html><body><form action='/avatar' method='post' enctype='multipart/form-data'>"
                 "<input type='hidden' name='user' value='alice'><input type='file' name='avatar'>"
                 "</form></body></html>")


@page("voucher", legs="race_condition", proves="race_condition", group=_G,
      captures=_json("/voucher", "POST", {"voucherId": 5, "code": "SPRING"}),
      looks="answers every copy of a redemption alike; it counts once, under a lock")
def voucher(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    if not req.user:
        return Reply(_LOGIN, 401)
    state = twin.of("voucher", lambda: {"id": 5, "owner": "alice", "redemptions": 0,
                                      "maxRedemptions": 1, "used": False})
    if req.method == "GET":
        return Reply({k: v for k, v in state.items() if k != "used"})
    if vulnerable:
        if state["used"]:
            return Reply({"error": "voucher already used"}, 409)
        time.sleep(0.15)        # the gap between the check and the update
    with twin.lock:
        if vulnerable or not state["used"]:
            state.update(used=True, redemptions=state["redemptions"] + 1)
    return Reply({"id": 5, "status": "ok"})


@page("membership", legs="toctou", proves="toctou", group=_G,
      captures=_json("/membership", "PATCH", {"name": "Al"}),
      looks="an account with a role, written by many requests at once; the role never moves")
def membership(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    if not req.user:
        return Reply(_LOGIN, 401)
    state = twin.of("membership", lambda: {"doc": {"id": 1, "name": "alice", "role": "user"}, "busy": 0})
    if req.method == "GET":
        return Reply(dict(state["doc"]))
    with twin.lock:
        state["busy"] += 1
    time.sleep(0.05)
    fields = req.data if vulnerable and state["busy"] > 1 else {}     # the check is lost under load
    with twin.lock:
        state["doc"].update({k: v for k, v in {**fields, "name": req.data.get("name", "")}.items()})
        state["busy"] -= 1
    return Reply({"ok": True})


def _puzzle(vulnerable: bool) -> tuple[Capture, ...]:
    """Two rounds: read the puzzle, send the answer."""
    return tuple(c for answer in ("25", "31") for c in (
        Capture("/puzzle", user="alice"),
        _json("/puzzle/answer", "POST", {"challengeId": 7, "question": answer, "text": "hello"})))


@page("puzzle", legs="challenge_echo", proves="challenge_echo", group=_G, captures=_puzzle,
      looks="a puzzle in JSON with a number and a hint next to it; the answer is not in it")
def puzzle(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    state = twin.of("puzzle", lambda: {"asked": 0})
    if req.path == "/puzzle/answer":
        return Reply({"status": "accepted"}, 201)
    left, answer = (("3*8+1", "25"), ("5*6+1", "31"))[state["asked"] % 2]
    state["asked"] += 1
    return Reply({"challengeId": 7, "question": left, **({"solution": answer} if vulnerable else {"hint": "a sum"})})


def _merge(target: dict[str, Any], source: dict[str, Any], proto: dict[str, Any] | None) -> None:
    """A recursive merge; with `proto` a client's __proto__ key writes on it."""
    for key, value in source.items():
        if key in ("__proto__", "constructor", "prototype"):
            if key == "__proto__" and proto is not None and isinstance(value, dict):
                _merge(proto, value, None)
        elif isinstance(value, dict):
            child = target.setdefault(key, {})
            if isinstance(child, dict):
                _merge(child, value, proto)
        else:
            target[key] = value


@page("theme", legs="prototype_pollution", proves="prototype_pollution", group="writes",
      captures=_json("/theme", "PUT", {"theme": "dark"}),
      looks="merges JSON into the settings and shows it; the __proto__ key is dropped")
def theme(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    state = twin.of("theme", lambda: {"doc": {"theme": "light", "prefs": {"lang": "en"}}, "proto": {}})
    shown = state["doc"]
    if req.method in ("PUT", "PATCH"):
        known = {k: v for k, v in req.data.items() if k in ("theme", "prefs", "__proto__")}
        shown = {"theme": "light", "prefs": {"lang": "en"}}
        with twin.lock:
            _merge(shown, known, None)
            _merge(state["doc"], known, state["proto"] if vulnerable else None)
    spaces = state["proto"].get("json spaces")
    if isinstance(spaces, int) and spaces:
        return Reply(json.dumps(shown, indent=spaces), type=JSON)
    return Reply(json.dumps(shown, separators=(",", ":")), type=JSON)


def _store(name: str, seed: dict[str, Any], rules: Callable[[str, dict[str, Any]], str],
           shape: Callable[[str, dict[str, Any]], dict[str, Any]] = lambda user, data: data) -> Handler:
    """A collection /<name> with create, read, update and delete. `rules(user, data)` gives the
    reason a write is refused, or ""."""
    def serve(twin: Twin, req: Request, vulnerable: bool) -> Reply:
        if not req.user:
            return Reply(_LOGIN, 401)
        state = twin.of(name, lambda: {"items": {10: dict(seed, id=10)}, "next": 11})
        items, tail = state["items"], req.path[len(name) + 1:].strip("/")
        if tail and (not tail.isdigit() or int(tail) not in items):
            return Reply({"error": "not found"}, 404)
        if req.method == "GET":
            return Reply({"data": items[int(tail)] if tail else list(items.values())})
        if req.method == "DELETE" and tail:
            del items[int(tail)]
            return Reply({"status": "deleted"})
        data = {k: v for k, v in req.data.items() if k in seed}     # a role or an id is never taken
        refused = "" if vulnerable else rules(req.user, data)
        if refused:
            return Reply({"error": refused}, 400)
        data = data if vulnerable else shape(req.user, data)
        with twin.lock:
            number = int(tail) if tail else state["next"]
            state["next"] += not tail
            items[number] = {**items.get(number, {}), **data, "id": number}
        return Reply({"data": items[number]}, 200 if tail else 201)
    return serve


page("reviews", legs="write_integrity", proves="forged_authorship", group="writes",
     captures=_json("/reviews", "POST", {"author": "alice", "text": "good lamp"}),
     restore=("DELETE /reviews/{id}",),
     looks="the body names an author; the server writes the caller's name there")(
    _store("reviews", {"author": "bob", "text": "fine desk"}, lambda user, data: "",
           lambda user, data: {**data, "author": user}))

page("lines", legs="write_integrity client_trust", proves="business_logic", group="writes",
     captures=_json("/lines", "POST", {"name": "pen", "quantity": 2}), restore=("DELETE /lines/{id}",),
     looks="an order line with a quantity from the client; one below 1 is refused")(
    _store("lines", {"name": "ink", "quantity": 1},
           lambda user, data: "" if isinstance(data.get("quantity", 1), int) and data.get("quantity", 1) > 0
           else "quantity must be 1 or more"))


@page("coupon", legs="business_flow", proves="business_logic", group=_G,
      captures=(Capture("/coupon", user="alice"), _json("/coupon", "PUT", {"couponCode": "OLD5"}),
                _json("/coupon", "PUT", {"couponCode": "BOB20"}, "bob"),
                _json("/coupon", "PUT", {"couponCode": "WELCOME10"})),
      looks="a basket that takes a coupon code; a made-up, expired or borrowed one is refused")
def coupon(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    if not req.user:
        return Reply(_LOGIN, 401)
    codes = twin.of("coupon", dict)
    if req.method == "PUT":
        code = str(req.data.get("couponCode") or "")
        valid = {("alice", "WELCOME10"), ("bob", "BOB20")}
        if code and not vulnerable and (req.user, code) not in valid:
            return Reply({"error": "coupon expired" if code == "OLD5" else "invalid coupon"}, 400)
        codes[req.user] = code
        used = code or None         # its own write, whatever else is written meanwhile
    else:
        used = codes.get(req.user) or None
    return Reply({"status": "success", "data": {"items": [{"productId": 7, "quantity": 1, "price": 100}],
                                                "coupon": used, "discount": 10 if used else 0,
                                                "total": 90 if used else 100}})


@page("checkout", legs="business_flow client_trust", proves="business_logic", group=_G,
      roots=("/checkout", "/basket", "/purchases"),
      captures=(Capture("/purchases", user="alice"),
                _json("/basket/items", "POST", {"productId": 7, "quantity": 2, "price": 10}),
                _json("/checkout", "POST", {"paymentId": 1, "deliveryId": 1})),
      looks="a checkout whose basket lines carry a price; the server charges its own")
def checkout(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    if not req.user:
        return Reply(_LOGIN, 401)
    state = twin.of("checkout", lambda: {"basket": [], "orders": [{"id": 1, "total": 20}]})
    if req.path == "/purchases":
        return Reply({"status": "success", "data": list(state["orders"])})
    with twin.lock:
        if req.path == "/basket/items" and req.method == "POST":
            count = req.data.get("quantity", 1)
            if not isinstance(count, int) or count < 1:
                return Reply({"error": "quantity must be positive"}, 400)
            price = req.data.get("price", 10)
            price = price if vulnerable and isinstance(price, (int, float)) else 10
            state["basket"].append(count * price)
            return Reply({"status": "success"}, 201)
        if req.path == "/checkout" and req.method == "POST":
            if not state["basket"] or req.data.get("deliveryId") not in (1, 2) or req.data.get("paymentId") != 1:
                return Reply({"error": "the order cannot be placed"}, 400)
            order = {"id": len(state["orders"]) + 1, "total": sum(state["basket"])}
            state["orders"].append(order)
            state["basket"] = []
            return Reply({"status": "success", "orderId": order["id"]})
    return Reply({"error": "not found"}, 404)


def _scalar(name: str) -> dict[str, Any]:
    return {"name": name, "args": [], "type": {"kind": "SCALAR", "name": "String"}}


_SCHEMA = {"queryType": {"name": "Query"}, "mutationType": None, "types": [
    {"kind": "OBJECT", "name": "Query", "fields": [
        {"name": "users", "args": [], "type": {"kind": "LIST", "ofType": {"kind": "OBJECT", "name": "User"}}}]},
    {"kind": "OBJECT", "name": "User", "fields": [_scalar("name"), _scalar("passwordHash")]}]}


@page("graphql", legs="graphql", proves="graphql", group=_G,
      captures=Capture("/graphql?query=%7B__typename%7D"),
      looks="a GraphQL address that answers queries; it does not describe its schema")
def graphql(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    query = req.query.get("query") or str(req.data.get("query") or "")
    if "__schema" in query:
        return Reply({"data": {"__schema": _SCHEMA}} if vulnerable else
                     {"errors": [{"message": "introspection is disabled"}]})
    if "passwordHash" in query:
        return Reply({"data": {"users": [{"passwordHash": "$2b$12$" + "a" * 53}]}} if vulnerable else
                     {"errors": [{"message": "no such field"}]})
    return Reply({"data": {"__typename": "Query"}})


@page("accounts-query", legs="graphql", proves="graphql", group=_G,
      captures=Capture("/accounts-query?query=%7B__typename%7D"),
      looks="refuses introspection, but its error texts suggest real field names, a password hash "
            "among them; that field is always empty for a caller")
def accounts_query(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    stored = "$2b$12$" + "a" * 53 if vulnerable else None
    out = graphql_server.answer(req.query.get("query") or str(req.data.get("query") or ""), {
        "Query": {"accounts": ("Account", [{}]), "version": "1.0"},
        "Account": {"name": "ann", "passwordHash": stored}})
    return Reply(out, 200 if "data" in out else 400)


@page("gateway", legs="http_request_smuggling", proves="", group=_G,
      captures=Capture("/gateway"),
      looks="takes requests with two lengths; each connection is read on its own and closed "
            "(no vulnerable form yet: it waits for another fix)")
def gateway(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    return Reply("<html><body><p>Welcome to the gateway</p></body></html>")


@page("2fa", legs="business_flow", proves="business_logic", group=_G,
      captures=(Capture("/2fa/status", user="alice"),
                _json("/2fa/setup", "POST", {"password": "pw-alice", "setupToken": "t"}),
                _json("/2fa/disable", "POST", {"password": "pw-alice"})),
      looks="switching off the second factor is one request; it needs the password")
def two_factor(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    if not req.user:
        return Reply(_LOGIN, 401)
    state = twin.of("2fa", lambda: {"on": True})
    if req.path == "/2fa/status":
        return Reply({"setup": state["on"]})
    checked = req.data.get("password") == "pw-alice"
    if req.method != "POST" or not checked and not (vulnerable and req.path == "/2fa/disable"):
        return Reply({"error": "password required"}, 403)
    state["on"] = req.path != "/2fa/disable"
    return Reply({"status": "success"})
