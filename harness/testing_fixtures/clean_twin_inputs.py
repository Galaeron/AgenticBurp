"""Clean-twin pages about how an input is read: as a query, as a type, and as one of two (P15).

The pages are those of odd_inputs.py, on the twin's own accounts.
"""
from __future__ import annotations

import json
from collections.abc import Callable
from urllib.parse import parse_qsl, quote, urlsplit

from . import odd_inputs as odd, parser_pages as parsers
from .clean_twin_core import JSON, Capture, Reply, Request, Twin, page

_G = "inputs"
_BY_USER = {who: token for token, who in odd.TOKENS.items()}


def _serve(safe: odd.Page, flawed: odd.Page | None = None) -> Callable[[Twin, Request, bool], Reply]:
    def handler(twin: Twin, req: Request, vulnerable: bool) -> Reply:
        token = _BY_USER.get(req.user, "")
        status, headers, text = odd.written((flawed if vulnerable and flawed else safe)(odd.Asked(
            req.method, req.path, parse_qsl(urlsplit(req.raw_path).query, keep_blank_values=True), req.body,
            {"authorization": f"Bearer {token}"} if token else {"cookie": req.headers.get("cookie", ""),
                                                                "authorization": req.headers.get("authorization", "")})))
        return Reply(text, status, headers.pop("Content-Type"), dict(headers))
    return handler


def _in_json(name: str, field: str, value: str | int, *, post: bool = False) -> Capture:
    text = json.dumps({field: value})
    if post:
        return Capture(f"/{name}/search", "POST", "alice", text, JSON)
    return Capture(f"/{name}?filter={quote(text)}", user="alice")


def _owners(name: str) -> dict[str, str]:
    return {f"/{name}/41": "alice", f"/{name}/42": "bob"}


_QUERY, _TYPES, _TWICE = "query_injection", "type_confusion", "repeated_parameters"
_FLAW = "query_language_injection"

for _name, _language, _looks in (
        ("people-expression", "jmespath", "a search by status; the value is compared as data"),
        ("people-statement", "partiql", "a search by status; the value is a bound parameter")):
    page(_name, legs=_QUERY, proves=_FLAW, group=_G, captures=Capture(f"/{_name}?status=active"), looks=_looks)(
        _serve(odd.search(odd.plain), odd.SEARCHES[_language]))

page("people-operators", legs=_QUERY, proves=_FLAW, group=_G, captures=_in_json("people-operators", "status", "active"),
     looks="takes comparison objects of its own; the flawed form hands any object to the store")(
    _serve(odd.SAFE_SEARCHES["comparison objects of its own"][0], odd.SEARCHES["dynamodb"]))
page("people-match", legs=_QUERY, proves=_FLAW, group=_G, captures=_in_json("people-match", "status", "active", post=True),
     looks="a search by POST that takes one status or many; the flawed form hands any object to the store")(
    _serve(odd.SAFE_SEARCHES["one status or many"][0], odd.SEARCHES["elasticsearch"]))

page("orders-typed", legs=_TYPES, proves="type_confusion", group=_G, captures=_in_json("orders-typed", "orderId", "41"),
     owners=_owners("orders-typed"), looks='turns "41", 41 and ["41"] into one id before it checks the owner')(
    _serve(odd.order_checked_after, odd.order_by_json))
page("orders-scope", legs=_TYPES, proves="type_confusion", group=_G,
     captures=_in_json("orders-scope", "scope", "mine", post=True), owners=_owners("orders-scope"),
     looks="lists the caller's orders; any other scope lists nothing")(
    _serve(odd.list_of_mine(False), odd.list_of_mine(True)))
page("orders-twice", legs=_TWICE, proves="repeated_parameter", group=_G,
     captures=Capture("/orders-twice?id=41", user="alice"), owners=_owners("orders-twice"),
     looks="uses the last of two ids, and checks every one of them")(
    _serve(odd.SAFE_REPEATED["every value checked"], odd.REPEATED["first checked, last used"]))


def _quiet(name: str, legs: str, safe: odd.Page, captures: Capture, looks: str, owned: bool = False) -> None:
    page(name, legs=legs, proves="", group=_G, captures=captures, looks=looks,
         owners=_owners(name) if owned else None)(_serve(safe))


_quiet("people-words", _QUERY, odd.SAFE_SEARCHES["a search with OR"][0], Capture("/people-words?status=active"),
       "OR between words is a feature of this search box")
_quiet("people-any", _QUERY, odd.SAFE_SEARCHES["finds more for any odd text"][0], Capture("/people-any?status=active"),
       "a fuzzy search that finds more for every odd text")
_quiet("people-unknown", _QUERY, odd.SAFE_SEARCHES["ignores an unknown filter, in JSON"][0],
       _in_json("people-unknown", "status", "active"), "ignores a filter it does not know and shows its first page")
_quiet("orders-public", _TYPES, odd.public_orders, _in_json("orders-public", "scope", "mine"),
       "a scope it does not know shows everybody's orders, whatever its type", True)
_quiet("orders-joined", _TWICE, odd.SAFE_REPEATED["joined by a comma"], Capture("/orders-joined?id=41", user="alice"),
       "joins two ids with a comma and prints them beside the caller's own order", True)
_quiet("orders-once", _TWICE, odd.SAFE_REPEATED["a repeated name refused"], Capture("/orders-once?id=41", user="alice"),
       "its gateway refuses a name that comes twice", True)
for _number, _stub in enumerate(odd.STUBS[:3]):
    _quiet(f"batch-typed-{_number}", _TYPES, odd.batch(_stub), _in_json(f"batch-typed-{_number}", "orderId", "41"),
           "an array is a batch that checks each id and says of the refused one only that it is", True)
    _quiet(f"batch-twice-{_number}", _TWICE, odd.batch(_stub), Capture(f"/batch-twice-{_number}?id=41", user="alice"),
           "a repeated id is a batch that checks each one and says of the refused one only that it is", True)
page("orders-parsed", legs="parser_disagreement", proves="parser_disagreement", group=_G,
     captures=Capture("/orders-parsed/search", "POST", "alice", '{"id": 41}', JSON), owners=_owners("orders-parsed"),
     looks="checks and uses the last of two JSON fields of one name")(
    _serve(parsers.SAFE_JSON["one reader, the last"], parsers.JSON_TWICE["first checked, last used"]))
_quiet("orders-parsed-refused", "parser_disagreement", parsers.SAFE_JSON["a repeated field refused"],
       Capture("/orders-parsed-refused/search", "POST", "alice", '{"id": 41}', JSON), "refuses a JSON object that holds a name twice", True)
