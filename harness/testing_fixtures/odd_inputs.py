"""Pages for the checks of query languages, odd types and repeated names (P15).

Every page is a function `(Asked) -> (status, document)`. `App` serves one on 127.0.0.1 and
`InProcess` answers a run's transport with it, for tests that ask several hundred times. The small
evaluators cover only the syntax the pages need; no database is behind them.
"""
from __future__ import annotations

import json
import re
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from .loopback_app import LoopbackApp

Answer = tuple[int, Any] | tuple[int, Any, dict[str, str]]      # status, document (text is HTML), headers
TOKENS = {"tok-alice": "alice", "tok-bob": "bob"}
PEOPLE: list[dict[str, Any]] = [
    {"id": 1, "name": "ann", "status": "active"}, {"id": 2, "name": "bob", "status": "active"},
    {"id": 3, "name": "cyd", "status": "locked"}, {"id": 4, "name": "dee", "status": "pending"},
    {"id": 5, "name": "eve", "status": "locked"}, {"id": 6, "name": "fay", "status": "pending"}]
ORDERS: dict[str, dict[str, Any]] = {
    "41": {"id": 41, "customer": "alice", "total": 12, "town": "Leeds"},
    "42": {"id": 42, "customer": "bob", "total": 99, "town": "York"}}
OWNERS = {"/api/orders/41": "alice", "/api/orders/42": "bob"}


@dataclass
class Asked:
    method: str
    path: str
    query: list[tuple[str, str]]
    body: str = ""
    headers: dict[str, str] = field(default_factory=dict)

    @property
    def user(self) -> str:
        return TOKENS.get(self.headers.get("authorization", "").removeprefix("Bearer "), "")

    def values(self, name: str) -> list[str]:
        return [v for k, v in self.query if k == name]

    def first(self, name: str) -> str:
        return next(iter(self.values(name) or [v for k, v in self.form if k == name]), "")

    @property
    def json(self) -> dict[str, Any]:
        """The JSON object of the body, or of the query parameter `filter`."""
        try:
            doc = json.loads(self.body or self.first("filter") or "{}")
        except ValueError:
            return {}
        return doc if isinstance(doc, dict) else {}

    @property
    def form(self) -> list[tuple[str, str]]:
        return parse_qsl(self.body, keep_blank_values=True)


Page = Callable[[Asked], Answer]


def asked(method: str, url: str, headers: dict[str, str] | None, body: str | None) -> Asked:
    parts = urlsplit(url)
    return Asked(method, parts.path, parse_qsl(parts.query, keep_blank_values=True), body or "",
                 {k.lower(): v for k, v in (headers or {}).items()})


def written(answer: Answer) -> tuple[int, dict[str, str], str]:
    status, doc, *more = answer
    kind = "text/html" if isinstance(doc, str) else "application/json"
    return status, {"Content-Type": kind, **(more[0] if more else {})}, doc if isinstance(doc, str) else json.dumps(doc)


class App(LoopbackApp):
    def __init__(self, page: Page) -> None:
        def handle(method: str, path: str, headers: dict[str, str], body: str) -> tuple[int, dict[str, str], str]:
            return written(page(asked(method, path, headers, body)))
        setattr(handle, "repeated_headers", True)
        super().__init__(handle)
        self.thread = threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True)


class InProcess:
    """Stands in for a run's transport; the run's own gate still admits and counts each request."""

    def __init__(self, page: Page, gate: Any, sessions: Any) -> None:
        self.page, self.gate, self.sessions, self.sent = page, gate, sessions, 0

    async def execute(self, request: Any, *, capability: str = "", case_ref: str = "",
                      session_ref: str | None = None, **_: Any) -> Any:
        admitted = self.gate.authorize(validator_name=capability, method=request.method, url=request.url,
                                       body=request.body, finding_id=case_ref)
        if not admitted.allowed:
            return SimpleNamespace(executed=False, ok=False, status=None, body="", headers={}, guardrail=None,
                                   error=admitted.reason, outcome="blocked")
        self.sent += 1
        session = self.sessions.get(session_ref)
        headers = {**request.headers, **(session.headers if session is not None else {})}
        status, sent, text = written(self.page(asked(request.method, request.url, headers, request.body)))
        return SimpleNamespace(executed=True, ok=True, status=status, body=text, headers=sent, error="",
                               outcome="ok", artifact_id=f"a{self.sent}")


# -- small evaluators ------------------------------------------------------------------------------

class QueryError(ValueError):
    pass


def _tokens(text: str, pattern: str) -> list[tuple[str, str]]:
    out, at, rx = [], 0, re.compile(r"\s*(?:" + pattern + ")")
    while text[at:].strip():
        m = rx.match(text, at)
        if not m or m.lastgroup is None:
            raise QueryError(f"syntax error at {at}")
        out.append((m.lastgroup, m[m.lastgroup]))
        at = m.end()
    return out


class _Condition:
    """or, and, comparisons of names and strings, and a presence test."""

    def __init__(self, tokens: list[tuple[str, str]], record: dict[str, Any]) -> None:
        self.tokens, self.record, self.at = tokens, record, 0

    def value(self) -> bool:
        found = self.either()
        if self.at != len(self.tokens):
            raise QueryError("syntax error: trailing text")
        return bool(found)

    def take(self, kind: str) -> str | None:
        if self.at < len(self.tokens) and self.tokens[self.at][0] == kind:
            self.at += 1
            return self.tokens[self.at - 1][1]
        return None

    def either(self) -> Any:
        found = self.both()
        while self.take("or") is not None:
            right = self.both()
            found = found or right
        return found

    def both(self) -> Any:
        found = self.compared()
        while self.take("and") is not None:
            right = self.compared()
            found = found and right
        return found

    def compared(self) -> Any:
        left = self.term()
        if (test := self.take("present")) is not None:
            return (left is None) != ("NOT" in test)
        if (sign := self.take("sign")) is not None:
            right = self.term()
            return (left == right) == (sign in ("=", "=="))
        return left

    def term(self) -> Any:
        if (text := self.take("text")) is not None:
            return text[1:-1]
        if (name := self.take("name")) is not None:
            return self.record.get(name.strip('"'))
        raise QueryError("syntax error: unexpected end")


_SQL = r"(?P<present>IS NOT MISSING|IS MISSING)|(?P<or>OR\b)|(?P<and>AND\b)|(?P<sign><>|=)|(?P<text>'[^']*')|" \
       r'(?P<name>"\w+"|\w+)'
_JMES = r"(?P<or>\|\|)|(?P<and>&&)|(?P<sign>==|!=)|(?P<text>'[^']*')|(?P<name>\w+)"


def partiql(where: str, records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    tokens = _tokens(where, _SQL)
    return [r for r in records if _Condition(tokens, r).value()]


def jmespath(expression: str, records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """`[?condition]` and `[:n]`, joined by pipes."""
    at = 0
    while at < len(expression):
        step = re.compile(r"\s*\|?\s*\[(?:\?((?:'[^']*'|[^'\]])*)|:(\d+))\]").match(expression, at)
        if not step:
            raise QueryError("jmespath ParseError: invalid token")
        if step[2] is not None:
            records = records[:int(step[2])]
        else:
            tokens = _tokens(step[1], _JMES)
            records = [r for r in records if _Condition(tokens, r).value()]
        at = step.end()
    return records


def elastic(query: Any, records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """`match`, `match_all` and `match_none` of the query DSL."""
    if not isinstance(query, dict) or len(query) != 1:
        raise QueryError("parsing_exception: [query] malformed")
    kind, inner = next(iter(query.items()))
    if kind in ("match_all", "match_none"):
        return list(records) if kind == "match_all" else []
    if kind != "match":
        raise QueryError(f"parsing_exception: unknown query [{kind}]")
    name, wanted = next(iter(inner.items()))
    options = wanted if isinstance(wanted, dict) else {"query": wanted}
    if set(options) - {"query", "operator", "zero_terms_query"}:
        raise QueryError("parsing_exception: [match] query does not support an option")
    words = str(options.get("query", "")).lower().split()
    if not words:
        return list(records) if options.get("zero_terms_query") == "all" else []
    return [r for r in records if set(words) & set(str(r.get(name)).lower().split())]


_COMPARE: dict[str, Callable[[Any, Any], bool]] = {"EQ": lambda a, b: a == b, "NE": lambda a, b: a != b}


def scan_filter(name: str, wanted: Any, records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """A DynamoDB scan filter: a value, `{"NE": value}` or the long form."""
    operator, value = "EQ", wanted
    if isinstance(wanted, dict):
        operator, value = ((wanted["ComparisonOperator"], wanted["AttributeValueList"][0]) if "ComparisonOperator" in wanted
                           else next(iter(wanted.items())))
    if operator not in _COMPARE:
        raise QueryError("ValidationException: Member must satisfy enum value set: [IN, EQ, NE, LT]")
    return [r for r in records if _COMPARE[operator](r.get(name), value)]


# -- search pages ------------------------------------------------------------------------------------

def search(find: Callable[[Any], list[dict[str, Any]]], *, name: str = "status", field_of_json: bool = False) -> Page:
    """A search that hands `status` to `find`; a broken expression answers 400."""
    def page(a: Asked) -> Answer:
        try:
            found = find(a.json.get(name) if field_of_json else a.first(name))
        except QueryError as exc:
            return 400, {"error": str(exc)}
        size = a.first("limit") or str(a.json.get("limit") or "")
        return 200, {"items": found[:int(size)] if size.isdigit() else found}
    return page


def plain(value: Any) -> list[dict[str, Any]]:
    """The value is data."""
    return [r for r in PEOPLE if r["status"] == value]


SEARCHES: dict[str, Page] = {
    "jmespath": search(lambda v: jmespath(f"[?status=='{v}']", PEOPLE)),
    "partiql": search(lambda v: partiql(f"\"status\" = '{v}'", PEOPLE)),
    "elasticsearch": search(lambda v: elastic({"match": {"status": v}}, PEOPLE), field_of_json=True),
    "elasticsearch clause": search(lambda v: elastic(v if isinstance(v, dict) else {"match": {"status": v}}, PEOPLE),
                                   field_of_json=True),
    "dynamodb": search(lambda v: scan_filter("status", v, PEOPLE), field_of_json=True),
}


def own_operators(value: Any) -> list[dict[str, Any]]:
    """An API with comparison objects of its own, written in small or capital letters."""
    if isinstance(value, dict):
        operator, wanted = next(iter(value.items()))
        return scan_filter("status", {str(operator).upper(): wanted}, PEOPLE)
    return plain(value)


def listed_operators(a: Asked) -> Answer:
    """An API that names the operators it takes when it is asked for another."""
    value = a.json.get("status")
    if isinstance(value, dict) and set(value) - {"EQ", "NE"}:
        return 400, {"error": "unknown operator", "allowed": ["EQ", "NE"]}
    return 200, {"items": scan_filter("status", value, PEOPLE)}


def words_with_or(value: Any) -> list[dict[str, Any]]:
    """A search box where OR between words is a feature."""
    terms = [t.strip("'\" ").lower() for t in re.split(r"\s+(?:OR|AND)\s+|\|\||&&", str(value))]
    return [r for r in PEOPLE if any(t and (t in " ".join(map(str, r.values())) or t.split(" ")[0].strip('"') in r)
                                     for t in terms)]


def ignores_unknown(value: Any) -> list[dict[str, Any]]:
    """A filter value the list does not know is ignored: the first page comes back."""
    return plain(value) if value in ("active", "locked", "pending") or str(value).isalnum() else PEOPLE[:4]


SAFE_SEARCHES: dict[str, tuple[Page, bool]] = {       # (page, whether the value is a JSON field)
    "the value is data": (search(plain), False),
    "the value is data, in JSON": (search(plain, field_of_json=True), True),
    "a search with OR": (search(words_with_or), False),
    "finds more for any odd text": (search(lambda v: PEOPLE if not str(v).isalnum() else plain(v)), False),
    "finds more for any odd value": (search(lambda v: PEOPLE if not isinstance(v, str) else plain(v), field_of_json=True), True),
    "shows everything for any quote sign": (search(lambda v: PEOPLE if set("'\"") & set(str(v)) else plain(v)), False),
    "ignores an unknown filter": (search(ignores_unknown), False),
    "ignores an unknown filter, in JSON": (search(ignores_unknown, field_of_json=True), True),
    "comparison objects of its own": (search(own_operators, field_of_json=True), True),
    "comparison objects it lists": (listed_operators, True),
    "one status or many": (search(lambda v: [r for r in PEOPLE if r["status"] in (v if isinstance(v, list) else [v])],
                                  field_of_json=True), True),
}


# -- odd types ---------------------------------------------------------------------------------------

def _order(a: Asked, wanted: Any, refuse: Callable[[Any], bool]) -> Answer:
    if refuse(wanted):
        return 403, {"error": "not your order"}
    found = ORDERS.get(str(wanted[0] if isinstance(wanted, list) and wanted else wanted))
    return (200, found) if found else (404, {"error": "no such order"})


def _others(a: Asked) -> set[str]:
    return {k for k, v in ORDERS.items() if v["customer"] != a.user}


def order_by_json(a: Asked) -> Answer:
    """The check compares text, the lookup takes an array's first entry."""
    return _order(a, a.json.get("orderId"), lambda v: isinstance(v, str) and v in _others(a))


def order_by_number(a: Asked) -> Answer:
    """The check compares numbers; the lookup takes "42" for 42."""
    return _order(a, a.json.get("orderId"), lambda v: not isinstance(v, str) and str(v) in _others(a))


def order_checked_after(a: Asked) -> Answer:
    """The safe form: "1" is turned into 1 first, and the check sees what the lookup uses."""
    wanted = a.json.get("orderId")
    wanted = str(wanted[0] if isinstance(wanted, list) and wanted else wanted)
    return _order(a, wanted, lambda v: v in _others(a))


def report_by_code(loose: bool) -> Page:
    """A report behind an access code: a loose comparison lets `true` pass."""
    def page(a: Asked) -> Answer:
        code = a.json.get("accessCode")
        if code == "K-7731" or (loose and code is True):
            return 200, {"report": "Q3", "revenue": 1200, "region": "north", "author": "ann"}
        return 403, {"error": "wrong access code"}
    return page


def list_of_mine(broken: bool) -> Page:
    """`scope` picks whose orders are listed; the broken form drops the owner for a non-string."""
    def page(a: Asked) -> Answer:
        scope = a.json.get("scope")
        if broken and scope is not None and not isinstance(scope, str):
            return 200, {"items": list(ORDERS.values())}
        if scope != "mine":
            return 200, {"items": []}
        return 200, {"items": [o for o in ORDERS.values() if o["customer"] == a.user]}
    return page


def fuzzy_orders(a: Asked) -> Answer:
    """Finds more for "0", whoever asks and whatever the type."""
    q = a.json.get("scope")
    return 200, {"items": [o for o in ORDERS.values() if q == "mine" and o["customer"] == a.user
                           or str(q) in ("0", "true")]}


def public_orders(a: Asked) -> Answer:
    """An unknown scope is ignored and everybody sees the list."""
    q = a.json.get("scope")
    return 200, {"items": [o for o in ORDERS.values() if q != "mine" or o["customer"] == a.user]}


def fails_on_types(a: Asked) -> Answer:
    if not isinstance(a.json.get("scope"), str):
        return 500, {"error": "TypeError: scope.trim is not a function"}
    return 200, {"items": [ORDERS["41"]]}


# -- a read of several ids that says what it withholds ---------------------------------------------------------------

STUBS: list[dict[str, Any]] = [
    {"id": 42, "status": "unavailable"}, {"id": 42, "status": 404}, {"id": 42, "customer": "", "total": 0, "status": ""},
    {"id": 42, "customer": "N/A", "total": "0.00", "town": "-", "status": "closed"},
    {"id": 42, "customer": "hidden", "total": None, "town": "not available"},
    {"id": 42, "customer": "you may not see order 42", "accessCode": "E17", "checkedAt": "2026-12-28T10:00:00Z"},
    {"id": 42, "town": "42", "customer": "#42"}]
PAID: dict[str, dict[str, Any]] = {
    "41": {"id": 41, "customer": "alice", "total": 12, "status": "paid", "town": "Leeds", "checkedAt": "2026-12-27T09:00:00Z"},
    "42": {"id": 42, "customer": "bob", "total": 99, "status": "open"}}


def batch(refused: dict[str, Any]) -> Page:
    """One id is checked; an array, or the id repeated, reads several and answers `refused` for 42."""
    def page(a: Asked) -> Answer:
        wanted = a.json.get("orderId") if "orderId" in a.json else a.values("id")
        many = isinstance(wanted, list) and (len(wanted) > 1 or "orderId" in a.json)
        ids = [str(w) for w in (wanted if isinstance(wanted, list) else [wanted])]
        if not many and ids[:1] == ["42"] and a.user != "bob":
            return 403, {"error": "not your order"}
        found = [PAID[i] if i == "41" or (i == "42" and a.user == "bob") else refused for i in ids if i in PAID]
        return (200, {"items": found} if many else found[0]) if found else (404, {"error": "no such order"})
    return page


# -- logins ----------------------------------------------------------------------------------------------

PASSWORD = "right-one-1"
ACCOUNTS: dict[str, dict[str, Any]] = {"alice": {"user": "alice", "plan": "gold"}, "guest": {"user": "guest", "plan": "none"}}


def login(who: Callable[[Any], str], *, html: bool = False, only_token: bool = True) -> Page:
    """POST /api/login and GET /api/me. `who(password)` names whose session a wrong password gets, "" for none."""
    issued: dict[str, str] = {}

    def page(a: Asked) -> Answer:
        if a.method == "GET":
            sent = a.headers.get("authorization", "").removeprefix("Bearer ") or a.headers.get("cookie", "").partition("=")[2]
            owner = issued.get(sent) or TOKENS.get(sent, "")
            return (200, ACCOUNTS.get(owner, {"user": owner})) if owner else (401, {"error": "log in first"})
        password = a.json.get("password")
        name = "alice" if password == PASSWORD else who(password)
        if not name:
            return 401, "<p>Wrong password.</p>" if html else {"error": "wrong password"}
        token = f"{len(issued):032x}"
        issued[token] = name
        if html:
            return 200, "<p>Welcome.</p>", {"Set-Cookie": f"sid={token}; Path=/"}
        return 200, {"token": token} if only_token else {"token": token, "user": name}
    return page


# -- repeated names ------------------------------------------------------------------------------------

def _layers(checked: Callable[[Asked], list[str]], used: Callable[[Asked], str]) -> Page:
    """A gateway that refuses other people's ids among `checked`, and an application that uses `used`."""
    def page(a: Asked) -> Answer:
        if set(checked(a)) & _others(a):
            return 403, {"error": "forbidden"}
        found = ORDERS.get(used(a))
        return (200, found) if found else (404, {"error": "no such order"})
    return page


def _every(a: Asked) -> list[str]:
    return a.values("id") + [v for k, v in a.form if k == "id"]


REPEATED: dict[str, Page] = {
    "first checked, last used": _layers(lambda a: a.values("id")[:1], lambda a: (a.values("id") or [""])[-1]),
    "last checked, first used": _layers(lambda a: a.values("id")[-1:], lambda a: a.first("id")),
    "brackets not checked": _layers(lambda a: a.values("id"), lambda a: (a.values("id") + a.values("id[]") or [""])[-1]),
    "comma not checked": _layers(lambda a: a.values("id"), lambda a: a.first("id").split(",")[-1]),
    "query checked, body used": _layers(lambda a: a.values("id"), lambda a: (_every(a) or [""])[-1]),
}


def _echo(a: Asked) -> Answer:
    """Joins repeated values with a comma and repeats them beside the caller's own order."""
    wanted = ",".join(a.values("id"))
    if wanted in _others(a):
        return 403, {"error": "forbidden"}
    return (200, {**ORDERS["41"], "id": wanted, "asked": wanted}) if wanted.startswith("41") else (404, {"error": "none"})


def _echo_other_id(a: Asked) -> Answer:
    """Uses the checked value, and prints the other one as the id."""
    ids = a.values("id")
    if ids[:1] != ["41"]:
        return 403, {"error": "forbidden"}
    return 200, {**ORDERS["41"], "id": int(ids[-1]) if ids[-1].isdigit() else ids[-1]}


def _per_entry(a: Asked) -> Answer:
    """One entry an id, with an error where the caller may not see it."""
    found = [ORDERS[i] if i in ORDERS and i not in _others(a) else {"id": i, "error": "forbidden", "town": "hidden"}
             for i in a.values("id")]
    return (200, {"items": found}) if any("error" not in f for f in found) else (403, {"error": "forbidden"})


SAFE_REPEATED: dict[str, Page] = {
    "every value checked": _layers(_every, lambda a: a.values("id")[-1] if a.values("id") else ""),
    "a repeated name refused": lambda a: ((400, {"error": "repeated parameter"}) if len(a.values("id")) != 1 or a.form
                                          else _layers(_every, lambda b: b.first("id"))(a)),
    "joined by a comma": _echo, "the other id printed": _echo_other_id, "one entry an id": _per_entry,
    "everybody may read both": lambda a: (200, ORDERS.get((a.values("id") or [""])[-1], {})),
}
