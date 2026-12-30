"""The threat-model step: the fact graph as a ranked list of questions.

Each question names an endpoint, why it is asked, and the check of the coverage catalog that
answers it ("can a member name another's object here?" -> object-level authorisation). It is
work to do, never a finding: nothing here has a severity, a confidence or a proof, the list
stands apart from the findings, and only its check can settle it (`engagement.knowledge.questions`,
off; no model call, no request).
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from harness import app_map, fact_graph as fg
from harness.categories import canonicalize

_PRIVILEGED = re.compile(r"(^|/)(admin|administration|internal|manage|management|staff|root|console)(/|$)", re.I)
_PRIVILEGED_ROLES = frozenset({"admin", "administrator", "root", "superuser", "staff", "service"})
_ADDRESS_NAME = re.compile(r"(^|_|-|\b)(url|uri|link|src|href|webhook|callback|feed|image_?url|avatar_?url|endpoint)$", re.I)
_RETURN_NAME = re.compile(r"^(next|return|return_?(to|url)|redirect|redirect_?(to|uri|url)|continue|goto|dest(ination)?)$", re.I)
_FILE_NAME = re.compile(r"^(file|filename|path|filepath|template|page|doc|document|download|include)$", re.I)
_SEARCH_NAME = re.compile(r"^(q|query|search|filter|sort|order|order_?by|where|term|keyword)s?$", re.I)

# The catalog check that answers a kind of question.
_CHECKS = {"object": "WSTG-ATHZ-04", "function": "WSTG-ATHZ-02", "role_field": "AV-MASSASSIGN-02",
           "price": "WSTG-BUSL-02", "address": "WSTG-INJT-19", "return": "WSTG-CLNT-04",
           "file": "WSTG-ATHZ-01", "search": "WSTG-INJT-05", "owner_field": "WSTG-ATHZ-04"}


def _asks(graph: fg.FactGraph, name: str) -> Iterator[tuple[int, str, str, str]]:
    """(rank, kind, question, why) for one endpoint."""
    node = ("endpoint", name)
    method, _, path = name.partition(" ")
    roles = [e.target[1] for e in graph.of(node, fg.REACHED) if e.basis == fg.OBSERVED]
    plain = [r for r in roles if r.lower() not in _PRIVILEGED_ROLES]
    writes = method in ("POST", "PUT", "PATCH", "DELETE")
    for edge in graph.of(node, fg.SERVES):
        signed_in = [r for r in plain if r.lower() != "anonymous"]
        if edge.note and signed_in:
            yield (90 if writes else 80, "object",
                   f"Can a {signed_in[0]} name another's {edge.target[1]} here?",
                   f"one {edge.target[1]} is named by an id and {', '.join(signed_in)} reach it")
    if _PRIVILEGED.search(path) and plain:
        yield 85, "function", f"Is this function meant for {plain[0]}?", f"the address reads privileged and {', '.join(plain)} reach it"
    for edge in graph.of(node, fg.TAKES):
        param = edge.target[1].rpartition(":")[2]
        leaf, kind = param.rsplit(".", 1)[-1], app_map.value_kind(param)
        if kind == "role" and writes:
            yield 75, "role_field", f"Does the server take `{param}` from the client?", "the field names a role or a right"
        elif kind in ("price", "quantity") and writes:
            yield 65, "price", f"Does the server believe the client's `{param}`?", f"the field names a {kind}"
        elif kind == "identifier":
            yield 70, "owner_field", f"Does `{param}` choose whose data is used?", "the field names an owner"
        if _RETURN_NAME.search(leaf):
            yield 45, "return", f"Can `{param}` lead a visitor to another site?", "the name of a return address"
        elif _ADDRESS_NAME.search(leaf):
            yield 60, "address", f"Does the server fetch the address in `{param}`?", "the name of an address"
        if _FILE_NAME.search(leaf):
            yield 55, "file", f"Can `{param}` name a file outside its folder?", "the name of a file or path"
        if _SEARCH_NAME.search(leaf):
            yield 50, "search", f"Does `{param}` reach a database query as text?", "the name of a search or order"


def questions(graph: fg.FactGraph, *, limit: int = 50) -> list[dict[str, Any]]:
    """The ranked questions of `graph`, the most pressing first."""
    from harness.coverage_model import CHECK_CATALOG
    checks = {c.id: c for c in CHECK_CATALOG}
    out = []
    for name in graph.nodes("endpoint"):
        found = {canonicalize(e.target[1]): e.note for e in graph.of(("endpoint", name), fg.HAS_FINDING)}
        judged = {e.target[1]: e.note for e in graph.of(("endpoint", name), fg.WAS_JUDGED)}
        if not any(e.basis == fg.OBSERVED for e in graph.of(("endpoint", name))):
            continue        # only remembered: this run has not seen it
        for rank, kind, question, why in _asks(graph, name):
            check = checks[_CHECKS[kind]]
            note = found.get(canonicalize(check.vulnerability_class))
            earlier = judged.get(check.id)
            out.append({"question": question, "endpoint": name, "why": why, "check": check.id,
                        "check_name": check.name, "rank": rank + (5 if note and note != "proven" else 0),
                        "state": "answered by a proven finding" if note == "proven" else "open",
                        **({"earlier_run": earlier} if earlier else {})})
    out.sort(key=lambda q: (q["state"] != "open", -int(q["rank"]), q["endpoint"], q["question"]))
    return out[:max(0, limit)]


def lines_for(asked: list[dict[str, Any]], method: str, url: str, *, limit: int = 3) -> list[str]:
    """The open questions on one endpoint, as an agent reads them."""
    from urllib.parse import urlsplit

    from harness.engagement import normalize_path
    name = fg.endpoint_name(method, normalize_path(urlsplit(url).path or "/"))
    return [f"open question (not a finding): {q['question']} -- {q['why']}"
            for q in asked if q["endpoint"] == name and q["state"] == "open"][:limit]
