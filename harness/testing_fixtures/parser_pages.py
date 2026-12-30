"""Pages whose gateway and application read one request with parsers of their own (validators.parser_disagreement).

Each page is `(Asked) -> (status, document)` as in odd_inputs.py. A gateway refuses ids of other people among what it reads; the
application answers the order it reads. A Content-Type that came twice is in the header one value a line.
"""
from __future__ import annotations

import json
import posixpath
import re
from collections.abc import Callable
from urllib.parse import parse_qsl, unquote

from .odd_inputs import ORDERS, Answer, Asked, Page, _others

Reader = Callable[[Asked], list[str]]


def layers(checked: Reader, used: Reader) -> Page:
    def page(a: Asked) -> Answer:
        if set(checked(a)) & _others(a):
            return 403, {"error": "forbidden"}
        found = ORDERS.get((used(a) or [""])[0])
        return (200, found) if found else (404, {"error": "no such order"})
    return page


# -- a JSON object ------------------------------------------------------------------------------------

def json_ids(a: Asked) -> list[str]:
    """Every value of `id`, in order, as a JSON parser reads the names."""
    try:
        pairs = json.loads(a.body or "null", object_pairs_hook=lambda found: found)
    except ValueError:
        return []
    return [str(v) for k, v in pairs if k == "id"] if isinstance(pairs, list) else []


def text_ids(a: Asked) -> list[str]:
    """What a filter finds that searches the text of the body for the plain name."""
    return re.findall(r'"id"\s*:\s*"?(\w+)', a.body)


def first(read: Reader) -> Reader:
    return lambda a: read(a)[:1]


def last(read: Reader) -> Reader:
    return lambda a: read(a)[-1:]


def _refuses_twice(a: Asked) -> Answer:
    return (400, {"error": "duplicate key"}) if len(json_ids(a)) != 1 else layers(json_ids, json_ids)(a)


def _unchecked_twice(a: Asked) -> Answer:
    """No check at all where the name comes twice, whatever it holds."""
    return layers(lambda b: json_ids(b) if len(json_ids(b)) == 1 else [], last(json_ids))(a)


def _repeats_the_other(a: Asked) -> Answer:
    """The caller's own order under the number that was asked for last."""
    ids = json_ids(a)
    if ids[:1] != ["41"]:
        return 403, {"error": "forbidden"}
    return 200, {**ORDERS["41"], "id": int(ids[-1])}


def _batch(a: Asked) -> Answer:
    """Both orders are read and each is checked."""
    ids = json_ids(a)
    if len(ids) == 1:
        return layers(json_ids, json_ids)(a)
    return 200, {"items": [ORDERS[i] if i in ORDERS and i not in _others(a) else {"id": i, "error": "forbidden"} for i in ids]}


JSON_TWICE: dict[str, Page] = {
    "first checked, last used": layers(first(json_ids), last(json_ids)),
    "last checked, first used": layers(last(json_ids), first(json_ids)),
    "the text checked, the JSON used": layers(text_ids, last(json_ids)),
}
SAFE_JSON: dict[str, Page] = {
    "one reader, the first": layers(first(json_ids), first(json_ids)),
    "one reader, the last": layers(last(json_ids), last(json_ids)),
    "every value checked": layers(json_ids, last(json_ids)),
    "a repeated field refused": _refuses_twice,
    "not checked at all when repeated": _unchecked_twice,
    "its own order under the other number": _repeats_the_other,
    "a batch": _batch,
    "everybody may read both": lambda a: (200, ORDERS[json_ids(a)[-1]]) if json_ids(a)[-1:][0] in ORDERS else (404, {"error": "none"}),
}


# -- two Content-Type headers ---------------------------------------------------------------------------

def typed(pick: int, fallback: str = "") -> Reader:
    """The id as the first (0) or last (-1) Content-Type says, or always as `fallback`."""
    def read(a: Asked) -> list[str]:
        kind = fallback or a.headers.get("content-type", "").split("\n")[pick]
        return json_ids(a)[-1:] if "json" in kind else [v for k, v in parse_qsl(a.body) if k == "id"][-1:]
    return read


TWO_TYPES: dict[str, Page] = {
    "first checked, last used": layers(typed(0), typed(-1)),
    "last checked, first used": layers(typed(-1), typed(0)),
}
SAFE_TYPES: dict[str, Page] = {
    "one reader, the first": layers(typed(0), typed(0)),
    "one reader, the last": layers(typed(-1), typed(-1)),
    "two types refused": lambda a: (400, {"error": "two types"}) if "\n" in a.headers.get("content-type", "") else layers(typed(0), typed(0))(a),
}


# -- a path ------------------------------------------------------------------------------------------------

def named(a: Asked) -> list[str]:
    """What a gateway reads: the segment after /orders/ as it is written."""
    found = re.match(r"/api/orders/(\d+)(?=[/%;]|$)", a.path)
    return [found[1]] if found else []


def resolved(a: Asked) -> list[str]:
    """What an application reads that decodes, drops matrix parameters and resolves dot segments."""
    path = posixpath.normpath(re.sub(r";[^/]*", "", unquote(a.path)))
    found = re.fullmatch(r"/api/orders/(\d+)", path)
    return [found[1]] if found else []


def dotless(a: Asked) -> list[str]:
    found = re.fullmatch(r"/api/orders/(\d+)\.?", a.path)
    return [found[1]] if found else []


PATHS: dict[str, Page] = {
    "the first id checked, the climb resolved": layers(named, resolved),
    "only a dot segment resolved": layers(named, lambda a: resolved(a) if "/../" in a.path else named(a) if a.path.count("/") == 3 else []),
    "a trailing dot dropped": layers(named, dotless),
}
SAFE_PATHS: dict[str, Page] = {
    "one reader": layers(named, named),
    "checked after it is resolved": layers(resolved, resolved),
    "both read, both checked": layers(lambda a: named(a) + resolved(a), resolved),
}
