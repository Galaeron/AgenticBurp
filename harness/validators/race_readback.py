"""The race leg's generic state read-back: the object a request names, found in
a reader's JSON answer, and the counters and arrays that record its effects.

Pure helpers: nothing here sends. The race validator re-exports what it and its
callers read.
"""
from __future__ import annotations

import collections
import json
import re
from typing import Any
from urllib.parse import parse_qsl, quote, unquote, urlsplit


# --- generic state read-back (see the module docstring) ----------------------
_ID_KEY = re.compile(r"^(?:_?id|uuid|guid)$", re.IGNORECASE)
_ID_SUFFIX_KEY = re.compile(r"^[A-Za-z][A-Za-z0-9]*(?:Id|ID|_id|_ID|Uuid|_uuid)$")
_ID_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$")
_ID_SEGMENT = re.compile(r"^(?:\d{1,19}|(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9][A-Za-z0-9_-]{3,79})$")
_VERSION_SEGMENT = re.compile(r"^v\d+$", re.IGNORECASE)
_UNSAFE_READER = re.compile(r"log-?out|sign-?out|delete|remove|destroy|reset|unsubscribe",
                            re.IGNORECASE)
_MAX_REFS = 3
_MAX_READER_PROBES = 4
_MAX_CAPTURES_SCANNED = 500
_MAX_JSON_NODES = 5000


def _is_id_key(key) -> bool:
    return isinstance(key, str) and bool(_ID_KEY.match(key) or _ID_SUFFIX_KEY.match(key))


def _id_of(value) -> str | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return str(value) if value >= 0 else None
    if isinstance(value, str) and _ID_TOKEN.match(value):
        return value
    return None


def object_refs(exchange) -> list[tuple[str, str]]:
    """(key, value) of the objects a request names: id-like keys of its JSON or
    form body (top level, then one level down), then id-like path segments (key
    "#<segment index>"); at most _MAX_REFS, one per value."""
    found: list[tuple[str, str]] = []

    def add(key, value):
        if value is not None and value not in {v for _, v in found}:
            found.append((key, value))

    body = (exchange.request_body or "").strip()
    data = None
    if body[:1] in ("{", "["):
        try:
            data = json.loads(body)
        except ValueError:
            data = None
    if isinstance(data, dict):
        for obj in [data] + [v for v in data.values() if isinstance(v, dict)]:
            for key, value in obj.items():
                if _is_id_key(key):
                    add(key, _id_of(value))
    elif data is None and "=" in body:
        for key, value in parse_qsl(body, keep_blank_values=False):
            if _is_id_key(key):
                add(key, _id_of(value))
    for index, segment in enumerate((urlsplit(exchange.url or "").path or "").split("/")):
        segment = unquote(segment)
        if segment and _ID_SEGMENT.match(segment) and not _VERSION_SEGMENT.match(segment):
            add(f"#{index}", segment)
    return found[:_MAX_REFS]


def _capture(item) -> tuple[str, str, Any, str]:
    """(method, url, status, response body) of one capture, an HttpExchange or a dict."""
    get = item.get if isinstance(item, dict) else (lambda k: getattr(item, k, None))
    return (str(get("method") or "GET").upper(), str(get("url") or ""),
            get("response_status"), str(get("response_body") or ""))


def _origin_key(url: str) -> tuple[str, str]:
    parts = urlsplit(url or "")
    return (parts.scheme or "").lower(), (parts.netloc or "").lower()


def _mentions(text: str, value: str) -> bool:
    """True when a JSON answer carries `value` as a string or a whole number."""
    if f'"{value}"' in text:
        return True
    return value.isdigit() and re.search(
        rf"(?<![\w.\"]){re.escape(value)}(?![\w.\"])", text) is not None


def _shared_segments(a: str, b: str) -> int:
    n = 0
    for x, y in zip([s for s in urlsplit(a).path.split("/") if s],
                    [s for s in urlsplit(b).path.split("/") if s]):
        if x != y:
            break
        n += 1
    return n


def reader_candidates(exchange, refs, captured=()) -> list[str]:
    """GET URLs that may read the object `refs` name, best first: same-origin 2xx
    GETs the run captured whose answer carries one of the ids (nearest path
    first), then the object under the request URL or its parent, the path up to
    an id segment, and the request URL itself (a collection)."""
    url = exchange.url or ""
    parts = urlsplit(url)
    origin = f"{parts.scheme}://{parts.netloc}"
    out: list[str] = []

    def add(candidate: str) -> None:
        if (candidate and candidate not in out
                and not _UNSAFE_READER.search(urlsplit(candidate).path or "")):
            out.append(candidate)

    ranked = []
    for order, item in enumerate(list(captured or ())[:_MAX_CAPTURES_SCANNED]):
        try:
            method, curl, status, body = _capture(item)
            if status is not None and not 200 <= int(status) < 300:
                continue
        except Exception:  # boundary: malformed capture is not a burst candidate
            continue
        if method != "GET" or not curl or _origin_key(curl) != _origin_key(url):
            continue
        if any(_mentions(body, value) for _, value in refs):
            ranked.append((-_shared_segments(curl, url), order, curl))
    for _, _, curl in sorted(ranked):
        add(curl)
    path = (parts.path or "/").rstrip("/")
    segments = (parts.path or "").split("/")
    for key, value in refs:
        if key.startswith("#"):
            add(origin + "/".join(segments[:int(key[1:]) + 1]))
            continue
        add(f"{origin}{path}/{quote(value, safe='')}")
        parent = path.rsplit("/", 1)[0]
        if parent:
            add(f"{origin}{parent}/{quote(value, safe='')}")
    add(origin + (parts.path or "/"))
    return out


def _json_doc(text: str | None):
    try:
        return json.loads(text or "")
    except ValueError:
        return None


def _walk(doc):
    """Every dict and list of a JSON document, shallowest first, bounded."""
    if not isinstance(doc, (dict, list)):
        return
    queue, seen = collections.deque([doc]), 0
    while queue and seen < _MAX_JSON_NODES:
        node = queue.popleft()
        seen += 1
        yield node
        children = node.values() if isinstance(node, dict) else node
        queue.extend(c for c in children if isinstance(c, (dict, list)))


def _scalar(value) -> bool:
    return value is not None and not isinstance(value, (dict, list, bool))


def locate_object(doc, refs) -> tuple[dict | None, tuple[str, str] | None]:
    """(object, (key, value)) of the JSON object in `doc` that a ref names: a dict
    whose id-like key holds the ref's value -- the request's own key name first,
    then a plain id key, then any id-like key. (None, None) when absent."""
    best, anchor, rank = None, None, -1
    for node in _walk(doc):
        if not isinstance(node, dict):
            continue
        for key, value in node.items():
            if not (_scalar(value) and _is_id_key(key)):
                continue
            for ref_key, ref_value in refs:
                if str(value) != ref_value:
                    continue
                score = 2 if key == ref_key else (1 if _ID_KEY.match(key) else 0)
                if score > rank:
                    best, anchor, rank = node, (key, ref_value), score
    return best, anchor


def _find(doc, anchor) -> dict | None:
    key, value = anchor
    for node in _walk(doc):
        if isinstance(node, dict) and _scalar(node.get(key)) and str(node[key]) == value:
            return node
    return None


def state_fields(obj: dict) -> dict:
    """The counters (numbers) and arrays (canonical entries) of one JSON object and
    of the objects directly inside it; ids are not state."""
    out: dict = {}

    def take(name, value):
        if isinstance(value, bool):
            return
        if isinstance(value, (int, float)):
            out[name] = value
        elif isinstance(value, list):
            out[name] = [json.dumps(v, sort_keys=True, default=str) for v in value]

    for key, value in obj.items():
        if _is_id_key(key):
            continue
        if isinstance(value, dict):
            for inner, inner_value in value.items():
                if not _is_id_key(inner):
                    take(f"{key}.{inner}", inner_value)
        else:
            take(key, value)
    return out


def state_effects(before: dict, after: dict, limit: int) -> list[tuple[str, int, int, bool]]:
    """(field, effects, new duplicate entries, is array) for each field whose change
    the burst could explain -- a counter that moved by 1..limit or an array that
    grew by 1..limit -- most telling first: duplicates, then arrays, then size."""
    out = []
    for name, old in before.items():
        new = after.get(name)
        if isinstance(old, list) and isinstance(new, list):
            n = len(new) - len(old)
            dups = max(0, (len(new) - len(set(new))) - (len(old) - len(set(old))))
            is_array = True
        elif isinstance(old, (int, float)) and isinstance(new, (int, float)):
            delta = new - old
            if delta != int(delta):
                continue
            n, dups, is_array = abs(int(delta)), 0, False
        else:
            continue
        if 1 <= n <= limit:
            out.append((name, n, dups, is_array))
    out.sort(key=lambda e: (-e[2], -int(e[3]), -e[1]))
    return out


_BOUND = re.compile(r"max|limit|quota|capacity|allowed|allowance|cap(?![a-z])", re.IGNORECASE)


def _beyond_bound(before: dict, after: dict, name: str) -> str:
    """How counter or array `name` left a limit the object itself shows: below zero, or
    above a sibling field named as one that did not move; "" when it did not."""
    def size(value):
        return len(value) if isinstance(value, list) else value
    old, new = size(before.get(name)), size(after.get(name))
    if old is None or new is None:
        return ""
    if new < 0 <= old:
        return f"`{name}` fell below zero"
    prefix = name.rpartition(".")[0]
    for key, bound in after.items():
        if (key != name and key.rpartition(".")[0] == prefix and _BOUND.search(key.rpartition(".")[2])
                and not isinstance(bound, list) and before.get(key) == bound and old <= bound < new):
            return f"`{name}` passed the object's own `{key}` of {bound}"
    return ""


def _assigned_names(exchange) -> set[str]:
    """Lower-cased key names a JSON or form request body assigns (two levels)."""
    body = (exchange.request_body or "").strip()
    names: set[str] = set()
    data = None
    if body[:1] in ("{", "["):
        try:
            data = json.loads(body)
        except ValueError:
            data = None
    if isinstance(data, dict):
        for obj in [data] + [v for v in data.values() if isinstance(v, dict)]:
            names.update(str(k).lower() for k in obj)
    elif data is None and "=" in body:
        names.update(k.lower() for k, _ in parse_qsl(body, keep_blank_values=True))
    return names


def _change(name: str, old, new, dups: int) -> str:
    if isinstance(old, list):
        return (f"`{name}` grew from {len(old)} to {len(new)} entries"
                + (f", {dups} of them duplicates of an existing entry" if dups else ""))
    return f"`{name}` went from {old} to {new}"
