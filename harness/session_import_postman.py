"""Reading a Postman collection v2.0 or v2.1, with an optional environment, for session_import.

Variables come from the environment, then the folders from the inside out, then the collection.
One without a value leaves its request out and is named. Authentication blocks bearer, basic and
apikey are written into the request, inherited as Postman does; any other kind leaves the request
out, because sending it without would make it another request. Scripts are counted, never run.
A request with saved answers gives one entry for each; one without gives an entry with no answer.
"""
from __future__ import annotations

import base64
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, urlencode

from harness.session_import_readers import (POSTMAN, UNREADABLE, Entry, ImportRefused, Reading, as_dict, as_list,
                                            as_text, header, status_of, text_reader)

UNSUPPORTED_AUTH = "unsupported_auth"
TOO_LONG = "over_limit"

_VARIABLE = re.compile(r"\{\{([^{}]{1,200})\}\}")
_MAX_DEPTH = 10             # variables whose value names another variable
_MAX_VALUE = 65_536         # characters of one variable's value
_MAX_TEXT = 1_000_000       # characters of one URL, header or body once filled in
_MAX_FILLED = 100_000_000   # characters filled in for the whole collection
_MAX_FOLDERS = 50           # folders inside folders
_BOUNDARY = "----SessionImportFormBoundary"


class _TooLong(Exception):
    pass


class _Broken(Exception):
    pass


def _scalar(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    return as_text(value)


def _values(rows: Any) -> dict[str, str]:
    found = {}
    for row in as_list(rows):
        row = as_dict(row)
        name = _scalar(row.get("key")) or _scalar(row.get("id"))
        if name and row.get("enabled") is not False and row.get("disabled") is not True:
            found[name] = _scalar(row.get("value"))
    return found


@dataclass
class _Scope:
    """The variables and the authentication one folder (or the collection) gives its requests."""
    parent: "_Scope | None"
    values: dict[str, str]
    auth: dict | None
    depth: int = 0
    known: dict[str, tuple[str, frozenset[str]]] = field(default_factory=dict)

    def raw(self, name: str) -> str | None:
        scope: _Scope | None = self
        while scope is not None:
            if name in scope.values:
                return scope.values[name]
            scope = scope.parent
        return None

    def effective_auth(self) -> dict | None:
        scope: _Scope | None = self
        while scope is not None:
            if scope.auth is not None:
                return scope.auth
            scope = scope.parent
        return None


class _Filler:
    """Fills `{{name}}` in, within limits: a value can name others, so a small file could
    otherwise grow without end."""

    def __init__(self, environment: dict[str, str]) -> None:
        self.environment = environment
        self.left = _MAX_FILLED

    def _value(self, name: str, scope: _Scope, depth: int) -> tuple[str, frozenset[str]]:
        if name in scope.known:
            return scope.known[name]
        # Known as missing until its value is made: a variable that names itself ends there.
        found = scope.known[name] = "", frozenset((name,))
        raw = self.environment[name] if name in self.environment else scope.raw(name)
        if raw and depth <= _MAX_DEPTH:     # exports leave a secret variable's value empty
            try:
                found = scope.known[name] = self._fill(raw, scope, depth + 1, _MAX_VALUE)
            except _TooLong:
                pass
        return found

    def _fill(self, text: str, scope: _Scope, depth: int, limit: int) -> tuple[str, frozenset[str]]:
        parts: list[str] = []
        missing: set[str] = set()
        size = at = 0
        for match in _VARIABLE.finditer(text):
            value, lacking = self._value(match[1].strip(), scope, depth)
            missing |= lacking
            parts += [text[at:match.start()], value]
            size += match.start() - at + len(value)
            self.left -= len(match[0]) + len(value)
            at = match.end()
            if size > limit or self.left < 0 or len(missing) > 100:
                raise _TooLong
        parts.append(text[at:])
        if size + len(text) - at > limit:
            raise _TooLong
        return "".join(parts), frozenset(missing)

    def __call__(self, text: str, scope: _Scope, missing: set[str]) -> str:
        if "{{" not in text:
            return text
        filled, lacking = self._fill(text, scope, 0, max(_MAX_TEXT, len(text)))
        missing |= lacking
        return filled


# --- one request ---------------------------------------------------------------

def _url_template(url: Any) -> str:
    """The URL as one text, variables still in it; `:name` path segments replaced."""
    if isinstance(url, str):
        return url
    url = as_dict(url)
    raw = as_text(url.get("raw"))
    if not raw:
        host, path = url.get("host"), url.get("path")
        raw = ".".join(map(_scalar, host)) if isinstance(host, list) else as_text(host)
        protocol, port = as_text(url.get("protocol")), _scalar(url.get("port"))
        raw = (protocol.removesuffix("://") + "://" if protocol else "") + raw + (f":{port}" if port else "")
        steps = [as_text(as_dict(p).get("value")) if isinstance(p, dict) else _scalar(p) for p in as_list(path)]
        raw += "/" + ("/".join(steps) if steps else as_text(path).lstrip("/"))
        query = [as_dict(q) for q in as_list(url.get("query"))]
        pairs = [f"{_scalar(q.get('key'))}={_scalar(q.get('value'))}" for q in query if q.get("disabled") is not True]
        raw += "?" + "&".join(pairs) if pairs else ""
    if not raw:
        raise _Broken
    values = _values(url.get("variable"))
    path_part, mark, rest = raw.partition("?")
    segments = path_part.split("/")
    for index, segment in enumerate(segments):
        if index and len(segment) > 1 and segment[0] == ":":
            # A name without a value becomes a variable, so that it is named as missing.
            segments[index] = values.get(segment[1:]) or "{{" + re.sub(r"[{}]", "", segment)[:200] + "}}"
    return "/".join(segments) + mark + rest


def _complete_url(url: str) -> str:
    """As Postman sends it: http without a scheme, spaces and other letters encoded."""
    if any(ord(c) < 32 or ord(c) == 127 for c in url):
        raise _Broken
    if "://" not in url.split("?", 1)[0]:
        url = "http://" + url
    return re.sub(r"[^\x21-\x7e]", lambda m: quote(m[0], safe=""), url.strip())


def _headers(rows: Any, fill) -> list[tuple[str, str]]:
    if isinstance(rows, str):       # v2.0 also allows the header block as one text
        lines = [line.partition(":") for line in rows.replace("\r\n", "\n").split("\n") if line.strip()]
        return [(fill(n.strip()), fill(v.strip())) for n, _, v in lines]
    found = []
    for row in as_list(rows):
        if not isinstance(row, dict):
            raise _Broken
        if row.get("disabled") is not True and row.get("key"):
            found.append((fill(_scalar(row["key"])), fill(_scalar(row.get("value")))))
    return found


def _quoted(name: str) -> str:
    return name.replace('"', "%22").replace("\r", "%0D").replace("\n", "%0A")


def _form_parts(rows: list, fill, entry: Entry) -> str:
    out = []
    for row in rows:
        name = _quoted(fill(_scalar(row.get("key"))))
        value, extra = fill(_scalar(row.get("value"))), ""
        if row.get("type") == "file":       # the file itself is not in a collection
            value, extra, entry.body_known = "", '; filename="file"', False
        out.append(f'--{_BOUNDARY}\r\nContent-Disposition: form-data; name="{name}"{extra}\r\n\r\n{value}\r\n')
    return "".join(out) + f"--{_BOUNDARY}--\r\n" if out else ""


def _body(body: Any, fill, entry: Entry) -> None:
    body = as_dict(body)
    mode, kind = body.get("mode"), ""
    if body.get("disabled") is True or not mode:
        return
    rows = [r for r in map(as_dict, as_list(body.get(mode) if isinstance(mode, str) else None))
            if r.get("disabled") is not True and r.get("key")]
    if mode == "raw":
        entry.body = fill(as_text(body.get("raw")))
        language = as_dict(as_dict(body.get("options")).get("raw")).get("language")
        kind = {"json": "application/json", "xml": "application/xml"}.get(as_text(language), "text/plain")
    elif mode == "urlencoded":
        entry.body = urlencode([(fill(_scalar(r["key"])), fill(_scalar(r.get("value")))) for r in rows])
        kind = "application/x-www-form-urlencoded"
    elif mode == "formdata":
        entry.body, kind = _form_parts(rows, fill, entry), f"multipart/form-data; boundary={_BOUNDARY}"
    elif mode == "graphql":
        graph = as_dict(body.get("graphql"))
        variables = fill(as_text(graph.get("variables")))
        try:
            values = json.loads(variables) if variables.strip() else {}
        except (ValueError, RecursionError):
            raise _Broken from None
        entry.body = json.dumps({"query": fill(as_text(graph.get("query"))), "variables": values})
        kind = "application/json"
    else:
        entry.body_known = False
    if mode == "formdata":          # a boundary typed by hand would not match these parts
        entry.headers = [(n, v) for n, v in entry.headers if n.lower() != "content-type"]
    if entry.body and kind and not header(entry.headers, "content-type"):
        entry.headers.append(("Content-Type", kind))


def _auth(auth: dict | None, fill, entry: Entry, missing: set[str]) -> None:
    kind = as_text(as_dict(auth).get("type")).lower()
    if auth is None or kind in ("", "noauth"):
        return
    block = as_dict(auth).get(kind)
    params = block if isinstance(block, dict) else _values(block)

    def param(name: str) -> str:
        return fill(_scalar(params.get(name)))
    if kind == "bearer":
        name, value = "Authorization", param("token")
        given = value
        value = f"Bearer {value}"
    elif kind == "basic":
        given = param("username") + param("password")
        pair = f"{param('username')}:{param('password')}"
        name, value = "Authorization", "Basic " + base64.b64encode(pair.encode("utf-8", "replace")).decode()
    elif kind == "apikey":
        name, value = param("key"), param("value")
        given = value if name else ""
        if param("in") == "query" and given:
            entry.url += ("&" if "?" in entry.url else "?") + urlencode([(name, value)])
            return
    else:
        entry.refused, entry.detail = UNSUPPORTED_AUTH, kind[:40]
        return
    if not given:
        missing.add(f"{kind} authentication value")
        return
    entry.headers = [(n, v) for n, v in entry.headers if n.lower() != name.lower()] + [(name, value)]


def _entry(request: Any, scope: _Scope, filler: _Filler, auth: dict | None) -> Entry:
    """The request with its variables and authentication filled in."""
    if isinstance(request, str):
        request = {"url": request}
    if not isinstance(request, dict):
        return Entry(refused=UNREADABLE)
    missing: set[str] = set()

    def fill(text: str) -> str:
        return filler(text, scope, missing)
    entry = Entry(method=fill(_scalar(request.get("method"))) or "GET")
    try:
        url = fill(_url_template(request.get("url")))
        entry.headers = _headers(request.get("header"), fill)
        _body(request.get("body"), fill, entry)
        entry.url = url
        own = request.get("auth")
        _auth(own if isinstance(own, dict) else auth, fill, entry, missing)
        if not missing:
            entry.url = _complete_url(entry.url)
    except _TooLong:
        return Entry(refused=TOO_LONG)
    except _Broken:
        return Entry(refused=UNREADABLE)
    entry.missing = tuple(sorted(missing))
    return entry


def _entries_of(item: dict, scope: _Scope, filler: _Filler) -> Iterator[Entry]:
    request = item.get("request")
    own = as_dict(request).get("auth")
    auth = own if isinstance(own, dict) else scope.effective_auth()
    answers = [a for a in as_list(item.get("response")) if isinstance(a, dict)]
    answered = [a for a in answers if status_of(a.get("code")) is not None]
    if not answered:
        yield _entry(request, scope, filler, auth)
        return
    for answer in answered:
        original = answer.get("originalRequest")
        entry = _entry(original if isinstance(original, dict) else request, scope, filler, auth)
        entry.status = status_of(answer.get("code"))
        try:
            entry.answer_headers = _headers(answer.get("header"), lambda text: text)
        except _Broken:
            entry = Entry(refused=UNREADABLE)
        entry.answer_type = header(entry.answer_headers, "content-type")
        entry.answer_body = text_reader(as_text(answer.get("body")))
        yield entry


# --- the collection --------------------------------------------------------------

def _scripts(node: dict) -> int:
    found = 0
    for event in as_list(node.get("event")):
        script = as_dict(as_dict(event).get("script"))
        code = script.get("exec")
        found += bool(code if isinstance(code, str) else any(isinstance(c, str) and c.strip() for c in as_list(code)))
    return found


def _walk(document: dict) -> tuple[list[tuple[dict | None, _Scope]], int]:
    """Every request with its folder's scope, in the collection's order, and the number of
    scripts. A loop, not a recursion: a file decides how deep its folders go."""
    def scope_of(node: dict, parent: _Scope | None) -> _Scope:
        auth = node.get("auth")
        return _Scope(parent, _values(node.get("variable")), auth if isinstance(auth, dict) else None,
                      0 if parent is None else parent.depth + 1)
    top = scope_of(document, None)
    found: list[tuple[dict | None, _Scope]] = []
    scripts = _scripts(document)
    waiting = [iter([(item, top) for item in as_list(document.get("item"))])]
    while waiting:
        step = next(waiting[-1], None)
        if step is None:
            waiting.pop()
            continue
        item, scope = step
        if not isinstance(item, dict):
            found.append((None, scope))
            continue
        scripts += _scripts(item)
        if isinstance(item.get("item"), list):
            if scope.depth >= _MAX_FOLDERS:
                found.append((None, scope))
                continue
            inner = scope_of(item, scope)
            waiting.append(iter([(child, inner) for child in item["item"]]))
        else:
            found.append((item, scope))
    return found, scripts


def read(document: dict, environment: dict, room: int) -> Reading:
    if environment and not isinstance(environment.get("values"), list):
        raise ImportRefused("the environment file is not a Postman environment")
    filler = _Filler(_values(environment.get("values")))
    requests, scripts = _walk(document)
    reading = Reading(POSTMAN, iter(()), scripts=scripts)

    def entries() -> Iterator[Entry]:
        given = 0
        for item, scope in requests:
            if given >= room:
                reading.over += 1
                continue
            for entry in [Entry(refused=UNREADABLE)] if item is None else _entries_of(item, scope, filler):
                if given >= room:
                    reading.over += 1
                    continue
                given += 1
                yield entry
    reading.entries = entries()
    return reading
