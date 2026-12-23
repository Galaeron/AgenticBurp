"""
Client request calls in JavaScript / TypeScript, read argument by argument.

js_endpoint_extractor's regexes need the path to be one quoted literal that starts
with "/". Most current client code does not look like that:

    fetch(`${API}/api/users/${id}`, {method: "DELETE"})
    fetch(API + "/api/orders", {method: "POST", body: JSON.stringify({sku, qty: n})})
    axios({method: "put", url: `/api/profile/${id}`, data: {email: e}})
    this.http.post<Order>(`${this.base}/orders/${o}`, body)

so the route was missed, or was found without its HTTP method (a write recorded as
a GET), and never with the names of the fields it sends. This module reads the first
argument as an expression (literals, templates, `+`), then the call's own options or
data object, and returns (method, path, query, body fields) for each call.

Pure text reading: no network and no script execution. Every call reads a bounded
window after its opening parenthesis, so a minified bundle costs linear time.
A value it cannot read (an identifier holding the whole URL) yields nothing: a call
is never completed with a guess.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache

# How far past the opening parenthesis one call's arguments are read.
_WINDOW = 1200
_MAX_FIELDS = 30
_MAX_CALLS = 5000
# Openings parsed per script. A large real bundle has a few thousand; the cap keeps a
# hostile body of nested openings (each reads a full window) to about two seconds.
_MAX_OPENINGS = 20000

_VERBS = {"get": "GET", "post": "POST", "put": "PUT", "patch": "PATCH",
          "delete": "DELETE", "del": "DELETE", "head": "HEAD"}
_METHOD_WORDS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})

# The function name, an optional TypeScript type argument (`get<User[]>(`), and the
# opening parenthesis. The receiver is read backwards from the match (_receiver).
_HEAD = re.compile(
    r"(?<![\w$])(fetch|axios|request|ajax|get|post|put|patch|delete|del|head)"
    r"(?:<[^()<>;]{0,120}(?:<[^()<>;]{0,80}>[^()<>;]{0,40})?>)?\s*\(\s*")
_RECEIVER = re.compile(r"([A-Za-z_$][\w$]*)\s*\.\s*$")
_CLIENT_RECEIVER = re.compile(
    r"(?i)^(?:\$?http|https|axios|api|client|\w*api|\w*client|\w*http|instance|superagent|\$)$")
# A path relative to the client's base URL: at least two plain segments, no host.
_RELATIVE = re.compile(r"^[A-Za-z0-9_~-]+(?:/[A-Za-z0-9_~.%{}-]+)+/?$")
_PATH_CHARS = re.compile(r"^/(?!/)[A-Za-z0-9_\-./~%{}:@]*$")
_IDENT = re.compile(r"[A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$][\w$]*)*")
_BASE_URL = re.compile(r"""\bbaseURL\s*:\s*['"`](/[A-Za-z0-9_\-./~%]+)['"`]""")
_METHOD_OPTION = re.compile(r"""(?<![\w$])["']?(?:method|type)["']?\s*:\s*([^,}\n]{0,80})""")
_QUOTED_WORD = re.compile(r"""['"`]([A-Za-z]{3,7})['"`]""")
_URL_OPTION = re.compile(r"""(?<![\w$])["']?url["']?\s*:\s*""")
_BODY_OPTION = re.compile(
    r"""(?<![\w$])["']?(?:body|data|json)["']?\s*:\s*(?:JSON\.stringify\s*\(\s*)?(?=\{)""")
_STRINGIFY = re.compile(r"JSON\.stringify\s*\(\s*(?=\{)")
_FIELD_NAME = re.compile(r"""^\s*(?:["']([A-Za-z_][\w\-.]{0,60})["']|([A-Za-z_$][\w$]{0,60}))\s*(:|$)""")

_VAR = object()   # an expression part whose value the script computes


@dataclass(frozen=True)
class ClientCall:
    method: str | None              # None: the call's method is not a literal
    path: str                       # starts with "/", computed parts as {id}
    query: str = ""                 # the literal query text, without "?"
    fields: tuple[str, ...] = ()    # top-level names of the body object it sends


def _string_end(text: str, pos: int) -> int:
    """Index just past the string literal opening at `pos`, or -1."""
    quote, i = text[pos], pos + 1
    while i < len(text):
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if quote == "`" and text.startswith("${", i):
            i = _balanced_end(text, i + 1)
            if i < 0:
                return -1
            continue
        if c == quote:
            return i + 1
        if c == "\n" and quote != "`":
            return -1
        i += 1
    return -1


def _balanced_end(text: str, pos: int) -> int:
    """Index just past the bracket pair opening at `pos` (string-aware), or -1."""
    depth, i = 0, pos
    while i < len(text):
        c = text[i]
        if c in "'\"`":
            i = _string_end(text, i)
            if i < 0:
                return -1
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return -1


def _template_parts(raw: str) -> list:
    parts: list = []
    i = start = 0
    while i < len(raw):
        if raw.startswith("${", i):
            end = _balanced_end(raw, i + 1)
            if end < 0:
                break
            if raw[start:i]:
                parts.append(raw[start:i])
            parts.append(_VAR)
            i = start = end
        else:
            i += 1
    if raw[start:]:
        parts.append(raw[start:])
    return parts


def _expression(text: str, pos: int) -> tuple[list, int]:
    """(parts, end) of a `+`-joined expression of literals, templates and names."""
    parts: list = []
    while pos < len(text):
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if pos >= len(text):
            return [], pos
        c = text[pos]
        if c in "'\"`":
            end = _string_end(text, pos)
            if end < 0:
                return [], pos
            raw = text[pos + 1:end - 1]
            parts += _template_parts(raw) if c == "`" else ([raw] if raw else [])
            pos = end
        elif c == "(":
            end = _balanced_end(text, pos)
            if end < 0:
                return [], pos
            parts.append(_VAR)
            pos = end
        else:
            m = _IDENT.match(text, pos)
            if not m:
                return [], pos
            pos = m.end()
            while pos < len(text) and text[pos] in "([":   # encodeURIComponent(x), ids[0]
                end = _balanced_end(text, pos)
                if end < 0:
                    return [], pos
                pos = end
            parts.append(_VAR)
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if pos < len(text) and text[pos] == "+":
            pos += 1
            continue
        return parts, pos
    return parts, pos


def _path_of(parts: list, relative_ok: bool) -> tuple[str, str] | None:
    """(path, query) an expression names, or None when it names no route."""
    i = 0
    while i < len(parts) and parts[i] is _VAR:   # a leading host / base variable
        i += 1
    if i == len(parts):
        return None
    first = parts[i]
    if not first.startswith("/"):
        if i or not relative_ok or not re.match(r"[A-Za-z0-9_~-]+/", first):
            return None
        parts = ["/" + first] + list(parts[1:])
        i = 0
    path, query = "", ""
    rest = parts[i:]
    for n, part in enumerate(rest):
        if part is _VAR:
            if path.endswith("/"):
                path += "{id}"
                continue
            if n == len(rest) - 1:
                break       # "/api/x" + e: a query string or suffix, not a segment
            return None
        head, sep, tail = part.partition("?")
        path += head
        if sep:
            query = tail
            break
    path = path.split("#", 1)[0]
    if path == "/" or not _PATH_CHARS.match(path):
        return None
    if relative_ok and not first.startswith("/") and not _RELATIVE.match(path[1:]):
        return None
    return path, query


def object_fields(text: str, pos: int) -> tuple[str, ...]:
    """The top-level property names of the object literal opening at `pos`.
    Spreads, computed keys and methods are skipped, nested objects are not entered."""
    end = _balanced_end(text, pos)
    # A body longer than the window still names the fields read so far.
    inner = text[pos + 1:end - 1] if end > 0 else text[pos + 1:]
    names: list[str] = []
    i = start = 0

    def take(segment: str) -> None:
        m = _FIELD_NAME.match(segment)
        if m and len(names) < _MAX_FIELDS:
            name = m.group(1) or m.group(2)
            if name not in names:
                names.append(name)
    while i < len(inner):
        c = inner[i]
        if c in "'\"`":
            nxt = _string_end(inner, i)
        elif c in "([{":
            nxt = _balanced_end(inner, i)
        else:
            if c == ",":
                take(inner[start:i])
                start = i + 1
            i += 1
            continue
        if nxt < 0:
            break
        i = nxt
    if end > 0:
        take(inner[start:])
    return tuple(names)


def _literal_methods(options: str) -> tuple[list[str], bool]:
    """(methods, named): the method words an options object gives (both sides of a
    ternary), and whether it has a method property at all."""
    m = _METHOD_OPTION.search(options)
    if not m:
        return [], False
    return [w.upper() for w in _QUOTED_WORD.findall(m.group(1))
            if w.upper() in _METHOD_WORDS], True


def _body_fields(options: str) -> tuple[str, ...]:
    m = _BODY_OPTION.search(options)
    return object_fields(options, m.end()) if m else ()


def _skip_comma(text: str, pos: int) -> int:
    m = re.compile(r"\s*,\s*").match(text, pos)
    return m.end() if m else -1


def _from_options(window: str, name: str) -> list[tuple[str | None, list, tuple[str, ...]]]:
    """fetch-like calls given one object: axios({...}), $.ajax({...}), request({...})."""
    end = _balanced_end(window, 0)
    options = window[:end] if end > 0 else window
    m = _URL_OPTION.search(options)
    if not m:
        return []
    parts, _ = _expression(options, m.end())
    methods, named = _literal_methods(options)
    if not methods:
        return [(_VERBS.get(name) or (None if named else "GET"), parts, _body_fields(options))]
    fields = _body_fields(options)
    return [(method, parts, fields) for method in methods]


def _parse_call(name: str, window: str) -> list[tuple[str | None, list, tuple[str, ...]]]:
    if window.startswith("{"):
        return _from_options(window, name)
    parts, end = _expression(window, 0)
    if not parts:
        return []
    verb = _VERBS.get(name)
    # request("PATCH", "/x"): the method is the first argument.
    if verb is None and len(parts) == 1 and parts[0] is not _VAR \
            and parts[0].upper() in _METHOD_WORDS:
        nxt = _skip_comma(window, end)
        if nxt < 0:
            return []
        method = parts[0].upper()
        parts, _ = _expression(window, nxt)
        return [(method, parts, ())]
    nxt = _skip_comma(window, end)
    if verb is not None:
        fields: tuple[str, ...] = ()
        if nxt >= 0 and verb in ("POST", "PUT", "PATCH"):
            wrapped = _STRINGIFY.match(window, nxt)
            at = wrapped.end() if wrapped else nxt
            if window.startswith("{", at):
                fields = object_fields(window, at)
        return [(verb, parts, fields)]
    if nxt < 0:
        return [("GET", parts, ())]
    if not window.startswith("{", nxt):
        return [(None, parts, ())]     # fetch(url, options): not readable here
    close = _balanced_end(window, nxt)
    options = window[nxt:close] if close > 0 else window[nxt:]
    methods, named = _literal_methods(options)
    fields = _body_fields(options)
    if not methods:
        return [(None if named or "..." in options else "GET", parts, fields)]
    return [(method, parts, fields) for method in methods]


@lru_cache(maxsize=8)
def client_calls(body: str) -> tuple[ClientCall, ...]:
    """Every request call in `body` whose route can be read, in source order.
    Cached: the endpoint and the call-shape passes both read the same script."""
    out: list[ClientCall] = []
    seen: set[ClientCall] = set()
    bases = sorted({m.group(1).rstrip("/") for m in _BASE_URL.finditer(body or "")})

    def add(call: ClientCall) -> None:
        if call not in seen:
            seen.add(call)
            out.append(call)
    for opening, m in enumerate(_HEAD.finditer(body or "")):
        if len(out) >= _MAX_CALLS or opening >= _MAX_OPENINGS:
            break
        name = m.group(1)
        before = body[max(0, m.start() - 48):m.start()]
        receiver = _RECEIVER.search(before)
        if receiver is None and name in _VERBS:
            continue        # a bare get("..") / del("..") is not a request call
        who = receiver.group(1) if receiver else ""
        if who in ("app", "router"):
            continue        # a server route definition, not a request
        is_client = name in ("axios", "ajax") or bool(_CLIENT_RECEIVER.match(who))
        for method, parts, fields in _parse_call(name, body[m.end():m.end() + _WINDOW]):
            found = _path_of(parts, relative_ok=is_client)
            if found is None:
                continue
            path, query = found
            add(ClientCall(method, path, query, fields))
            # axios.create({baseURL: "/api"}): the client prefixes its own calls. More
            # than two bases in one script cannot be told apart, so none is applied.
            if name != "fetch" and len(bases) <= 2:
                for base in bases:
                    if path != base and not path.startswith(base + "/"):
                        add(ClientCall(method, base + path, query, fields))
    return tuple(out)
