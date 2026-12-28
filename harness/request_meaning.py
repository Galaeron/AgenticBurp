"""What a request asks a server to do, whatever its spelling.

Two questions, answered the same way for the unsafe agent's admission step and for
the egress proxy its shell commands go through:

- the methods a request asks for (`asked_methods`): the one on its request line and
  any a method override names (X-HTTP-Method-Override and its variants, `_method` in
  the query or in a form, JSON or multipart body). A GET that asks for DELETE is a
  DELETE;
- the path a server reads (`plain_path`): decoded, without path parameters, dot
  segments and doubled slashes resolved. X-Original-URL and its kin (REWRITE_HEADERS) name a path
  too (`asked_paths`).

`Rows` are an operator's path rules as plain data; `strictest` applies them.

Standard library only: this file is copied into the proxy container.
"""
from __future__ import annotations

import json
import posixpath
import unicodedata
from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import unquote, unquote_plus, urlsplit

READS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})
ALLOW, CONFIRM, DENY = "allow", "confirm", "deny"
STRICTNESS = {ALLOW: 0, CONFIRM: 1, DENY: 2}

_OVERRIDE_HEADERS = frozenset({
    "x-http-method-override", "x-http-method", "x-method-override", "x-method",
    "http-method-override", "x-original-method", "x-override-method", "x-http-override-method"})
_OVERRIDE_FIELDS = frozenset({"_method", "_httpmethod", "_http_method", "method_override",
                              "_method_override"})
# Headers that name the path a server answers for. Java's EngagementLimits holds the same.
REWRITE_HEADERS = frozenset({
    "x-original-url", "x-original-uri", "x-rewrite-url", "x-override-url", "x-forwarded-uri",
    "x-forwarded-path", "x-http-destinationurl"})
_DECODE_ROUNDS = 5


def header_pairs(headers: Any) -> list[tuple[str, str]]:
    """(name, value) pairs of a mapping or a list of pairs, a repeated name kept."""
    rows = headers.items() if isinstance(headers, Mapping) else headers or ()
    return [(str(k), str(v)) for k, v in rows]


def _header_name(name: str) -> str:
    return name.strip().lower().replace("_", "-")


def _is_override_field(name: str) -> bool:
    # Some servers turn dots, spaces and dashes of a parameter name into underscores.
    low = name.strip("\t\r\n\x00").lower()
    return (_header_name(low) in _OVERRIDE_HEADERS
            or low.replace(".", "_").replace(" ", "_").replace("-", "_") in _OVERRIDE_FIELDS)


def _pairs(text: str) -> Iterable[tuple[str, str]]:
    for part in text.replace(";", "&").split("&"):
        name, sep, value = part.partition("=")
        if sep:
            yield unquote_plus(name), unquote_plus(value)


def _json_fields(text: str) -> list[tuple[str, Any]]:
    found: list[tuple[str, Any]] = []

    def keep(pairs: list[tuple[str, Any]]) -> None:
        found.extend(pairs)
    try:
        json.loads(text, object_pairs_hook=keep)
    except (ValueError, RecursionError):
        pass
    return found


def _multipart_fields(text: str) -> Iterable[tuple[str, str]]:
    for part in text.replace("\r\n", "\n").split("\n--"):
        head, sep, value = part.partition("\n\n")
        if not sep:
            continue
        for bit in head[:4000].replace("\n", ";").split(";"):
            name, eq, said = bit.partition("=")
            if eq and name.strip().lower() == "name":
                yield said.strip().strip('"\''), value.split("\n", 1)[0]


def _body_fields(body: Any) -> list[tuple[str, Any]]:
    text = body.decode("utf-8", "replace") if isinstance(body, (bytes, bytearray)) else str(body or "")
    if "method" not in text.lower() and "%" not in text and "\\u" not in text:
        return []
    fields: list[tuple[str, Any]] = list(_pairs(text))
    if text.lstrip()[:1] in ("{", "["):
        fields += _json_fields(text)
    if "name=" in text.lower():
        fields += _multipart_fields(text)
    return fields


def asked_methods(method: str, url: str, headers: Any = None, body: Any = None) -> tuple[str, ...]:
    """The request line's method first, then every other method the request names."""
    found = [(method or "GET").strip().upper()]
    named = [v for k, v in header_pairs(headers) if _header_name(k) in _OVERRIDE_HEADERS]
    query = url.partition("?")[2].partition("#")[0]
    named += [v for k, v in [*_pairs(query), *_body_fields(body)]
              if isinstance(k, str) and isinstance(v, str) and _is_override_field(k)]
    for value in named:
        for word in value.replace(",", " ").split():
            found.append(word.upper()[:20])
    return tuple(dict.fromkeys(found))


def writes(methods: Iterable[str]) -> bool:
    return any(m not in READS for m in methods)


def meant_method(methods: tuple[str, ...]) -> str:
    """The method to name to a person: an override that writes, else the request's own
    method, else an override that only reads."""
    asked = [m for m in methods[1:] if m not in READS]
    return asked[0] if asked else methods[0]


def plain_path(path: str) -> str:
    """`path` as a server reads it: decoded until nothing changes, backslashes as
    slashes, `;` parameters dropped, dot segments and doubled slashes resolved."""
    text = (path or "").split("?", 1)[0].split("#", 1)[0]
    for _ in range(_DECODE_ROUNDS):
        decoded = unquote(text)
        if decoded == text:
            break
        text = decoded
    text = "".join(c for c in text.replace("\\", "/") if c >= " " and c != "\x7f")
    text = "/".join(segment.split(";", 1)[0] for segment in text.split("/"))
    return posixpath.normpath("/" + text.lstrip("/"))


def asked_paths(url: str, headers: Any = None) -> tuple[str, ...]:
    """The URL's path, then any path a rewrite header names."""
    paths = [urlsplit(url).path or "/"]
    paths += [urlsplit(v.strip()).path or "/" for k, v in header_pairs(headers)
              if _header_name(k) in REWRITE_HEADERS and v.strip()]
    return tuple(dict.fromkeys(paths))


def rewrite_targets(headers: Any = None) -> list[str]:
    """The request targets ("/path?query") that rewrite headers name, as they are written."""
    named = [v.strip() for k, v in header_pairs(headers) if _header_name(k) in REWRITE_HEADERS]
    return ["/" + (v.partition("://")[2].partition("/")[2]
                   if v.lower().startswith(("http://", "https://")) else v)
            for v in named if v]


def _loose(path: str) -> str:
    return unicodedata.normalize("NFKC", path).casefold()


def prefix_covers(prefix: str, path: str, *, allows: bool) -> bool:
    """Whether a path rule's prefix covers `path`. A rule that asks or denies covers
    every spelling that may reach the path, whatever its case; a rule that allows must
    cover it both as written and as read."""
    if not prefix:
        return True
    plain = plain_path(path)
    if allows:
        return path.startswith(prefix) and (plain + "/").startswith(prefix)
    wanted = {_loose(prefix), _loose(plain_path(prefix) + ("/" if prefix.endswith("/") else ""))}
    return any(_loose(p).startswith(w) for w in wanted for p in (path, plain, plain + "/"))


def strictest(rows: Iterable[Mapping[str, str]], methods: Iterable[str],
              paths: Iterable[str]) -> str:
    """The decision of path rules ({"method", "path_prefix", "decision"}, the first match
    counts) on a request that asks for `methods` on `paths`: the strictest one, "" when
    no rule matches."""
    rows, paths, best = list(rows), list(paths), ""
    for method in methods:
        for path in paths:
            for row in rows:
                if row["method"] in ("*", method) and prefix_covers(
                        row["path_prefix"], path, allows=row["decision"] == ALLOW):
                    if not best or STRICTNESS[row["decision"]] > STRICTNESS[best]:
                        best = row["decision"]
                    break
    return best
