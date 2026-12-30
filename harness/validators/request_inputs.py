"""The inputs a request body carries, and a copy of the body with one of them replaced.

An input is named by its key when the body is flat (a form field, a multipart text field, a
top-level JSON key) and by its JSON pointer when it is nested ("/filter/name", "/items/0/id"),
which is also how a GraphQL variable is named ("/variables/id"). What a body holds beyond that
is listed by `untested_inputs`, so a check can say what it left out instead of calling it clean:
GraphQL arguments written into the document, a body that is neither JSON nor a form, and
whatever lies past the limits below. The content of an uploaded file is no parameter: the upload
checks own it. With validators.messages.soap the values of a SOAP message are inputs too (soap_body),
with validators.messages.grpc_web the texts of a gRPC-web message (grpc_web_body).
"""
from __future__ import annotations

import json
import re
from collections.abc import Iterator
from typing import Any
from urllib.parse import parse_qsl

from harness import message_settings, socket_messages
from harness.models import HttpExchange
from . import grpc_web_body, soap_body
from .sqlmap_params import _content_type_of, _looks_like_json, _mutate_form_param

_MAX_DEPTH = 8
_MAX_INPUTS = 200
_GRAPHQL = re.compile(r"\s*(?:#[^\n]*\n\s*)*(?:\{|(?:query|mutation|subscription|fragment)\b)")
# An argument with a literal value: `id: 7`, `name: "x"`, `ids: [1, 2]`; not `$id: ID` or `a: $id`.
_INLINE_ARGUMENT = re.compile(r'(?<![$\w])[_A-Za-z]\w*\s*:\s*(?:\[\s*)?(?:"|-?\d)')
_NAME = re.compile(r'\bname="((?:[^"\\]|\\.)*)"|\bname=([^;\s"]+)', re.I)
_MISSING = object()


def leaf_name(param: str) -> str:
    """The key an input is known by: the last named step of a pointer, else the name itself."""
    if not is_pointer(param):
        return param
    return next((step for step in reversed(_steps(param)) if not step.isdigit()), param)


def is_pointer(param: str) -> bool:
    return param.startswith("/") and param.count("/") > 1


def _steps(pointer: str) -> list[str]:
    return [s.replace("~1", "/").replace("~0", "~") for s in pointer.split("/")[1:]]


def _scalar(value: Any) -> bool:
    return isinstance(value, (str, int, float)) and not isinstance(value, bool)


def _document(exchange: HttpExchange) -> Any:
    """The parsed JSON body, or None when the body is not a JSON object or list."""
    body = exchange.request_body or ""
    if not body or not _looks_like_json(body, _content_type_of(exchange)):
        return None
    try:
        doc = json.loads(body)
    except (TypeError, ValueError, RecursionError):
        return None
    return doc if isinstance(doc, (dict, list)) else None


def _is_graphql(doc: Any) -> bool:
    return isinstance(doc, dict) and isinstance(doc.get("query"), str) and bool(_GRAPHQL.match(doc["query"]))


def _walk(value: Any, pointer: str = "", depth: int = 0) -> Iterator[tuple[str, Any]]:
    """(pointer, value) of every scalar, breadth of a level first; a value past the depth
    limit is given as (pointer, _MISSING)."""
    items = value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, list) else ()
    nested = []
    for key, inner in items:
        here = f"{pointer}/{str(key).replace('~', '~0').replace('/', '~1')}"
        if isinstance(inner, (dict, list)):
            nested.append((here, inner))
        elif _scalar(inner):
            yield here, inner
    for here, inner in nested:
        if depth + 1 >= _MAX_DEPTH:
            yield here, _MISSING
        else:
            yield from _walk(inner, here, depth + 1)


def _json_inputs(doc: Any) -> tuple[list[str], list[str]]:
    names: list[str] = []
    left: list[str] = []
    shapes: set[str] = set()
    documents = [d for d in (doc if isinstance(doc, list) else [doc]) if _is_graphql(d)]
    for item in documents:
        if _INLINE_ARGUMENT.search(item["query"]):
            left.append("arguments written into the GraphQL document")
            break
    for pointer, value in _walk(doc):
        steps = _steps(pointer)
        if documents:
            within = steps[1:] if isinstance(doc, list) else steps
            if within[:1] != ["variables"]:
                continue
        # The entries of a list are one input each time: the first of a shape stands for all.
        shape = "/".join("#" if s.isdigit() else s for s in steps)
        if value is _MISSING or len(names) >= _MAX_INPUTS:
            left.append(f"{pointer} (past the limit)")
        elif shape not in shapes:
            shapes.add(shape)
            names.append(steps[0] if len(steps) == 1 and isinstance(doc, dict) else pointer)
    return names, left


class _Multipart:
    """A multipart/form-data body cut at its boundary; joined again it is the same text."""

    def __init__(self, body: str, boundary: str):
        self.mark = f"--{boundary}"
        self.pieces = body.split(self.mark)

    @classmethod
    def of(cls, exchange: HttpExchange) -> _Multipart | None:
        kind = _content_type_of(exchange)
        if "multipart/" not in kind.lower():
            return None
        found = re.search(r'boundary="?([^";,\s]+)', kind, re.I)
        return cls(exchange.request_body or "", found.group(1) if found else "\0")

    def fields(self) -> list[tuple[str, int, str, str, str]]:
        """(name, piece number, head with its blank line, text, line end) of each text field."""
        out = []
        for number, piece in enumerate(self.pieces[1:-1], 1):
            head, gap, text = piece.partition("\r\n\r\n")
            end = "\r\n"
            if not gap:
                head, gap, text = piece.partition("\n\n")
                end = "\n"
            name = _NAME.search(re.sub(r"\bfilename\*?=", "file=", head, flags=re.I))
            if gap and name and not re.search(r"\bfilename\*?=", head, re.I) and text.endswith(end):
                out.append((name.group(1) or name.group(2) or "", number, head + gap,
                            text[:len(text) - len(end)], end))
        return out


def _soap(exchange: HttpExchange) -> str:
    """The body when it is a SOAP message whose values are inputs, else ""."""
    body = exchange.request_body or ""
    return body if message_settings.current().soap and soap_body.is_soap(body) else ""


def _grpc(exchange: HttpExchange) -> str:
    """The body when it is a gRPC-web message in its text form whose texts are inputs, else ""."""
    body = exchange.request_body or ""
    return body if message_settings.current().grpc_web and grpc_web_body.is_message(body, _content_type_of(exchange)) else ""


def _not_a_form(exchange: HttpExchange) -> str:
    """What a body is that is neither JSON nor a form, or ""."""
    body, kind = (exchange.request_body or "").lstrip(), _content_type_of(exchange).lower()
    if "x-www-form-urlencoded" in kind:
        return ""
    if "xml" in kind or body.startswith("<"):
        return "the values of the XML body"
    if re.search(r"octet-stream|protobuf|grpc|msgpack|image/|audio/|video/|zip|pdf", kind):
        return f"the {kind.split(';')[0]} body"
    return ""


def _body_inputs(exchange: HttpExchange) -> tuple[list[str], list[str]]:
    body = exchange.request_body or ""
    if not body.strip():
        return [], []
    parts = _Multipart.of(exchange)
    if parts is not None:
        fields = [f[0] for f in parts.fields()]
        return list(dict.fromkeys(fields)), [] if len(parts.pieces) > 2 else ["the multipart body (unreadable)"]
    if _looks_like_json(body, _content_type_of(exchange)):
        doc = _document(exchange)
        return _json_inputs(doc) if doc is not None else ([], ["the JSON body (unreadable)"])
    if _soap(exchange):
        return soap_body.inputs(body)
    if _grpc(exchange):
        return grpc_web_body.inputs(body)
    if other := _not_a_form(exchange):
        return [], [other]
    return [k for k, _ in parse_qsl(body, keep_blank_values=True)], []


def body_inputs(exchange: HttpExchange) -> list[str]:
    """The names of the body's inputs, flat ones first, in the order of the body; a socket message's own name comes last,
    for with another name it is another message, and a write has few tries."""
    names = _body_inputs(exchange)[0]
    return sorted(names, key=socket_messages.NAMES.__contains__) if socket_messages.is_message(exchange.url) else names


def untested_inputs(exchange: HttpExchange) -> list[str]:
    """What the body of a write holds that no check can inject into."""
    method = (exchange.method or "GET").upper()
    return [] if method in ("GET", "HEAD") else _body_inputs(exchange)[1]


def body_value(exchange: HttpExchange, param: str) -> Any:
    """The captured scalar of a body input in its own type; None when there is none."""
    parts = _Multipart.of(exchange)
    if parts is not None:
        return next((text for name, _n, _h, text, _e in parts.fields() if name == param), None)
    if _looks_like_json(exchange.request_body or "", _content_type_of(exchange)):
        value = _document(exchange)
        for step in ([param] if isinstance(value, dict) and param in value else _steps(param)):
            value = _child(value, step)
        return value if _scalar(value) else None
    if message := _soap(exchange):
        return soap_body.value(message, param)
    if message := _grpc(exchange):
        return grpc_web_body.value(message, param)
    return next((v for k, v in parse_qsl(exchange.request_body or "", keep_blank_values=True) if k == param), None)


def _child(value: Any, step: str) -> Any:
    if isinstance(value, dict):
        return value.get(step, _MISSING)
    if isinstance(value, list) and step.isdigit() and int(step) < len(value):
        return value[int(step)]
    return _MISSING


def mutate_body(exchange: HttpExchange, param: str, value: Any) -> str | None:
    """The body with input `param` set to `value` (any JSON value in a JSON body, else its
    text); None when the body has no such input."""
    body = exchange.request_body or ""
    parts = _Multipart.of(exchange)
    if parts is not None:
        for name, number, head, _text, end in parts.fields():
            if name == param:
                parts.pieces[number] = f"{head}{value}{end}"
                return parts.mark.join(parts.pieces)
        return None
    if _soap(exchange):
        return soap_body.mutate(body, param, value)
    if _grpc(exchange):
        return grpc_web_body.mutate(body, param, value)
    if not _looks_like_json(body, _content_type_of(exchange)):
        return None if _not_a_form(exchange) else _mutate_form_param(body, param, value)
    doc = _document(exchange)
    steps = [param] if isinstance(doc, dict) and param in doc else _steps(param)
    holder = doc
    for step in steps[:-1]:
        holder = _child(holder, step)
    if not steps or _child(holder, steps[-1]) is _MISSING:
        return None
    if isinstance(holder, list):
        holder[int(steps[-1])] = value
    else:
        holder[steps[-1]] = value
    return json.dumps(doc)
