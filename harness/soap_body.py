"""The values of a SOAP message as inputs, and the message with one of them replaced (validators.messages.soap, P25).

An input is the text of an element without children inside the soap:Body: a field of the operation. It has the element's own
name when no other field has it, else the path of names below the body ("/Order/Item/2/Name"). Of a list of equal
elements the first stands for all, as in a JSON body. Only the text of the one element is changed, with its special characters
escaped, so the rest of the message goes out byte for byte: prefixes, header, SOAPAction, order.

No inputs: the soap:Header (credentials, signatures, addresses), attributes, elements without text, and a message with a document
type, which is not read at all. `untested` names them.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from xml.parsers import expat
from xml.sax.saxutils import escape

_ENVELOPES = frozenset({"http://schemas.xmlsoap.org/soap/envelope/", "http://www.w3.org/2003/05/soap-envelope"})
_START = re.compile(rb"""<[^\s/>]+(?:\s+[^\s=]+\s*=\s*(?:"[^"]*"|'[^']*'))*\s*>""")
_NOT_XML = re.compile("[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")
_MAX_INPUTS = 200
_MAX_DEPTH = 32
_MAX_CHARS = 1_000_000


@dataclass
class _Element:
    name: str
    start: int
    plain: bool = True          # no attribute of its own
    children: dict[str, int] = field(default_factory=dict)
    path: tuple[str, ...] = ()
    text: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class _Value:
    path: tuple[str, ...]
    text: str
    start: int
    end: int


class _Unreadable(Exception):
    pass


def is_soap(body: str) -> bool:
    return "Envelope" in body[:4096] and body.lstrip("\ufeff \t\r\n").startswith("<") and any(ns in body for ns in _ENVELOPES)


class _Reader:
    def __init__(self, raw: bytes) -> None:
        self.raw, self.open, self.values, self.left = raw, [], [], set[str]()       # type: ignore[var-annotated]
        self.soap = ""
        self.first: tuple[str, str, int, int] | None = None      # the element of the operation: namespace, name, its start, its end tag
        self.parser = parser = expat.ParserCreate("utf-8", " ")
        parser.StartElementHandler, parser.EndElementHandler = self._start, self._end
        parser.CharacterDataHandler = self._text
        parser.StartDoctypeDeclHandler = self._doctype
        try:
            parser.Parse(raw, True)
        except (expat.ExpatError, ValueError) as error:
            raise _Unreadable from error

    @staticmethod
    def _doctype(*_: Any) -> None:
        raise _Unreadable

    def _start(self, name: str, attributes: dict[str, str]) -> None:
        space, _, local = name.rpartition(" ")
        if not self.open:
            if local != "Envelope" or space not in _ENVELOPES:
                raise _Unreadable
            self.soap = space
        if len(self.open) >= _MAX_DEPTH:
            raise _Unreadable
        path: tuple[str, ...] = ()
        if self.open:
            above = self.open[-1]
            above.children[local] = above.children.get(local, 0) + 1
            number = above.children[local]
            if self._inside():
                path = (*above.path, local) if number == 1 else (*above.path, local, str(number))
        if len(self.open) == 2 and self._inside() and self.first is None:
            self.first = space, local, self.parser.CurrentByteIndex, -1
        self.open.append(_Element(local, self.parser.CurrentByteIndex, path=path))
        if path and any(" " not in key for key in attributes):
            self.left.add("attributes of the SOAP body")

    def _inside(self) -> bool:
        return len(self.open) >= 2 and self.open[1].name == "Body"

    def _text(self, data: str) -> None:
        if self.open:
            self.open[-1].text.append(data)

    def _end(self, _name: str) -> None:
        element = self.open.pop()
        if self.first is not None and self.first[3] < 0 and element.start == self.first[2]:
            self.first = *self.first[:3], self.parser.CurrentByteIndex
        if element.children or not self.open:
            return
        text = "".join(element.text)
        if not element.path:
            if len(self.open) >= 2 and self.open[1].name == "Header" and text.strip():
                self.left.add("the values of the SOAP header")
            return
        opening = _START.match(self.raw, element.start)
        if len(element.path) > 1 and text and opening is not None:
            self.values.append(_Value(element.path, text, opening.end(), self.parser.CurrentByteIndex))


def _named(body: str) -> tuple[dict[str, _Value], list[str], bytes]:
    if len(body) > _MAX_CHARS:
        raise _Unreadable
    raw = body.encode("utf-8", "replace")
    reader = _Reader(raw)
    shapes: dict[tuple[str, ...], _Value] = {}
    for value in reader.values:
        shapes.setdefault(tuple(step for step in value.path if not step.isdigit()), value)
    kept = list(shapes.values())
    left = sorted(reader.left)
    if len(kept) > _MAX_INPUTS:
        kept, left = kept[:_MAX_INPUTS], [*left, f"{len(kept) - _MAX_INPUTS} values past the limit"]
    ends = [value.path[-1] for value in kept]
    return {value.path[-1] if ends.count(value.path[-1]) == 1 else "/" + "/".join(value.path): value for value in kept}, left, raw


def inputs(body: str) -> tuple[list[str], list[str]]:
    """(the names of the inputs, what the message holds beyond them)."""
    try:
        named, left, _ = _named(body)
    except _Unreadable:
        return [], ["the SOAP body (unreadable)"]
    return list(named), left


def value(body: str, name: str) -> str | None:
    try:
        found = _named(body)[0].get(name)
    except _Unreadable:
        return None
    return found.text if found else None


@dataclass(frozen=True)
class Operation:
    """The first element of the soap:Body: what a request asks for, or what an answer is."""
    space: str
    name: str
    values: tuple[tuple[tuple[str, ...], str], ...]     # (names below the operation, text) of each field that has a text

    @property
    def is_fault(self) -> bool:
        return self.name == "Fault" and self.space in _ENVELOPES


def operation(body: str) -> Operation | None:
    if len(body) > _MAX_CHARS or not is_soap(body):
        return None
    try:
        reader = _Reader(body.encode("utf-8", "replace"))
    except _Unreadable:
        return None
    if reader.first is None:
        return None
    return Operation(*reader.first[:2], tuple((tuple(s for s in v.path[1:] if not s.isdigit()), v.text) for v in reader.values if v.text.strip()))


def renamed(body: str, name: str) -> str | None:
    """`body` with its operation called `name`, in the same namespace and with the same fields."""
    raw = body.encode("utf-8", "replace")
    try:
        first = _Reader(raw).first
    except _Unreadable:
        return None
    if first is None:
        return None
    _, old, start, end = first
    tag = re.compile(rb"(</?(?:[^\s:/>]+:)?)" + re.escape(old.encode()) + rb"(?=[\s/>])")
    opening = tag.match(raw, start)
    if opening is None:
        return None
    closing = tag.match(raw, end)       # none for <operation/>
    tail = raw[opening.end():] if closing is None else raw[opening.end():end] + closing[1] + name.encode() + raw[closing.end():]
    return (raw[:start] + opening[1] + name.encode() + tail).decode("utf-8", "replace")


def mutate(body: str, name: str, new: Any) -> str | None:
    """`body` with the input `name` set to the text of `new`; None when there is no such input or XML cannot carry the text."""
    if isinstance(new, (dict, list)) or new is None or _NOT_XML.search(text := str(new)):
        return None
    try:
        named, _, raw = _named(body)
    except _Unreadable:
        return None
    if name not in named:
        return None
    at = named[name]
    changed = raw[:at.start] + escape(text, {"\r": "&#13;"}).encode() + raw[at.end:]
    return changed.decode("utf-8", "replace")


__all__ = ["Operation", "inputs", "is_soap", "mutate", "operation", "renamed", "value"]
