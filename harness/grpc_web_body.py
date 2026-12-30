"""The texts of a gRPC-web message as inputs, and the message with one of them replaced (validators.messages.grpc_web, P25).

Without a schema a field has no name, only its number: "field_1", and "/field_3/field_2" inside another message. Of equal fields
the first stands for all, as in a JSON body. Only a field that is certainly a text is an input (harness/grpc_web.py says when; a
field of bytes that holds nothing but text looks the same). Its content is replaced, and the lengths of the field, of the
messages around it and of the frame are written again; every other byte of the message stays. `untested` names the rest.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from harness.grpc_web import (
    BYTES, COMPRESSED, EITHER, MAX_DEPTH, MESSAGE, TEXT, TRAILERS, VARIABLE, Field, Unreadable, fields, frames, is_text_form, kind_of, packed,
    varint,
)

_MAX_INPUTS = 200
_LEFT = {BYTES: "the bytes and empty fields of the gRPC message", EITHER: "fields of the gRPC message that may be a text or a message"}


@dataclass
class _Read:
    message: bytes
    named: dict[str, tuple[Field, ...]] = field(default_factory=dict)   # the way in from the outer message, each within the one before
    left: set[str] = field(default_factory=set)

    def walk(self, raw: bytes, path: tuple[str, ...] = (), above: tuple[Field, ...] = ()) -> None:
        inner = []
        for one in fields(raw):
            here = (*path, f"field_{one.number}")
            if one.wire != VARIABLE:
                self.left.add("the numbers of the gRPC message")
                continue
            kind = kind_of(content := raw[one.start:one.end])
            if kind == MESSAGE and len(here) < MAX_DEPTH:
                inner.append((content, here, (*above, one)))
            elif kind != TEXT:
                self.left.add(_LEFT.get(kind, "messages past the depth limit"))
            elif (name := here[0] if len(here) == 1 else "/" + "/".join(here)) not in self.named:
                if len(self.named) < _MAX_INPUTS:
                    self.named[name] = (*above, one)
                else:
                    self.left.add("values past the limit")
        for part in inner:
            self.walk(*part)


def _read(body: str) -> _Read:
    content = frames(body)
    if len(content) != 1 or content[0][0] & (TRAILERS | COMPRESSED):
        raise Unreadable
    read = _Read(content[0][1])
    read.walk(read.message)
    return read


def is_message(body: str, content_type: str) -> bool:
    return bool(body) and is_text_form(content_type)


def inputs(body: str) -> tuple[list[str], list[str]]:
    """(the names of the inputs, what the message holds beyond them)."""
    try:
        read = _read(body)
    except Unreadable:
        return [], ["the gRPC-web body (unreadable)"]
    return list(read.named), sorted(read.left)


def _way(body: str, name: str) -> tuple[bytes, tuple[Field, ...]] | None:
    try:
        read = _read(body)
    except Unreadable:
        return None
    return (read.message, read.named[name]) if name in read.named else None


def value(body: str, name: str) -> str | None:
    if (found := _way(body, name)) is None:
        return None
    raw, way = found
    for step in way:
        raw = raw[step.start:step.end]
    return raw.decode()


def mutate(body: str, name: str, new: Any) -> str | None:
    """`body` with the input `name` set to the text of `new`; None when there is no such input or UTF-8 cannot carry the text."""
    if isinstance(new, (dict, list)) or new is None or (found := _way(body, name)) is None:
        return None
    try:
        text = str(new).encode()
    except UnicodeEncodeError:
        return None
    raw, way = found
    return packed([(0, _replaced(raw, way, text))])


def _replaced(raw: bytes, way: tuple[Field, ...], text: bytes) -> bytes:
    step, *rest = way
    content = _replaced(raw[step.start:step.end], tuple(rest), text) if rest else text
    return raw[:step.length_at] + varint(len(content)) + content + raw[step.end:]


__all__ = ["inputs", "is_message", "mutate", "value"]
