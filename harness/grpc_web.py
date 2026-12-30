"""gRPC-web in its text form (application/grpc-web-text), read without a schema (validators.messages.grpc_web, P25).

A body is base64, in one piece or several with an end each, of frames: a flag byte, four bytes of length, the content. A frame holds
a message, or with the flag 0x80 the trailers with grpc-status. A message is a row of fields; its bytes tell the number and the
wire type of each, and not whether a field of variable length is a text, bytes, packed numbers or a message. `kind_of` says what
can be told:

  MESSAGE    it reads as a whole message, and a tag or a length in it is a control character, which no plain text holds;
  EITHER     it reads as a message, but every byte of it could be a text ("00", some long numbers): nobody can tell;
  TEXT       UTF-8 without control characters (but tab and line breaks) that does not read as a message;
  BYTES      the rest, and an empty field.

An answer is given to the checks as text, a line for each field with its path of numbers, and the trailers after it. An error of
gRPC comes with HTTP status 200; the checks get the HTTP status that stands for it. An answer that cannot be read to its end,
trailers included, is left as it came. The binary form (application/grpc-web+proto) never reaches us as a text.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote

import httpx

from harness import message_settings

MESSAGE, EITHER, TEXT, BYTES = "message", "either", "text", "bytes"
VARINT, FIXED64, VARIABLE, FIXED32 = 0, 1, 2, 5
TRAILERS, COMPRESSED = 0x80, 0x01
MAX_CHARS = 1_000_000
MAX_DEPTH = 16
_CONTROL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_TYPE = re.compile(r"\s*application/grpc-web-text(\+[\w.-]+)?\s*(?:;|$)", re.I)
# The HTTP status of each gRPC status, as google.rpc.Code gives it; 1, a call that was cancelled, is 499 there.
_HTTP = {0: 200, 1: 499, 2: 500, 3: 400, 4: 504, 5: 404, 6: 409, 7: 403, 8: 429, 9: 400, 10: 409, 11: 400, 12: 501, 13: 500, 14: 503,
         15: 500, 16: 401}


class Unreadable(Exception):
    pass


@dataclass(frozen=True)
class Field:
    number: int
    wire: int
    start: int          # of the content in the message; for a field of variable length after its length
    end: int
    length_at: int      # where the length begins (VARIABLE), else `start`
    plain: bool         # tag and length hold no control character


def is_text_form(content_type: str) -> bool:
    """Whether a Content-Type names the text form with messages of protobuf."""
    found = _TYPE.match(content_type or "")
    return bool(found) and (found[1] or "+proto").lower() == "+proto"       # type: ignore[index]


def _header(headers: Any, name: str) -> str:
    return next((str(v) for k, v in (headers or {}).items() if k.lower() == name), "")


def frames(body: str) -> list[tuple[int, bytes]]:
    """(flag, content) of each frame; Unreadable when the body is not whole."""
    if len(body) > MAX_CHARS:
        raise Unreadable
    text = "".join(body.split())
    try:
        raw = b"".join(base64.b64decode(piece, validate=True) for piece in re.findall(r"=*[^=]+=*", text))
    except (binascii.Error, ValueError) as error:
        raise Unreadable from error
    found, at = [], 0
    while at < len(raw):
        end = at + 5 + int.from_bytes(raw[at + 1:at + 5], "big")
        if at + 5 > len(raw) or end > len(raw):
            raise Unreadable
        found.append((raw[at], raw[at + 5:end]))
        at = end
    return found


def packed(content: list[tuple[int, bytes]]) -> str:
    return base64.b64encode(b"".join(bytes([flag]) + len(data).to_bytes(4, "big") + data for flag, data in content)).decode()


def varint(value: int) -> bytes:
    out = bytearray()
    while value > 0x7F:
        out.append(value & 0x7F | 0x80)
        value >>= 7
    return bytes([*out, value])


def _varint(raw: bytes, at: int) -> tuple[int, int]:
    value = 0
    for shift in range(10):
        if at + shift >= len(raw):
            break
        byte = raw[at + shift]
        value |= (byte & 0x7F) << 7 * shift
        if byte < 0x80:
            return value, at + shift + 1
    raise Unreadable


def _plain(raw: bytes) -> bool:
    return all(byte > 0x1F and byte != 0x7F for byte in raw)


def fields(raw: bytes) -> list[Field]:
    """The fields of a message; Unreadable when `raw` is none. Groups, which nobody writes any more, are not read."""
    found, at = [], 0
    while at < len(raw):
        begin = at
        tag, at = _varint(raw, at)
        number, wire = tag >> 3, tag & 7
        length_at = at
        if not 0 < number < 1 << 29:
            raise Unreadable
        if wire == VARINT:
            _, end = _varint(raw, at)
        elif wire == VARIABLE:
            size, at = _varint(raw, at)
            end = at + size
        elif wire in (FIXED64, FIXED32):
            end = at + (8 if wire == FIXED64 else 4)
        else:
            raise Unreadable
        if end > len(raw):
            raise Unreadable
        found.append(Field(number, wire, at, end, length_at, _plain(raw[begin:at])))
        at = end
    return found


def _text(raw: bytes) -> str | None:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return None if _CONTROL.search(text) else text


def kind_of(raw: bytes) -> str:
    text = _text(raw)
    if not raw:
        return BYTES
    try:
        inside = fields(raw)
    except Unreadable:
        return BYTES if text is None else TEXT
    if text is None or not all(field.plain for field in inside):
        return MESSAGE
    return EITHER


def lines(raw: bytes, path: str = "", depth: int = 0) -> Iterator[str]:
    """A message as text, a line for each field."""
    for field in fields(raw):
        here, content = f"{path}field_{field.number}", raw[field.start:field.end]
        if field.wire == VARINT:
            yield f"{here}: {_varint(content, 0)[0]}"
        elif field.wire != VARIABLE:
            yield f"{here}: 0x{content[::-1].hex()}"
        elif (kind := kind_of(content)) == MESSAGE and depth < MAX_DEPTH:
            yield from lines(content, here + "/", depth + 1)
        elif kind in (TEXT, EITHER):
            yield f"{here}: {content.decode()}"
        else:
            yield f"{here}: {len(content)} bytes {content[:64].hex()}".rstrip()


def _leaves(raw: bytes, path: str = "", depth: int = 0) -> Iterator[tuple[str, str]]:
    for field in fields(raw):
        if field.wire != VARIABLE:
            continue
        here, content = f"{path}field_{field.number}", raw[field.start:field.end]
        if kind_of(content) == MESSAGE and depth < MAX_DEPTH:
            yield from _leaves(content, here + "/", depth + 1)
        else:
            yield here, content.decode("utf-8", "replace")


def for_policy(headers: Any, body: Any) -> Any:
    """What the rules of the sender read of a request body: the texts inside a message in the text form, as JSON, with the whole
    message once more for what a field alone does not show. Any other body as it is."""
    if not isinstance(body, str) or not message_settings.current().grpc_web or not is_text_form(_header(headers, "content-type")):
        return body
    seen: list[Any] = [body]
    try:
        for _, content in frames(body):
            seen.append(content.decode("utf-8", "replace"))
            seen += ({name: text} for name, text in _leaves(content))
    except Unreadable:
        pass
    return json.dumps(seen, ensure_ascii=False)


def _answer(body: str, headers: Any) -> tuple[int, str]:
    """(the HTTP status that stands for the gRPC status, the answer as text)."""
    out: list[str] = []
    trailers = [f"{name}: {value}" for name in ("grpc-status", "grpc-message") if (value := _header(headers, name))]
    for flag, content in frames(body):
        if flag & COMPRESSED:
            raise Unreadable
        if flag & TRAILERS:
            trailers += content.decode("utf-8", "replace").splitlines()
        else:
            out += lines(content)
    said = {name.strip().lower(): value.strip() for name, _, value in (line.partition(":") for line in trailers if line.strip())}
    if not said.get("grpc-status", "").isdecimal():
        raise Unreadable
    return _HTTP.get(int(said["grpc-status"]), 500), "\n".join([*out, *(f"{k}: {unquote(v)}" for k, v in said.items())]) + "\n"


def readable(response: httpx.Response) -> httpx.Response:
    """`response` with its messages as text when it is an answer in the text form and the switch is on; else as it is."""
    if not message_settings.current().grpc_web or response.status_code != 200 or not is_text_form(response.headers.get("content-type", "")):
        return response
    try:
        status, text = _answer(response.text, response.headers)
    except Unreadable:
        return response
    kept = [(k, v) for k, v in response.headers.multi_items()
            if k.lower() not in ("content-type", "content-encoding", "content-length", "transfer-encoding")]
    return httpx.Response(status, headers=[*kept, ("content-type", "text/plain; charset=utf-8")], content=text.encode(), request=response.request,
                          extensions=response.extensions)


def as_read(exchange: Any) -> Any:
    """A captured exchange as `readable` gives the answers of the run, so that a check compares like with like."""
    headers = getattr(exchange, "response_headers", None)
    if (not message_settings.current().grpc_web or not is_text_form(_header(headers, "content-type"))
            or getattr(exchange, "response_status", None) != 200):
        return exchange
    try:
        status, text = _answer(exchange.response_body or "", headers)
    except Unreadable:
        return exchange
    kept = {k: v for k, v in (headers or {}).items() if k.lower() not in ("content-type", "content-length")}
    return exchange.model_copy(update={"response_status": status, "response_body": text,
                                       "response_headers": {**kept, "Content-Type": "text/plain; charset=utf-8"}})


__all__ = ["BYTES", "COMPRESSED", "EITHER", "Field", "MAX_DEPTH", "MESSAGE", "TEXT", "TRAILERS", "Unreadable", "VARIABLE", "as_read",
           "fields", "for_policy", "frames", "is_text_form", "kind_of", "lines", "packed", "readable", "varint"]
