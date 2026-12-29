"""Objects a check makes itself with a captured create request, each with a marker, and takes away again."""
from __future__ import annotations

import json
import re
import secrets
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode, urljoin, urlsplit

from harness.models import HttpExchange
from harness.run_context_requests import TypedRequest
from harness.run_context_scope import ScopePolicy
from .oauth_walk import Note
from .owned_login import _fields
from .probe_inputs import captured
from .probe_leg import Sender, Stopped
from .run_visitor import plain_headers
from .write_integrity_support import _created_id, _item_url

_FREE_TEXT = ("title", "name", "note", "text", "content", "description", "subject", "message", "comment", "label", "body")
_NO_OBJECT = re.compile(r"log[-_]?(?:in|out)|sign[-_]?(?:in|up|out)|regist|password|reset|token|session|pay|transfer|checkout", re.I)


@dataclass
class Made:
    id: str
    url: str
    marker: str
    session_ref: str | None
    out: Any


def _path(url: str) -> str:
    return urlsplit(url).path.rstrip("/")


class Maker:
    """The captured create request of an application, sent as this or that identity of the run."""

    def __init__(self, sender: Sender, create: HttpExchange):
        self.sender, self.create = sender, create
        self.fields, self.kind = fields_of(create)
        self.key = next((k for f in _FREE_TEXT for k, v in self.fields.items() if k.lower() == f and isinstance(v, str)), "")
        self.left: list[str] = []
        self.last: Any = None           # the answer to the newest create request

    def delete_shape(self) -> HttpExchange | None:
        return next((c for c in captured(self.sender.run) if (c.method or "").upper() == "DELETE"
                     and _path(c.url).rpartition("/")[0] == _path(self.create.url)
                     and ScopePolicy.origin_of(c.url) == ScopePolicy.origin_of(self.create.url)), None)

    async def make(self, session_ref: str | None, changed: dict | None = None) -> Made | None:
        """A new object, or None when the answer names none."""
        marker = f"probe-{secrets.token_hex(6)}"
        fields = {k: v for k, v in {**self.fields, self.key: marker, **(changed or {})}.items() if v is not None}
        body = json.dumps(fields) if self.kind == "json" else urlencode(fields)
        out = await self.sender.request(TypedRequest("POST", self.create.url, headers=plain_headers(self.create), body=body), session_ref)
        self.last = out
        if not 200 <= out.status < 400:
            return None
        oid = _created_id(out)
        if not oid:
            return None
        place = next((v for k, v in (out.headers or {}).items() if k.lower() == "location"), "")
        url = urljoin(self.create.url, place) if place and _path(place).endswith("/" + oid) else _item_url(self.create.url, oid)
        return Made(oid, url.split("?")[0], marker, session_ref, out)

    async def read(self, url: str, session_ref: str | None, *, private: bool = False) -> Any:
        return await self.sender.request(TypedRequest("GET", url, answer_note=Note() if private else None), session_ref, counted=False)

    async def remove(self, made: Made) -> None:
        """Delete one object the way the application was seen to; else it is named as left in place."""
        shape = self.delete_shape()
        try:
            if shape is not None:
                await self.sender.request(TypedRequest("DELETE", made.url, headers=plain_headers(shape), restore_ref=made.id),
                                          made.session_ref)
                gone = await self.read(made.url, made.session_ref)
                if gone.status in (404, 410) or made.marker not in (gone.body or ""):
                    return
        except Stopped:
            pass
        self.left.append(urlsplit(made.url).path)

    def left_text(self) -> str:
        return f" LEFT IN PLACE: {', '.join(self.left)}." if self.left else " Every object it made was removed again."


def fields_of(create: HttpExchange) -> tuple[dict, str]:
    kind = next((v for k, v in (create.request_headers or {}).items() if k.lower() == "content-type"), "")
    return _fields(create.request_body, kind)


def makes_objects(exchange: HttpExchange) -> bool:
    """Whether a capture is a create request with a text of its own that answered with the new id."""
    if (exchange.method or "").upper() != "POST" or _NO_OBJECT.search(urlsplit(exchange.url).path):
        return False
    status = exchange.response_status
    if status is None or not 200 <= status < 400:
        return False
    from types import SimpleNamespace
    fields, _ = fields_of(exchange)
    return any(k.lower() in _FREE_TEXT and isinstance(v, str) for k, v in fields.items()) and bool(
        _created_id(SimpleNamespace(body=exchange.response_body, headers=exchange.response_headers)))


__all__ = ["Made", "Maker", "fields_of", "makes_objects"]
