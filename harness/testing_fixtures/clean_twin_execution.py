"""Clean-twin pages for the execution proof: engines and object readers that run a function of
theirs when asked, and pages that look like them (execution_engines.py; nothing real runs)."""
from __future__ import annotations

import base64
import functools
import html
import re
import socket
from collections.abc import Callable
from urllib.parse import unquote

from .clean_twin_core import Capture, Reply, Request, Twin, page
from .execution_engines import decoded, fetch, look_up, object_host, read_object, render

ZONE = "oob.test"
_G = "execution"
# A serialized java.lang.Integer: any object will do as the captured value.
CAPTURED = base64.b64encode(b"\xac\xed\x00\x05sr\x00\x11java.lang.Integer" + b"\x12" * 31).decode()


@functools.lru_cache(maxsize=1)
def dns_port() -> int:
    """A free UDP port of 127.0.0.1, the same for the pages and for the run's listener."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _lookup(name: str) -> None:
    look_up(name, dns_port())


def _hello(text: str) -> Reply:
    return Reply(f"<html><body><p>Hello {html.escape(text)}</p></body></html>")


@page("card", legs="ssti", proves="ssti", group=_G, captures=Capture("/card?who=ann"),
      looks="echoes the name as text; the flawed form is a template that can load an address")
def card(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    who = req.query.get("who", "")
    return _hello(render("erb", who) if vulnerable else who)


@page("link-card", legs="ssti", proves="", group=_G, captures=Capture("/link-card?who=ann"),
      looks="echoes the text and opens every quoted address in it for a preview")
def link_card(twin: Twin, req: Request, vulnerable: bool) -> Reply:
    who = req.query.get("who", "")
    for url in re.findall(r"'(http://127\.0\.0\.1:\d+/\w+)'", who):
        fetch(url)
    return _hello(who)


_COOKIE = Capture("/saved-state", headers=(("Cookie", f"state={CAPTURED}"),))


def _state(name: str, read: Callable[[str], int], looks: str) -> None:
    def handler(twin: Twin, req: Request, vulnerable: bool) -> Reply:
        value = unquote(req.cookies.get("state", ""))
        if vulnerable:
            read_object(value, _lookup)
            return Reply({"items": 0})
        status = read(value)
        return Reply({"items": 0} if status == 200 else {"error": "no state"}, status)
    page(name, legs="deserialization_oob", proves="deserialization" if name == "saved-state" else "", group=_G,
         captures=Capture(f"/{name}", headers=_COOKIE.headers), looks=looks)(handler)


def _opens_names(value: str) -> int:
    found = object_host(decoded(value))
    if found:
        _lookup(found[0])
    return 200


_state("saved-state", lambda v: 200, "keeps a serialized object in a cookie and compares it with a stored one")
_state("saved-state-signed", lambda v: 200 if v == CAPTURED else 403, "checks the signature before it reads the object")
_state("saved-state-header", lambda v: 400 if decoded(v)[8:].startswith(b"java.util.HashMap") else 200,
        "reads the class named in the object's header and refuses it")
_state("saved-state-any", lambda v: 200 if v == CAPTURED else 500, "answers 500 to any changed cookie")
_state("saved-state-names", _opens_names, "a filter in front looks up every name it finds in the value")
