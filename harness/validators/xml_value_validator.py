"""Does the application write a value into an XML document without escaping it? validators.message_checks.xml_value, off (CWE-91).

A free text field of a captured write is given a text that closes its own element, adds one or two others with random words, and
opens its own again:

  word</note><title>word</title><word>word</word><note>word

It travels as a value should, escaped by the JSON, form or SOAP body that carries it, so the target's own parser of the request sees
one text. An application that builds XML from it without escaping, and reads that document again, gives the random word back as the
value of `title`, or of a field with the made-up name. That is the proof: a JSON or XML answer with a field of that name whose
whole value is the word. The control is the same text escaped once more, which must come back within the field that was sent and
never as a value of its own. Five times a side in a secret random order.

The answer is that of the write itself, or, when the text is not in it, a GET of the same address. A page that repeats the text,
removes the tags, or refuses them never has a field of that name. An HTML page proves nothing here and is not read. The fields are free
text only, never credentials, names of persons or contact data. gRPC names no fields, so its messages are left out.
"""
from __future__ import annotations

import html
import json
import re
from collections.abc import Awaitable, Callable, Iterator
from dataclasses import dataclass
from typing import Any
from xml.etree import ElementTree

from harness import destructive_urls
from harness.models import Finding, HttpExchange
from .injection_targets import BODY, current_value, param_targets, protected_fields, replay_headers
from .request_inputs import body_value, leaf_name
from .value_probe import CONFIRMED, LEAD, NEGATIVE, UNDECIDED, Case, Probe, Stop, ValueProbeValidator, word

LEG = "xml_value"
FINDING_CLASS = "xml_value_injection"
REPEATS = 5             # a side
_EXAMINED = 5
LEAST = _EXAMINED + 2 * REPEATS + 1
_FREE_TEXT = re.compile(r"title|name|note|desc|comment|subject|text|message|body|label|remark|summary|content|reason|memo|city|company|about|bio",
                        re.I)
_NAME = re.compile(r"[A-Za-z_][\w.-]*")
_MAX_CHARS = 1_000_000


def _free_text(exchange: HttpExchange) -> list[str]:
    """The body's inputs with a text of a person, which a random word may take the place of."""
    names = [name for loc, name in param_targets(exchange) if loc == BODY]
    barred = protected_fields([leaf_name(n) for n in names])
    return [n for n in names if _FREE_TEXT.search(leaf_name(n)) and _NAME.fullmatch(leaf_name(n)) and leaf_name(n) not in barred
            and isinstance(body_value(exchange, n), str) and not re.fullmatch(r"\s*[\d.,:-]*\s*", current_value(exchange, BODY, n))]


@dataclass(frozen=True)
class Planted:
    """The text of one request, with words of its own."""
    text: str
    first: str                      # stands in the field that was sent
    own: dict[str, str]             # name -> the word that may only be that field's whole value

    @classmethod
    def make(cls, field: str, beside: tuple[str, ...], *, escaped: bool = False) -> Planted:
        own = {name: word() for name in (*beside, word())}
        first = word()
        text = f"{first}</{field}>" + "".join(f"<{k}>{v}</{k}>" for k, v in own.items()) + f"<{field}>{word()}"
        return cls(html.escape(text, quote=False) if escaped else text, first, own)

    def arrived(self, body: str) -> bool:
        return self.first in body

    def taken(self, body: str) -> str:
        """The name of the field whose whole value is a word of ours, or ""."""
        return next((name for name, value in _scalars(body) if self.own.get(name) == value), "")


def _scalars(body: str) -> Iterator[tuple[str, str]]:
    """(name, text) of every field of a JSON or XML answer."""
    text = body.lstrip("\ufeff \t\r\n")
    if len(text) > _MAX_CHARS:
        return
    if text[:1] in ("{", "["):
        try:
            rows = [("", json.loads(text))]
        except (ValueError, RecursionError):
            return
        while rows:
            name, value = rows.pop()
            if isinstance(value, dict):
                rows += [(str(k), v) for k, v in value.items()]
            elif isinstance(value, list):
                rows += [(name, v) for v in value]
            elif isinstance(value, str):
                yield name, value.strip()
    elif text[:1] == "<" and "<!DOCTYPE" not in text and not re.match(r"<(?:html|\?xml[^>]*>\s*<html)\b", text, re.I):
        try:
            tree = ElementTree.fromstring(text)     # no document type, so no entities of its own
        except (ElementTree.ParseError, ValueError):
            return
        for element in tree.iter():
            if not len(element):
                yield str(element.tag).rpartition("}")[2], (element.text or "").strip()


class XmlValueValidator(ValueProbeValidator):
    name = LEG
    mechanism_class = FINDING_CLASS
    finding_classes = {FINDING_CLASS, "xml value injection"}
    TITLE = "A value ends its own XML element and adds others"
    SEVERITY = "medium"
    writes_needed = LEAST
    write_repeats = REPEATS

    @classmethod
    def candidates(cls, exchange: HttpExchange, finding: Finding | None = None) -> list[tuple[str, str]]:
        if (exchange.method or "GET").upper() not in ("POST", "PUT", "PATCH"):
            return []
        return [(BODY, name) for name in _free_text(exchange)]

    async def watched(self, probe: Probe, value: str, send: Callable[[], Awaitable[Any]]) -> Any:
        """The answer of the write, or the page of the same address when only that shows what was stored."""
        out = await send()
        first = re.split(r"<|&lt;", value)[0]
        if out.status >= 400 or first in (out.body or "") or destructive_urls.state_change(probe.exchange.url):
            return out
        from harness.run_context_requests import TypedRequest
        from .transport import bind_session
        ref, headers = bind_session(self.run_context, replay_headers(probe.exchange))
        kept = {k: v for k, v in headers.items() if k.lower() not in ("content-type", "soapaction")}
        page = await self.run_context.target_transport().execute(TypedRequest("GET", probe.exchange.url, headers=kept), capability=self.name,
                                                                 session_ref=ref, case_ref=probe.finding.finding_id or "", max_redirects=0)
        if not page.executed:
            raise Stop(f"the page that shows the value was not asked for ({page.error or page.outcome})", run_over=True)
        return page if page.ok and page.status == 200 else out

    async def examine(self, probe: Probe) -> Case:
        field = leaf_name(probe.param)
        beside = tuple(dict.fromkeys(leaf_name(n) for n in _free_text(probe.exchange) if leaf_name(n) != field))[:2]
        shown = refused = False
        for names in dict.fromkeys((beside, ())):
            planted = Planted.make(field, names)
            out = await probe.ask(planted.text)
            refused = refused or out.status >= 400
            if name := planted.taken(out.body or ""):
                return await self._prove(probe, field, names, name)
            shown = shown or planted.arrived(out.body or "")
        if shown:
            return Case(NEGATIVE, "the text comes back, and no part of it as a field of its own")
        if refused:
            return Case(NEGATIVE, "the application refuses a text with tags in it")
        return Case(UNDECIDED, "neither the answer nor a GET of the address shows the value")

    async def _prove(self, probe: Probe, field: str, names: tuple[str, ...], name: str) -> Case:
        what = f"a text that closes </{field}> gives the field {name!r} a value of ours" if name in names else (
            f"a text that closes </{field}> makes a field with a name of ours")
        escaped = Planted.make(field, names, escaped=True)
        control = await probe.ask(escaped.text)

        def held(planted: Planted, out: Any) -> bool:
            return out.status < 400 and planted.arrived(out.body or "") and not planted.taken(out.body or "")
        if escaped.taken(control.body or ""):
            return Case(LEAD, f"{what}, and so does the text escaped once more: it is not known which text does it")
        if not held(escaped, control):
            return Case(LEAD, f"{what}, but the same text escaped does not come back, so there is no control")
        last: list[Any] = []

        def attack() -> tuple[str, Callable[[Any], bool]]:
            planted = Planted.make(field, names)

            def fits(out: Any) -> bool:
                last.append(out)
                return bool(planted.taken(out.body or ""))
            return planted.text, fits

        def twin() -> tuple[str, Callable[[Any], bool]]:
            planted = Planted.make(field, names, escaped=True)
            return planted.text, lambda out: held(planted, out)
        if not await probe.proves(attack, twin):
            return Case(NEGATIVE, f"{what}, but not every time", unsteady=True)
        return Case(CONFIRMED, what, f"{probe.repeats} of {probe.repeats} texts with tags of the form '</{field}><name>word</name><{field}>' came back with the "
                    f"random word as the whole value of another field; {probe.repeats} of {probe.repeats} with the same tags escaped came back within "
                    f"{field!r} alone. Secret random order, new words each time.", last[-1], (control,))


__all__ = ["FINDING_CLASS", "LEAST", "LEG", "Planted", "XmlValueValidator"]
