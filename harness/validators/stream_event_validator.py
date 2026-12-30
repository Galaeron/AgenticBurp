"""Can a value make an event of its own in a stream of events? validators.message_checks.stream_event, off (CWE-93).

A stream (text/event-stream) is lines, and an empty line ends an event. An application that writes a value into it without taking
out the line breaks lets the value end its event and begin another, with a type and data the page trusts as the server's own. The
value here is a random word, the breaks, `event:` with a random type and `data:` with a random word. Two ways in:

  - a parameter of a captured GET that answers a stream;
  - a text field of a captured write, when the run also holds a captured stream of the same origin. The stream is opened first, then
    the write is sent, and what the stream says within validators.messages.connection_seconds is read. Where that does not show the
    value, the stream is opened once more, for one that repeats its last events.

Proven when an event of exactly that type with exactly that data arrives, every time; the control is the same text with a space for
each break, which has to arrive too, inside an event of the application, and never as one of its own. Eight times a side on a read,
five on a write, in a secret random order. The event says nothing but the two random words. Everybody who listens to that stream
gets it. Needs validators.messages.event_streams: without it a stream is waited for until the time is over.
"""
from __future__ import annotations

import asyncio
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from harness import message_settings
from harness.event_streams import is_stream
from harness.models import Finding, HttpExchange
from harness.run_context_scope import ScopePolicy
from .injection_targets import BODY, QUERY, current_value, param_targets, protected_fields, replay_headers
from .probe_inputs import captured
from .readiness import Refusal
from .request_inputs import body_value, leaf_name
from .value_probe import CONFIRMED, NEGATIVE, UNDECIDED, Case, Probe, Stop, ValueProbeValidator, is_get, word

LEG = "stream_event"
FINDING_CLASS = "stream_event_injection"
REPEATS = 5             # a side, for a write
_EXAMINED = 5
LEAST = _EXAMINED + 2 * REPEATS + 1
_BREAKS = {"\n": "a line feed", "\r\n": "a carriage return and a line feed", "\r": "a carriage return"}
_MAX_STREAMS = 2
_HEAD_START = 0.4       # seconds the stream gets to open before the write
_LINE = re.compile(r"\r\n|\n|\r")


def events(body: str) -> list[tuple[str, str]]:
    """(type, data) of each event of a stream, as a browser reads it."""
    found: list[tuple[str, str]] = []
    kind, data = "", list[str]()
    for line in _LINE.split(body.removeprefix("\ufeff")):
        if not line:
            if data:
                found.append((kind or "message", "\n".join(data)))
            kind, data = "", []
            continue
        name, _, value = line.partition(":")
        value = value.removeprefix(" ")
        if name == "event":
            kind = value
        elif name == "data":
            data.append(value)
    return found


def answers_stream(exchange: HttpExchange) -> bool:
    headers = {k.lower(): v for k, v in (exchange.response_headers or {}).items()}
    return is_get(exchange) and exchange.response_status == 200 and is_stream(headers)


def streams(run: Any, exchange: HttpExchange) -> list[HttpExchange]:
    """The captured streams of the exchange's origin, each address once."""
    origin = ScopePolicy.origin_of(exchange.url)
    found = {c.url: c for c in (captured(run) if run is not None else ()) if answers_stream(c) and ScopePolicy.origin_of(c.url) == origin}
    return list(found.values())[:_MAX_STREAMS]


@dataclass(frozen=True)
class Planted:
    text: str
    first: str
    kind: str
    data: str

    @classmethod
    def make(cls, line_break: str) -> Planted:
        """The text with `line_break`; a space makes the control."""
        first, kind, data = word(), word(), word()
        return cls(f"{first}{line_break * 2}event: {kind}{line_break}data: {data}{line_break * 2}", first, kind, data)

    def own_event(self, body: str) -> bool:
        return (self.kind, self.data) in events(body)

    def within(self, body: str) -> bool:
        """It arrived, and no event is its own."""
        heard = events(body)
        return any(self.first in data for _, data in heard) and not any(kind == self.kind for kind, _ in heard)


class StreamEventValidator(ValueProbeValidator):
    name = LEG
    mechanism_class = FINDING_CLASS
    finding_classes = {FINDING_CLASS, "stream event injection"}
    TITLE = "A line break makes an event of its own in a stream"
    SEVERITY = "medium"
    writes_needed = LEAST
    write_repeats = REPEATS

    @classmethod
    def candidates(cls, exchange: HttpExchange, finding: Finding | None = None) -> list[tuple[str, str]]:
        if is_get(exchange):
            return [t for t in param_targets(exchange) if t[0] == QUERY] if answers_stream(exchange) else []
        names = [name for loc, name in param_targets(exchange) if loc == BODY]
        barred = protected_fields([leaf_name(n) for n in names])
        return [(BODY, n) for n in names if leaf_name(n) not in barred and isinstance(body_value(exchange, n), str)
                and not re.fullmatch(r"\s*[\d.,:-]*\s*|true|false", current_value(exchange, BODY, n))]

    @classmethod
    def readiness(cls, q: Any) -> Refusal | None:
        if (refusal := super().readiness(q)) is not None:
            return refusal
        if not message_settings.current().event_streams:
            return Refusal("needs_prerequisite", "missing_parameter", "needs validators.messages.event_streams, which reads a stream for a while")
        if not is_get(q.exchange) and not streams(q.run_context, q.exchange):
            return Refusal("needs_prerequisite", "missing_parameter", "needs a captured stream of events of this origin that shows the value")
        return None

    async def watched(self, probe: Probe, value: str, send: Callable[[], Awaitable[Any]]) -> Any:
        """For a write, what the streams say while and after it is sent: the one that shows the value, else the first."""
        if is_get(probe.exchange):
            return await send()
        known = streams(self.run_context, probe.exchange)
        heard = [asyncio.create_task(self._listen(probe, stream)) for stream in known]
        try:
            await asyncio.sleep(_HEAD_START)
            sent = await send()
            if sent.status >= 400:
                return sent
            said = await asyncio.gather(*heard)
        finally:
            for task in heard:
                task.cancel()
            await asyncio.gather(*heard, return_exceptions=True)
        first = _LINE.split(value)[0].partition(" ")[0]
        if all(first not in (out.body or "") for out in said):      # it had ended before the write, and may repeat what was said since
            said = [await self._listen(probe, stream) for stream in known]
        return next((out for out in said if first in (out.body or "")), said[0])

    async def _listen(self, probe: Probe, stream: HttpExchange) -> Any:
        from harness.run_context_requests import TypedRequest
        from .transport import bind_session
        ref, headers = bind_session(self.run_context, replay_headers(stream))
        # An id of the capture would have the server repeat what it said since then.
        headers = {k: v for k, v in headers.items() if k.lower() != "last-event-id"}
        out = await self.run_context.target_transport().execute(TypedRequest("GET", stream.url, headers=headers), capability=self.name,
                                                                session_ref=ref, case_ref=probe.finding.finding_id or "", max_redirects=0)
        if not out.executed:
            raise Stop(f"the stream was not opened ({out.error or out.outcome})", run_over=True)
        if not out.ok or out.status != 200:
            raise Stop("the stream did not open")
        return out

    async def examine(self, probe: Probe) -> Case:
        if not message_settings.current().event_streams:
            return Case(UNDECIDED, "validators.messages.event_streams is off, so a stream cannot be read")
        if not is_get(probe.exchange) and not streams(self.run_context, probe.exchange):
            return Case(UNDECIDED, "no captured stream of this origin can show the value")
        shown = False
        for line_break, words in _BREAKS.items():
            planted = Planted.make(line_break)
            out = await probe.ask(planted.text)
            if planted.own_event(out.body or ""):
                return await self._prove(probe, line_break, words)
            arrived = planted.first in (out.body or "")
            shown = shown or arrived
            if not arrived and not shown and out.status < 400:
                return Case(UNDECIDED if not is_get(probe.exchange) else NEGATIVE, "the value does not show in the stream")
        return Case(NEGATIVE, "the value arrives in the stream, and its line breaks end no event" if shown else
                    "the application refuses a value with line breaks")

    async def _prove(self, probe: Probe, line_break: str, words: str) -> Case:
        what = f"after {words}, twice, the rest of the value arrives as an event with a type and data of ours"
        plain = Planted.make(" ")
        control = await probe.ask(plain.text)
        if not plain.within(control.body or ""):
            return Case(NEGATIVE, f"{what}, but the same text without the breaks does not arrive inside an event", unsteady=True)
        last: list[Any] = []

        def attack() -> tuple[str, Callable[[Any], bool]]:
            planted = Planted.make(line_break)

            def fits(out: Any) -> bool:
                last.append(out)
                return planted.own_event(out.body or "")
            return planted.text, fits

        def twin() -> tuple[str, Callable[[Any], bool]]:
            planted = Planted.make(" ")
            return planted.text, lambda out: planted.within(out.body or "")
        if not await probe.proves(attack, twin):
            return Case(NEGATIVE, f"{what}, but not every time", unsteady=True)
        return Case(CONFIRMED, what, f"{probe.repeats} of {probe.repeats} values with the breaks arrived as an event of their own, with the random type and the "
                    f"random data of that request; {probe.repeats} of {probe.repeats} with spaces instead arrived inside an event of the application. "
                    "Secret random order.", last[-1], (control,))


__all__ = ["FINDING_CLASS", "LEAST", "LEG", "Planted", "StreamEventValidator", "events", "streams"]
