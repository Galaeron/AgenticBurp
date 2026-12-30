"""A length the server behind does not read, or the front server does not (validators.http_request_smuggling.ignored_length
and .early_answer; CWE-444).

CL.0 (ignored_length): the server behind takes an address for one that has no body and ignores Content-Length; the body
becomes the next request on the connection.

0.CL (early_answer): the front server does not see a length that the server behind does. The server behind then waits for a
body that never comes, unless the address answers before it has read the body. So this is tried only where such an early
answer was seen: the head of a form is sent, the body held back, and an answer that comes meanwhile is the early one. Then
the head of our own next request is taken for the missing body, and that request is answered as the GET hidden in its body.
Two servers that both read that length would show the same, so the hidden GET says `Connection: close`: a front server that saw
it ends the connection, and one that did not still answers a read on it. That is asked in every round. One last round leaves an
unfinished GET as well, which our request after that completes (double desync).
A front server that adds headers of its own moves the cut; that is not found, and the result says so.
"""
from __future__ import annotations

from typing import Any

from harness import traffic_marker, wire_raw
from harness.models import Finding, HttpExchange
from .base import ValidationResult
from .desync_leg import CLOSE, Desync, DesyncLeg, Round, Trick, address, hidden_get, post, random_name, status_only
from .probe_leg import Stopped
from .random_order import READ_REPEATS

EARLY_REPEATS = 4       # a round of 0.CL is two writes
_IGNORED = "The server behind did not read the body of a form with a right Content-Length."
_EARLY = ("The address answers before it has read the body, and the server behind read a length (written \"Content-Length : n\") "
          "that the front server did not.")


def ignored_length(url: str, extra: str = "") -> Trick:
    def filler(name: str) -> list[wire_raw.WireRequest]:
        size = len(hidden_get(url, name))
        return [post(url, f"note={name}&more=".encode().ljust(size, b"x")[:size])]

    def in_the_open(name: str) -> list[wire_raw.WireRequest]:
        return [post(url, b""), wire_raw.WireRequest("GET", address(url, name))]
    return Trick("CL.0", _IGNORED, lambda name: [post(url, hidden_get(url, name, extra=extra))], [filler, in_the_open],
                 look_after=bool(extra))


def early_answer(run: Any, url: str, then: str = "") -> Trick:
    def pair(name: str, seen: bool) -> list[wire_raw.WireRequest]:
        second = post(url, hidden_get(url, name, whole=True, extra="" if then else CLOSE) + (hidden_get(url, then) if then else b""))
        # As it goes out, with the header that marks the run's traffic.
        size = len(wire_raw.build_h1("POST", url, traffic_marker.of(run).apply_pairs(list(second.headers)), b""))
        # As long as the head of the second request: that is what the server behind takes for this one's body.
        first = (post(url, b"x" * size) if seen
                 else wire_raw.WireRequest("POST", url, (("Content-Type", "text/plain"), ("Content-Length ", str(size)))))
        return [first, second]
    def after_a_read(name: str) -> list[wire_raw.WireRequest]:
        return [wire_raw.WireRequest("GET", url), pair(name, True)[1]]
    return Trick("0.CL", _EARLY, lambda name: pair(name, False), [lambda name: pair(name, True), after_a_read], own_answer=True, then=then)


class DesyncLengthValidator(DesyncLeg):
    name = "desync_length"
    finding_class = "ignored_length_smuggling"
    finding_classes = {"ignored_length_smuggling", "ignored length smuggling", "cl.0", "0.cl", "double desync"}
    cwe = "CWE-444"
    # CL.0 once, the look for an early answer, 0.CL once, its closing rounds (half of the controls are one write), the double
    # form. CL.0 needs 18.
    least_writes = 1 + 1 + 2 + 2 * EARLY_REPEATS + EARLY_REPEATS * 3 // 2 + 2

    async def examine(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        sends = Desync(self, finding, exchange)
        await sends.learn()
        silent = []
        if self.settings.ignored_length:
            trick = ignored_length(sends.url)
            first = await sends.try_once(trick)
            if first.hit:
                return await self._ignored(sends, trick, first)
            if first.late:
                silent.append(trick.label)
        if self.settings.early_answer and await self._answers_early(sends):
            trick = early_answer(sends.run, sends.url)
            if not await sends.ends_when_told():
                return self._lead("0.CL: the address answers before it read the body, but the front server does not end a connection "
                                  "when told to, so it cannot be shown which server read the length")
            first = await sends.try_once(trick)
            if first.hit:
                return await self._early(sends, trick, first)
            silent.append(f"{trick.label} (the address answers before it read the body)")
        if silent:
            return self._lead(f"{', '.join(silent)}: no answer for the hidden address; an early or missing answer alone proves nothing")
        return self._nothing("every next request was answered with its own page")

    async def _answers_early(self, sends: Desync) -> bool:
        """Whether the address answers a form whose body has not come yet, and keeps the connection."""
        await sends.pause()
        async with sends.open(status_only) as at:
            body = b"x=" + random_name().encode()
            got = await sends.send(at, post(sends.url, b"", length=str(len(body))), held=body,
                                   hold=min(1.0, sends.settings.answer_timeout / 2))
            return bool(got.dispatch.get("early")) and got.response is not None and at.usable

    async def _ignored(self, sends: Desync, trick: Trick, first: Round) -> ValidationResult:
        held, controls = await sends.holds(trick, READ_REPEATS)
        if not held:
            return self._once_only(trick)
        # One server alone can ignore a length too. A front server that did not see the hidden GET keeps the connection.
        two = False
        try:
            if await sends.ends_when_told():
                again = await sends.try_once(ignored_length(sends.url, CLOSE))
                two = again.hit and again.kept
        except Stopped:
            pass
        if two:
            return self._confirmed(sends, trick, first, READ_REPEATS, controls)
        return self._confirmed(sends, trick, first, READ_REPEATS, controls, " Whether a second server stands in front was not shown: "
                               "one server that ignores the length answers the same way, and then only a client's own connection is hit.",
                               told="The server takes the body of a form for the next request", severity_cap="medium")

    async def _early(self, sends: Desync, trick: Trick, first: Round) -> ValidationResult:
        held, controls = await sends.holds(trick, EARLY_REPEATS)
        if not held:
            return self._once_only(trick)
        more = " The connection stayed open though the hidden GET asked to end it: the front server did not see it."
        try:
            if (await sends.try_once(early_answer(sends.run, sends.url, random_name()))).also:
                more += " In one more round the request after it was answered for a second hidden address (double desync)."
        except Stopped as stopped:
            more += f" The double form was not judged: {stopped.reason}."
        return self._confirmed(sends, trick, first, EARLY_REPEATS, controls, more)

    def _once_only(self, trick: Trick) -> ValidationResult:
        return self._lead(f"{trick.label}: a request was answered as the hidden one once, but not in every round, or a control "
                          "showed it too")


__all__ = ["EARLY_REPEATS", "DesyncLengthValidator", "early_answer", "ignored_length"]
