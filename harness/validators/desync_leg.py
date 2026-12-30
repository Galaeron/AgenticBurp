"""What the checks for two servers that cut a request differently share (validators.http_request_smuggling; CWE-444).

A front server hands requests to a server behind it over a kept connection. Where the two disagree about where a request
ends, bytes of one request become the start of the next. The checks hide a GET for a random address that does not exist in
the body of a request of their own, and look at the answer to their own next request on the same connection: the answer for
the random address, instead of the page they asked for, shows the disagreement.

One round (`Desync.round`), on two fresh connections of ours:
  1. the page is read on both; it must read as before;
  2. the request with the hidden one goes out on the first connection;
  3. the page is read on the second one. The answer for the random address there means that the front server shares its
     connections between clients, so a further round could reach somebody else: `Shared`, the check stops with a lead;
  4. the page is read on the first connection: this is the answer that counts;
  5. both connections are emptied and closed.
A front server whose servers count the requests left on a connection (`Keep-Alive: max=`) shows the sharing in step 1 already,
before anything is hidden.

Every answer passes `Reader.screen` before it is written down: only the page, the answer for one of our random addresses
and an error keep their text or status. An answer that is none of these may belong to somebody else: it is dropped unread
into any record, and the check stops (`Foreign`).
"""
from __future__ import annotations

import asyncio
import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from harness import wire_raw
from harness.models import Finding, HttpExchange
from harness.wire_raw import KeptConnection, WireRequest, WireResponse
from . import effects as fx
from .base import ValidationResult, artifact_id_of
from .probe_leg import Stopped
from .random_order import follows, shuffled
from .run_visitor import IdentityLeg, Settings

SECTION = "http_request_smuggling"
FORM = ("Content-Type", "application/x-www-form-urlencoded")
MOST_REQUESTS = 200
_ALIKE = 0.8            # the part of the words two reads of one page have in common


class Foreign(Stopped):
    """An answer that is not ours."""


class Shared(Stopped):
    """The connection behind the front server is not ours alone."""


class NotHttp2(Stopped):
    """The target does not speak HTTP/2; nothing was sent."""


@dataclass(frozen=True)
class DesyncSettings(Settings):
    """The numbers of validators.http_request_smuggling for these checks."""
    answer_timeout: float = 5.0
    seconds_between_rounds: float = 0.2
    max_requests: int = 140
    ignored_length: bool = False
    early_answer: bool = False

    @classmethod
    def of(cls, section: Any) -> "DesyncSettings":
        def number(name: str, least: float, most: float) -> float:
            value = getattr(section, name, None)
            usable = isinstance(value, (int, float)) and not isinstance(value, bool)
            return min(max(float(value if usable else getattr(cls, name)), least), most)     # type: ignore[arg-type]
        return cls(answer_timeout=number("answer_timeout", 0.2, 60), max_requests=int(number("max_requests", 1, MOST_REQUESTS)),
                   seconds_between_rounds=number("seconds_between_rounds", 0.2, 60),
                   ignored_length=getattr(section, "ignored_length", None) is True,
                   early_answer=getattr(section, "early_answer", None) is True)


def random_name() -> str:
    return "hrs" + secrets.token_hex(8)


def address(url: str, name: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}/{name}"


CLOSE = "Connection: close\r\n"


def hidden_get(url: str, name: str, *, whole: bool = False, extra: str = "") -> bytes:
    """A GET for our random address. Not `whole`: its last header has no end, so that the next request on the connection
    becomes the rest of that header and no answer is left over."""
    head = f"GET /{name} HTTP/1.1\r\n"
    if whole:
        return f"{head}Host: {urlsplit(url).netloc}\r\n{extra}\r\n".encode("latin-1")
    return f"{head}{extra}X-Ignore: x".encode("latin-1")


def post(url: str, body: bytes, *headers: tuple[str, str], length: str | None = "") -> WireRequest:
    """A form of ours. `length`: what Content-Length says; the right number by default, None for no such header."""
    framed = () if length is None else (("Content-Length", length or str(len(body))),)
    return WireRequest("POST", url, (FORM, *framed, *headers), body)


def _words(text: str) -> set[str]:
    return set(re.findall(r"\w+", text[:20000]))


def alike(a: str, b: str) -> bool:
    if a == b:
        return True
    one, two = _words(a), _words(b)
    return bool(one | two) and len(one & two) / len(one | two) >= _ALIKE


@dataclass
class Reader:
    """How the page and an address that does not exist answer, and what an answer is by that."""
    page: WireResponse
    missing: WireResponse
    names_it: bool                                  # the answer for a missing address names the address
    foreign: bool = False                           # an answer was seen that is none of ours
    names: set[str] = field(default_factory=set)    # our random addresses so far

    def is_page(self, got: WireResponse | None) -> bool:
        return got is not None and got.status == self.page.status and alike(got.text, self.page.text)

    def is_for(self, got: WireResponse | None, name: str) -> bool:
        """The answer for our random address `name`."""
        if got is None or got.status != self.missing.status or self.is_page(got):
            return False
        return name in got.text if self.names_it else alike(got.text, self.missing.text)

    def screen(self, got: WireResponse) -> WireResponse:
        """What may be kept of an answer: all of the page and of the answer for our own address, else the status."""
        if self.is_page(got) or any(self.is_for(got, name) for name in self.names):
            return got
        kept = [(k, v) for k, v in got.headers if k.lower() in ("connection", "keep-alive")]
        self.foreign = self.foreign or got.status < 400 or (self.names_it and got.status == self.missing.status)
        return WireResponse(got.status, kept)


def status_only(got: WireResponse) -> WireResponse:
    return WireResponse(got.status, [(k, v) for k, v in got.headers if k.lower() in ("connection", "keep-alive")])


def left_on(got: WireResponse | None) -> int | None:
    """How many requests the server behind still takes on this connection, where it says so."""
    told = re.search(r"\bmax=(\d+)", got.header_dict().get("Keep-Alive", got.header_dict().get("keep-alive", "")) if got else "")
    return int(told[1]) if told else None


@dataclass
class Trick:
    """One disagreement: `attack(name)` is what goes out before the page is read again, `control(name)` the same without
    the disagreement. Each is a list of requests; all but the last only prepare. `own_answer`: the last one's own answer counts,
    and the page must still be readable on the connection after it: the hidden GET says `Connection: close`, so a front server
    that saw it as a request, and cut like the server behind, would have ended the connection."""
    label: str
    about: str
    attack: Callable[[str], list[WireRequest]]
    controls: list[Callable[[str], list[WireRequest]]]
    http2: bool = False
    own_answer: bool = False
    look_after: bool = False    # read the page once more after a hit (Round.kept)
    then: str = ""              # with own_answer: a second random address, whose unfinished GET takes in the request after it


@dataclass
class Round:
    hit: bool = False
    late: bool = False          # a request got no answer in time
    counted: Any = None         # the wire result of the answer that counts
    base: Any = None
    kept: bool = False          # the page could still be read on the connection after the answer that counts
    also: bool = False          # the request after that was answered for `Trick.then`


class Desync:
    """The sends of one check: counted, paced, screened."""

    def __init__(self, leg: "DesyncLeg", finding: Finding, exchange: HttpExchange, http2: bool = False) -> None:
        self.run, self.leg, self.url, self.http2 = leg.run_context, leg, exchange.url.split("#")[0], http2
        self.settings = leg.settings
        self.case_ref = finding.finding_id or f"{leg.name}-{secrets.token_hex(6)}"
        self.sent = 0
        self.writes = 0
        self.reader: Reader | None = None
        self.extra_bytes = 0

    def open(self, screen: Callable[[WireResponse], WireResponse] | None = None) -> KeptConnection:
        return KeptConnection(self.run, capability=self.leg.name, case_ref=self.case_ref, http2=self.http2,
                              timeout=self.settings.answer_timeout, screen=screen or (self.reader.screen if self.reader else None))

    async def send(self, at: KeptConnection, request: WireRequest, *, hidden: tuple[WireRequest, ...] = (),
                   held: bytes = b"", hold: float = 0.0) -> Any:
        """The wire result of one request; it may have no answer. Raises Stopped when it was not sent."""
        count = 1 + len(wire_raw.carried(request, hidden))
        if self.sent + count > self.settings.max_requests:
            raise Stopped(f"the limit of {self.settings.max_requests} requests was reached (max_requests)")
        got = await at.send(request, hidden=hidden, held=held, hold=hold)      # `at` holds the finding it counts for
        if not got.executed:
            from harness import guardrails
            kind = NotHttp2 if got.mode == wire_raw.MODE_NOT_H2 else Stopped
            raise kind(f"a request was not sent ({got.error})", guardrails.from_outcome(got.outcomes[0]))
        self.sent += count
        self.writes += request.method != "GET"
        if got.response is not None and got.response.status in (429, 503):
            raise Stopped(f"the target answered {got.response.status}")
        return got

    async def read(self, at: KeptConnection, url: str = "") -> Any:
        return await self.send(at, WireRequest("GET", url or self.url))

    async def ends_when_told(self) -> bool:
        """Whether the front server ends a connection after a request that says `Connection: close`."""
        async with self.open() as at:
            await self.send(at, WireRequest("GET", self.url, (("Connection", "close"),)))
            return not at.usable or (await self.read(at)).response is None

    async def pause(self) -> None:
        await asyncio.sleep(self.settings.seconds_between_rounds)

    async def learn(self) -> Reader:
        """The page and a missing address, each read twice on fresh connections."""
        async def fresh(url: str) -> WireResponse:
            async with self.open() as at:
                got = (await self.read(at, url)).response
            if got is None:
                raise Stopped("the target did not answer an ordinary read")
            return got
        names = [random_name(), random_name()]
        page, again = await fresh(self.url), await fresh(self.url)
        missing = [await fresh(address(self.url, name)) for name in names]
        if page.status != again.status or not alike(page.text, again.text):
            raise Stopped("the page reads differently each time, so an answer cannot be told from another one")
        if missing[0].status != missing[1].status:
            raise Stopped("an address that does not exist is answered in different ways")
        names_it = all(name in got.text for name, got in zip(names, missing))
        reader = Reader(page, missing[1], names_it)
        if reader.is_page(missing[1]) or not (names_it or page.status != missing[1].status):
            raise Stopped("the page and an address that does not exist are answered alike")
        self.reader = reader
        return reader

    def _checked(self, why: str) -> None:
        if self.reader is not None and self.reader.foreign:
            raise Foreign(f"{why} was neither the page nor for an address of ours; it may belong to somebody else. "
                          "Nothing of it was kept, and nothing more was sent")

    async def round(self, trick: Trick, requests: list[WireRequest], name: str) -> Round:
        reader = self.reader
        assert reader is not None
        reader.names.add(name)
        await self.pause()
        ours, other = self.open(), self.open()
        async with ours, other:
            first, second = await self.read(ours), await self.read(other)
            if not (reader.is_page(first.response) and reader.is_page(second.response)):
                self._checked("the answer to an ordinary read")
                raise Stopped("the page did not read as before, so no round could be judged")
            left, there = left_on(first.response), left_on(second.response)
            if left is not None and there is not None and there == left - 1:
                raise Shared("the requests left on the connection behind count down over two connections of ours")
            if not ours.usable:
                raise Stopped("the front server ends the connection after each answer")
            done = Round(base=first)
            hidden = tuple(WireRequest("GET", address(self.url, n)) for n in (name, trick.then) if n)
            for number, request in enumerate(requests, 1):
                counts = trick.own_answer and number == len(requests)
                ours.screen = reader.screen if counts else status_only
                sent = await self.send(ours, request, hidden=hidden)
                if counts:
                    done.counted, done.hit = sent, reader.is_for(sent.response, name)
                    # What the page says to a form is not known; a foreign answer cannot be told from it.
                    reader.foreign = False
                if sent.response is None:
                    done.late = sent.error.startswith("timeout")
                    return done
            if trick.own_answer and not (trick.then and done.hit):
                if done.hit:
                    ours.screen = reader.screen
                    done.hit = ours.usable and reader.is_page((await self.read(ours)).response)
                    self._checked("the answer after the hidden one")
                return done
            ours.screen = reader.screen
            name = trick.then or name
            reader.names.add(name)
            elsewhere = await self.read(other) if other.usable else None
            if elsewhere is not None and reader.is_for(elsewhere.response, name):
                raise Shared("the hidden request was answered on another connection of ours")
            self._checked("an answer on another connection of ours")
            if not ours.usable:
                return done
            after = await self.read(ours)
            if trick.then:
                done.also = reader.is_for(after.response, name)
            else:
                done.counted, done.hit = after, reader.is_for(after.response, name)
            self._checked("the answer to the next request")
            if done.hit and trick.look_after and ours.usable:
                done.kept = reader.is_page((await self.read(ours)).response)
            self.extra_bytes += await ours.empty()
        return done

    async def try_once(self, trick: Trick) -> Round:
        name = random_name()
        return await self.round(trick, trick.attack(name), name)

    async def holds(self, trick: Trick, repeats: int) -> tuple[bool, list[Any]]:
        """Whether every attack shows the hidden answer and no control does, in a secret random order."""
        turns = [i % len(trick.controls) for i in shuffled(repeats)]
        controls: list[Any] = []

        async def attack() -> bool | None:
            return (await self.try_once(trick)).hit

        async def control() -> bool | None:
            name = random_name()
            seen = await self.round(trick, trick.controls[turns.pop()](name), name)
            if seen.counted is None or seen.counted.response is None:
                return None
            controls.append(seen.counted)
            return not seen.hit
        return await follows(attack, control, repeats) is True, controls


class DesyncLeg(IdentityLeg):
    """A check of one form. It uses no identity and sends no credentials."""
    active = True
    effects = frozenset({fx.READS, fx.WRITES})
    mechanism_version = "1"
    finding_class = "http_request_smuggling"
    settings: DesyncSettings

    def __init__(self, *, settings: Any = None, **kw: Any) -> None:
        super().__init__(settings=settings or DesyncSettings(), **kw)

    async def examine(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        raise NotImplementedError

    def _key(self, exchange: HttpExchange) -> Any:
        """What gets one verdict in a run."""
        return exchange.url.split("?")[0]

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        if (exchange.method or "GET").upper() != "GET":
            return self._skip("it needs a captured page that is read with GET")
        if held := self._held_back(finding, exchange):
            return held
        if not wire_raw.real_network(self.run_context):
            return self._skip("the run does not reach the network itself, so no request can be framed by hand")
        if not self._once(self._key(exchange)):
            return self._skip("this address already has its verdict in this run")
        try:
            return await self.examine(finding, exchange)
        except Foreign as stopped:
            return self._lead(f"STOPPED, AN ANSWER THAT IS NOT OURS: {stopped.reason}",
                              "Do not repeat it on this target while others use it.")
        except Shared as stopped:
            return self._lead(f"unsafe_to_repeat: the front server shares its connections between clients ({stopped.reason}); "
                              "a further round could reach somebody else's request",
                              "Repeat it only on a copy of the target that nobody else uses.")
        except Stopped as stopped:
            self.run_context.probed_inputs[self.name].discard(self._key(exchange))      # another address may be judged
            result = self._not_tested(stopped.reason, stopped.guardrail)
            if stopped.reason.startswith("LEFT CHANGED"):
                result.summary = stopped.reason
            return result

    def _confirmed(self, sends: Desync, trick: Trick, first: Round, repeats: int, controls: list[Any], more: str = "",
                   told: str = "Two servers cut a request differently", severity_cap: str | None = None) -> ValidationResult:
        at = urlsplit(sends.url).path or "/"
        where = ("the request itself was answered" if trick.own_answer
                 else "our own next request on the same connection was answered")
        return self._result(
            "confirmed", f"{told} at {at}: {trick.label} ({self.cwe})", confidence=0.95,
            severity_cap=severity_cap, raw={"form": trick.label, "path": at, "writes": sends.writes, "requests": sends.sent},
            evidence=f"{trick.about} In {repeats + 1} of {repeats + 1} rounds {where} as the hidden GET for a random address, "
                     f"and in none of {repeats} rounds with the same requests cut in the right place, in a random order. "
                     f"The page was read as before on two connections before each round, and no other connection of ours got the hidden "
                     f"answer.{more} Whether other clients can be reached was not tried."
        ).with_artifacts(baseline=artifact_id_of(first.base.outcomes[0]), attack=artifact_id_of(first.counted.outcomes[0]),
                         controls=tuple(artifact_id_of(c.outcomes[0]) for c in controls))


__all__ = ["Desync", "DesyncLeg", "DesyncSettings", "CLOSE", "FORM", "Foreign", "NotHttp2", "Reader", "Round", "SECTION", "Shared", "Trick", "address",
           "alike", "hidden_get", "post", "random_name", "status_only"]
