"""Does one changed input change the answer? The comparison hidden_params and
virtual_hosts share.

An answer is read as a set of facts: status, content type, redirect target, the pieces of
its text, and whether the random value that was sent came back. What the page does on its
own is measured first, on answers to random names (`Reference`). A candidate fact is one
no reference answer shows; `prove` then settles it.

The proof cannot be passed by a page that does not read the name. ONE fact is fixed
beforehand; then TESTS requests with the name and TESTS with a fresh random name of the
same shape go out in a secret random order, and the fact must hold for every one of the
first and none of the second. A page that varies by chance, by the clock, by turns, by
request count or by starting to refuse does not know that order, so it passes at most
once in C(24, 12) = 2,704,156 tries (CHANCE), whatever its pattern is. Orders with every
test next to each other are drawn again, so a random name always sits between two tests.

What was sent is taken out of the text before it is compared: a page that repeats every
name shows the same text for each.

Pure: no request is made here; callers hand in the sends. The text is hostile: it is cut
to MAX_TEXT, split and looked up in linear time.
"""
from __future__ import annotations

import re
import secrets
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from math import comb
from typing import Any
from urllib.parse import unquote

from harness import private_sends

__all__ = ["Answer", "CHANCE", "Fact", "Reference", "TESTS", "any_name_marks", "describe", "pick",
           "prove", "shuffled"]

TESTS = 12
CHANCE = comb(2 * TESTS, TESTS)
MAX_TEXT = 200_000
MAX_PIECES = 5_000
# A refusal says the server blocked the request, not that the page read the name: a
# firewall that dislikes a word answers one of these for it every time.
REFUSED = frozenset({401, 403, 406, 407, 408, 418, 421, 429, 451, 502, 503, 504})

_SPLIT = re.compile(r"[\r\n\t<>{}\[\],;]")
_SENT = re.compile(r"\x00(?:\d{1,3}\x00)?")
_WORD = re.compile(r"[a-z0-9_-]+")
_rng = secrets.SystemRandom()

# (kind, value). Kinds, strongest first: they decide which fact a proof is fixed on.
Fact = tuple[str, str]
_ORDER = ("echo", "status", "location", "type", "missing", "text")


@dataclass
class Answer:
    """One answer and what was sent for it. `names` and `values` are the sent names and
    their random values, in the same order; `about` adds the names under test."""
    status: int
    body: str = ""
    headers: dict = field(default_factory=dict)
    names: tuple[str, ...] = ()
    values: tuple[str, ...] = ()
    about: tuple[str, ...] = ()
    outcome: Any = None

    def __post_init__(self) -> None:
        text = (self.body or "").lower()
        cut = len(text) > MAX_TEXT
        pieces = _SPLIT.split(text[:MAX_TEXT])
        if cut:
            pieces.pop()        # half a piece
        self.raw = {p for p in (piece.strip() for piece in pieces[:MAX_PIECES]) if p}
        self.location = unquote(self.header("location")).lower()[:2000]
        self.type = self.header("content-type").partition(";")[0].strip().lower()
        self.echoed = tuple(v for v in self.values if v and (v in text[:MAX_TEXT] or v in self.location))
        self._words = {n.lower() for n in (*self.names, *self.about)}
        self._strings = [s.lower() for s in (*self.values, *(n for n in self.names + self.about if "." in n)) if s]
        self.plain = {self._without_sent(p) for p in self.raw}

    def header(self, name: str) -> str:
        return next((str(v) for k, v in (self.headers or {}).items() if k.lower() == name), "")

    def _without_sent(self, text: str) -> str:
        for sent in self._strings:
            if sent in text:
                text = text.replace(sent, "\x00")
        # The length stays: a page's own short word is not taken for a longer name.
        return _WORD.sub(lambda m: f"\x00{len(m[0])}\x00" if m[0] in self._words else m[0], text)

    @property
    def refused(self) -> bool:
        return self.status in REFUSED

    def head(self) -> set[Fact]:
        return {("status", str(self.status)), ("type", self.type),
                ("location", self._without_sent(self.location))}

    def shows(self, fact: Fact) -> bool:
        """Whether this answer has `fact`, found on another answer."""
        kind, value = fact
        if kind == "echo":
            return bool(self.echoed)
        if kind == "missing":
            return value not in self.raw
        if kind == "text":
            return value in self.plain or value in self.raw
        return fact in self.head()

    def about_too(self, names: Iterable[str]) -> "Answer":
        """The same answer read with `names` taken out of its text as well."""
        return Answer(self.status, self.body, self.headers, self.names, self.values,
                      tuple(names), self.outcome)


class Reference:
    """What the page answers to names that mean nothing to it."""

    def __init__(self) -> None:
        self.answers: list[Answer] = []

    def add(self, answer: Answer) -> None:
        self.answers.append(answer)

    def differences(self, answer: Answer) -> set[Fact]:
        """The facts of `answer` that no reference answer shows."""
        head = set().union(*(a.head() for a in self.answers))
        found = {f for f in answer.head() if f not in head}
        if answer.echoed and not any(a.echoed for a in self.answers):
            found.add(("echo", ""))
        steady = set.intersection(*(a.raw for a in self.answers))
        found |= {("missing", p) for p in steady - answer.raw}
        raw = set().union(*(a.raw for a in self.answers))
        plain = set().union(*(a.plain for a in self.answers))
        new = {answer._without_sent(p) for p in answer.raw - raw} - plain
        return found | {("text", p) for p in new}


async def any_name_marks(send: Callable[[], Awaitable[tuple[Answer, Answer]]], count: int = 4) -> set[str]:
    """The kinds of fact any name leaves behind: a page may print each name shortened, or
    keep an answer per name. `send` sends one new random name twice; `count` of them are
    compared with each other, not with the reference, whose names are random as well."""
    pairs = [await send() for _ in range(count)]
    marks: set[str] = set()
    for one in pairs:
        others = Reference()
        for other in pairs:
            if other is not one:
                others.add(other[0])
        marks |= {kind for kind, _ in others.differences(one[0]) & others.differences(one[1])}
    return marks


def pick(facts: Iterable[Fact]) -> Fact:
    """The one fact a proof is fixed on: the strongest kind, then the longest text."""
    return min(facts, key=lambda f: (_ORDER.index(f[0]), -len(f[1]), f[1]))


def shuffled() -> list[bool]:
    """TESTS times True (send the name) and False (send a random one), in secret order."""
    order = [True] * TESTS + [False] * TESTS
    while True:
        _rng.shuffle(order)
        first, last = order.index(True), 2 * TESTS - 1 - order[::-1].index(True)
        if last - first >= TESTS:       # a random name between two tests
            return order


async def prove(fact: Fact, *, test: Callable[[], Awaitable[Answer]],
                control: Callable[[], Awaitable[Answer]]) -> Answer | None:
    """The last answer to the name when `fact` holds for every test and no control; None
    at the first answer that does not fit."""
    last = None
    for named in shuffled():
        answer = await (test() if named else control())
        if answer.shows(fact) is not named or (named and answer.refused):
            return None
        last = answer if named else last
    return last


def describe(fact: Fact) -> str:
    """The fact in words. Target text is cut and shown in printable ASCII only."""
    kind, value = fact
    if kind == "location":
        value = private_sends.Keeper().url(value)
    shown = "".join(c if " " <= c <= "~" else "." for c in _SENT.sub("(sent)", value))[:80]
    return {"echo": "its value came back in the answer", "status": f"the status became {shown}",
            "location": f"it redirected to {shown or 'nowhere'}", "type": f"the content type became {shown}",
            "missing": f"the answer lost the text {shown!r}",
            "text": f"the answer gained the text {shown!r}"}[kind]
