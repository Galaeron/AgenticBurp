"""Parameters an endpoint reads and never mentions (hidden_inputs, part A). GET only.

    found, note = await search(url, names, ask=..., limit=...)

Names go out in groups of 32, each with its own random value, and the group that changes
the answer is halved until one name is left. A group is compared with the same number of
random names, never with the bare page: a page that lists what it does not know, refuses
unknown names or refuses many of them answers both alike. A changed group is sent again,
and random names after it: only what shows twice and not with them is followed.

One name left is not yet a result. First four random names are sent twice each: a kind of change
one of them brings and the others do not (a page that prints or remembers any name) is no
evidence. Then
answer_difference.prove settles one fact in 24 requests; half of its random names are the
name with one letter changed, which a page that prints part of any name answers alike. A page that does not read the
name passes that at most once in 2.7 million tries, and MAX_MISSES failed tries end the
endpoint, so no more than about once in 900,000 endpoints that change at random.

Not a parameter: an answer that only blocks the request (answer_difference.REFUSED). The
search stops, keeping what it proved, when random names are refused as well, when `ask`
says so (hidden_inputs: a throttled, slow or unreachable endpoint), or when the request
limit cannot pay for a proof.

`ask` sends one request and returns its Answer, or raises Stop. Nothing here opens a
connection.
"""
from __future__ import annotations

import itertools
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from harness.answer_difference import CHANCE, TESTS, Answer, Fact, Reference, any_name_marks, describe, pick, prove
from harness.hidden_names import near_miss, random_like, random_value

__all__ = ["Found", "Search", "Stop", "search", "with_parameters"]

GROUP = 32
MAX_FOUND = 5           # per endpoint
MAX_MISSES = 3          # failed proofs: the page changes by itself

Ask = Callable[[str, tuple[str, ...], tuple[str, ...]], Awaitable[Answer]]


class Stop(Exception):
    """The search ends here; `run_over` ends it for every other endpoint too."""

    def __init__(self, reason: str, *, run_over: bool = False):
        super().__init__(reason)
        self.reason = reason
        self.run_over = run_over


@dataclass
class Found:
    name: str
    fact: Fact
    answer: Answer          # the last answer of the proof to this name

    def proof(self) -> dict:
        return {"parameter": self.name, "changed": describe(self.fact), "with_name": TESTS,
                "with_random_names": TESTS, "chance": f"1 in {CHANCE}"}


def with_parameters(url: str, pairs: Iterable[tuple[str, str]]) -> str:
    parts = urlsplit(url)
    query = "&".join(q for q in (parts.query, urlencode(list(pairs))) if q)
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", query, ""))


@dataclass
class Search:
    url: str
    ask: Ask
    limit: int
    known: tuple[str, ...] = ()
    sent: int = 0
    misses: int = 0
    found: list[Found] = field(default_factory=list)
    blocked: list[str] = field(default_factory=list)       # names a filter refuses
    together: int = 0                                      # groups that changed, their halves did not
    _references: dict[int, Reference] = field(default_factory=dict)

    async def send(self, names: tuple[str, ...]) -> Answer:
        if self.sent >= self.limit:
            raise Stop("request limit of this endpoint reached")
        self.sent += 1
        values = tuple(random_value() for _ in names)
        return await self.ask(with_parameters(self.url, zip(names, values)), names, values)

    async def random(self, like: Iterable[str]) -> Answer:
        return await self.send(tuple(random_like(n, self.known) for n in like))

    async def reference(self, group: tuple[str, ...]) -> Reference:
        """What this many random names bring back; kept per size."""
        kept = self._references.get(len(group))
        if kept is None:
            kept = self._references[len(group)] = Reference()
            for _ in range(2):
                kept.add(await self.random(group))
        return kept

    async def changed(self, group: tuple[str, ...]) -> set[Fact]:
        """What `group` changes: seen twice, and not with random names in between."""
        reference = await self.reference(group)
        first = await self.send(group)
        facts = reference.differences(first)
        if not facts:
            return set()
        control = await self.random(group)
        if control.refused:
            raise Stop("the endpoint began to refuse")
        second = await self.send(group)
        if first.refused or second.refused:
            return {("refused", "")}
        again = reference.differences(second)
        reference.add(control)
        seen = control.about_too(group)
        return {f for f in facts & again if not seen.shows(f)}

    async def settle(self, name: str) -> None:
        """Prove or drop one name."""
        facts = await self.changed((name,))
        if ("refused", "") in facts:
            self.blocked.append(name)
            return
        if not facts:
            return

        drawn: list[str] = []       # four different names: the same one twice would hide what each leaves

        async def stranger() -> tuple[Answer, Answer]:
            drawn.append(random_like(name, (*self.known, *drawn)))
            return await self.send((drawn[-1],)), await self.send((drawn[-1],))
        marks = await any_name_marks(stranger)
        facts = {f for f in facts if f[0] not in marks}
        if not facts:
            return
        if self.limit - self.sent < 2 * TESTS:
            raise Stop("request limit of this endpoint reached before a proof")
        fact, turn = pick(facts), itertools.count()

        async def control() -> Answer:
            return (await self.send((near_miss(name, next(turn), self.known),))).about_too((name,))
        proved = await prove(fact, test=lambda: self.send((name,)), control=control)
        if proved is not None:
            self.found.append(Found(name, fact, proved))
            return
        self.misses += 1
        if self.misses >= MAX_MISSES:
            raise Stop("the endpoint changes by itself")

    async def halve(self, group: tuple[str, ...]) -> bool:
        """Follow a group; whether it changed the answer."""
        if len(self.found) >= MAX_FOUND:
            return False
        if len(group) == 1:
            before = len(self.found) + len(self.blocked)
            await self.settle(group[0])
            return len(self.found) + len(self.blocked) > before
        if not await self.changed(group):
            return False
        middle = len(group) // 2
        halves = [await self.halve(half) for half in (group[:middle], group[middle:])]
        if not any(halves):
            self.together += 1
        return True

    async def run(self, names: list[str]) -> str:
        """Search `names`; why it ended early, or ""."""
        bare = await self.send(())
        if not (200 <= bare.status < 400 or bare.status in (400, 422)):
            return f"answers {bare.status} without a parameter"
        one = (await self.reference((names[0],))).answers
        if all(a.status != bare.status for a in one):
            return "refuses every unknown name"
        size = GROUP
        while size > 1:         # the most names it takes at once
            many = (await self.reference(tuple(names[:size]) if len(names) >= size
                                         else tuple(random_like("nnnnnn") for _ in range(size)))).answers
            if any(a.head() & one[0].head() == a.head() for a in many):
                break
            size //= 2
        if size == 1:
            return "refuses several names at once"
        for start in range(0, len(names), size):
            group = names[start:start + size]
            while len(group) & (len(group) - 1):        # sizes stay powers of two
                group.append(random_like("nnnnnn", self.known))
            await self.halve(tuple(group))
        return ""


async def search(url: str, names: list[str], *, ask: Ask, limit: int,
                 known: Iterable[str] = ()) -> tuple[Search, str, bool]:
    """(the search with what it found, why it ended early or "", whether the run is over)."""
    shown = {k.lower() for k, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)}
    names = [n for n in names if n.lower() not in shown]
    job = Search(url, ask, limit, known=tuple({*names, *known, *shown}))
    try:
        return job, await job.run(names) if names else "no name to try", False
    except Stop as stop:
        return job, stop.reason, stop.run_over
