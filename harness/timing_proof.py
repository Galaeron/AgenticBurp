"""Does the time an answer takes follow the delay that was asked for? The one judge of
every proof by delay (SQL, NoSQL and command injection).

Time is the easiest sign to misread, so nothing here is an average over a noisy page:

  * the page alone is measured first; one slower than the short delay, or with a spread
    above SPREAD of it, is `undecided` before any delay is sent;
  * one long delay per statement finds the statement worth proving. That answer opens a
    case and is not part of its proof;
  * the case has ROUNDS rounds. Each holds the zero-delay twin, the short and the long
    delay once, in an order drawn in secret, and some hold the page alone as well;
  * every single answer must fall in the band of its own delay. The bands do not touch,
    so one fast answer to a delay, or one slow answer to a zero delay, ends the case;
  * the slope between any two answers of different delays must lie in SLOPE: near 1, so
    neither 0 (no effect) nor what a constant added time gives.

False positives: a page without the flaw answers without knowing the delay, so whatever
its pattern is (jitter, turns, drift, bursts), it fits at most one arrangement of the
three bands. `chance` counts them: never better than 1 in 2,592 for a whole case.

Pure: no request, no clock. `examine` is a generator that yields what to send and is sent
the sample back, so a simulation and a real target run the same code.
"""
from __future__ import annotations

import secrets
from collections.abc import Generator, Sequence
from dataclasses import dataclass
from statistics import median

__all__ = ["Ask", "Judgement", "NOT_SHOWN", "PROVEN", "Sample", "UNDECIDED", "chance", "delays",
           "examine", "judge", "least_requests", "plan"]

PROVEN = "proven"
NOT_SHOWN = "not_shown"
UNDECIDED = "undecided"

ROUNDS = 4
BEFORE = 4
SPREAD = 0.2            # of the short delay: what the page may vary by on its own
BAND = 0.25             # of the short delay: how far one answer may lie from its band's middle
SLOPE = (0.75, 1.25)
# A sleep may return this much early by the target's own clock (its timer's step).
EARLY_SHARE, EARLY_SECONDS = 0.02, 0.02
# The request was refused before the page's code ran, so its time says nothing about it.
REFUSED = frozenset({401, 403, 406, 407, 418, 451})
# An answer that is only a different page (an error or a timeout notice) differs by more.
SIZE_SHARE, SIZE_BYTES = 0.10, 64

# Quick 500s to a statement's first request after which an input goes on with the next one: a
# database that does not know the statement, on a page that shows its errors as 500.
ERRORS = 3

_rng = secrets.SystemRandom()


@dataclass(frozen=True)
class Sample:
    """One answer. `delay` is what was asked for in seconds, None for the page alone.
    `status` 0 means no answer came."""
    delay: float | None
    seconds: float
    status: int = 200
    size: int = 0


@dataclass(frozen=True)
class Ask:
    """What to send next: `statement` (its index, None for the page alone) with `delay`."""
    statement: int | None = None
    delay: float | None = None


@dataclass(frozen=True)
class Judgement:
    verdict: str
    reason: str
    statement: int | None = None
    slope: tuple[float, float] | None = None
    samples: tuple[Sample, ...] = ()


def delays(longest: float) -> tuple[int, int]:
    """The short and the long delay for a limit, in whole seconds (some targets take no other)."""
    long = int(longest)
    if long < 2:
        raise ValueError("a proof by delay needs a longest delay of at least 2 seconds")
    return long // 2, long


def least_requests(statements: int = 1) -> int:
    """Requests one input can need: the page, each statement once, one case."""
    return BEFORE + statements + 3 * ROUNDS + 2


def plan(short: float, long: float, between: int = 1) -> list[float | None]:
    """The order of one case: ROUNDS shuffled rounds, `between` of them with the page alone."""
    with_page = set(_rng.sample(range(ROUNDS), min(max(between, 1), ROUNDS)))
    order: list[float | None] = []
    for number in range(ROUNDS):
        one: list[float | None] = [0, short, long]
        if number in with_page:
            one.append(None)
        _rng.shuffle(one)
        order += one
    return order


def chance(between: int = 1) -> int:
    """Equally likely arrangements of `plan`; a page that ignores the delay fits one at most."""
    with_page = min(max(between, 1), ROUNDS)
    return 6 ** (ROUNDS - with_page) * 12 ** with_page


def _undecided(reason: str) -> Judgement:
    return Judgement(UNDECIDED, reason)


def _stopped(sample: Sample) -> Judgement | None:
    """An answer after which nothing more may be sent."""
    if sample.status == 0:
        return _undecided("the target stopped answering, so the case was ended")
    if sample.status == 429 or sample.status >= 500:
        return _undecided(f"the target answered {sample.status}, so the case was ended")
    if sample.status in REFUSED:
        return _undecided(f"the target refused the request ({sample.status}), so its time says nothing")
    return None


def _page(before: Sequence[Sample], short: float) -> Judgement | None:
    """Why the page alone is unfit for a proof by delay, None when it is steady and quick."""
    for sample in before:
        if (stop := _stopped(sample)) is not None:
            return stop
    if len(before) < BEFORE:
        return _undecided("the page alone was not measured often enough")
    times = [s.seconds for s in before]
    if median(times) > short:
        return _undecided(f"the page alone takes {median(times):.2f} s, longer than the shortest delay ({short:g} s)")
    if max(times) - min(times) > SPREAD * short:
        return _undecided(f"the page alone varies by {max(times) - min(times):.2f} s, too much for a "
                          f"shortest delay of {short:g} s")
    return None


def _contradiction(sample: Sample, normal: float, short: float) -> Judgement | None:
    """Why this one answer does not fit its delay, None when it does."""
    if (stop := _stopped(sample)) is not None:
        return stop
    room = BAND * short
    if not sample.delay:
        if sample.seconds > normal + room:
            what = "the page alone" if sample.delay is None else "a zero delay"
            return _undecided(f"{what} took {sample.seconds:.2f} s instead of about {normal:.2f} s, "
                              "so the target is slow for another reason")
        return None
    asked = sample.delay
    if sample.seconds <= normal + room and sample.seconds < asked:
        return Judgement(NOT_SHOWN, f"a delay of {asked:g} s was answered after {sample.seconds:.2f} s, "
                                    "as fast as the page alone")
    early = EARLY_SHARE * asked + EARLY_SECONDS
    if sample.seconds < max(asked - early, normal + asked - room):
        return _undecided(f"a delay of {asked:g} s was answered after {sample.seconds:.2f} s: slower than the "
                          "page alone but too early, as when the target limits its answer time")
    if sample.seconds > normal + asked + room:
        return _undecided(f"a delay of {asked:g} s was answered after {sample.seconds:.2f} s, "
                          "far later than asked")
    return None


def _slope(tests: Sequence[Sample]) -> tuple[float, float]:
    """The lowest and the highest slope between any two answers of different delays."""
    slopes = [(b.seconds - a.seconds) / (b.delay - a.delay)
              for a in tests for b in tests
              if a.delay is not None and b.delay is not None and a.delay < b.delay]
    return min(slopes), max(slopes)


def _shape(rounds: Sequence[Sample]) -> str:
    """What the sent order lacks for a proof, '' when it has everything."""
    asked = [s.delay for s in rounds if s.delay is not None]
    kinds = set(asked)
    if 0 not in kinds or len(kinds) < 3:
        return "a proof needs a zero delay and two different delays"
    if len(asked) < ROUNDS * len(kinds):
        return f"a proof needs at least {ROUNDS} complete rounds"
    if any(set(asked[i:i + len(kinds)]) != kinds for i in range(0, len(asked), len(kinds))):
        return "the delays were not sent in alternating rounds"
    if all(s.delay is not None for s in rounds):
        return "the page alone was not measured between the rounds"
    return ""


def judge(before: Sequence[Sample], rounds: Sequence[Sample], after: Sequence[Sample]) -> Judgement:
    """The verdict on a finished case. `before` and `after` are the page alone; `rounds` are
    all answers of the case in the order they were sent."""
    if lacks := _shape(rounds):
        return _undecided(lacks)
    short = min(s.delay for s in rounds if s.delay)
    if (unfit := _page(before, short)) is not None:
        return unfit
    if not after:
        return _undecided("the page alone was not measured after the rounds")
    normal = median(s.seconds for s in before)
    for sample in (*rounds, *after):
        if (against := _contradiction(sample, normal, short)) is not None:
            return against
    alone = [s.seconds for s in (*before, *rounds, *after) if s.delay is None]
    if max(alone) - min(alone) > SPREAD * short:
        return _undecided(f"the page alone varied by {max(alone) - min(alone):.2f} s during the case")
    tests = [s for s in rounds if s.delay is not None]
    if len({s.status for s in tests}) > 1:
        return _undecided("the status changed with the delay, so the answers are not the same page")
    waited = [s.size for s in tests if s.delay]
    quick = [s.size for s in tests if not s.delay]
    gap = max(min(waited) - max(quick), min(quick) - max(waited))
    if gap > max(SIZE_BYTES, SIZE_SHARE * max(quick)):
        return _undecided("the size changed with the delay, so the answers are not the same page")
    low, high = _slope(tests)
    if not SLOPE[0] <= low <= high <= SLOPE[1]:
        return Judgement(UNDECIDED, f"each second asked for added between {low:.2f} and {high:.2f} s, "
                                    "not close enough to one", slope=(low, high))
    return Judgement(PROVEN, f"in {len(tests)} requests in a random order each second asked for added between "
                             f"{low:.2f} and {high:.2f} s, and no answer contradicted it", slope=(low, high))


def examine(statements: int, short: float, long: float, budget: int) -> Generator[Ask, Sample, Judgement]:
    """Everything one input needs, as a conversation: yields each `Ask`, takes its `Sample`,
    returns the judgement. At most `budget` requests, and at most one case."""
    sent: list[Sample] = []

    def done(judgement: Judgement, statement: int | None = None) -> Judgement:
        return Judgement(judgement.verdict, judgement.reason, statement, judgement.slope, tuple(sent))

    if budget < least_requests():
        return done(_undecided(f"{budget} requests are too few for a proof by delay"))
    while len(sent) < BEFORE:
        sent.append((yield Ask()))
        if (stop := _stopped(sent[-1])) is not None:
            return done(stop)
    before = tuple(sent)
    if (unfit := _page(before, short)) is not None:
        return done(unfit)
    normal = median(s.seconds for s in before)

    odd: Judgement | None = None
    errors = 0
    for statement in range(statements):
        if budget - len(sent) < least_requests() - BEFORE:
            odd = odd or _undecided("the request limit was reached before every statement was tried")
            break
        sent.append((yield Ask(statement, long)))
        if (stop := _stopped(sent[-1])) is not None:
            errors += 1
            if sent[-1].status != 500 or sent[-1].seconds > normal + BAND * short or errors >= ERRORS:
                return done(stop, statement)
            odd = odd or _undecided("the target answered 500 to a statement")
            continue
        against = _contradiction(sent[-1], normal, short)
        if against is not None:
            if against.verdict == UNDECIDED:
                odd = odd or against
            continue
        rounds: list[Sample] = []
        for delay in plan(short, long, budget - len(sent) - 3 * ROUNDS - 1):
            rounds.append((yield Ask(None if delay is None else statement, delay)))
            sent.append(rounds[-1])
            if (against := _contradiction(rounds[-1], normal, short)) is not None:
                return done(against, statement)
        sent.append((yield Ask()))
        return done(judge(before, rounds, sent[-1:]), statement)
    return done(odd or Judgement(NOT_SHOWN, "no statement made the answer wait"))
