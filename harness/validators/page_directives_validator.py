"""Is a value read for page directives, by the server (server-side includes, CWE-97) or by a
cache in front of it (edge-side includes)? validators.page_directives, off.

  includes   the date printed in a format of our own (two random words around the year), and
             a condition with two branches of which one must stay;
  edge       `esi:remove`, whose content must go, beside `<!--esi -->`, whose content must
             stay without its frame, between two random words; and `esi:include` with an
             address of our own listener and no `alt`.

Never `exec`, never an include of a file or of an address that is not our listener's.

Confirmed when the answer holds what only the processor writes, or the listener saw the
address of this one request, the directive does not come back, and a twin of the same length
that is no directive does not do the same; then all of it again in a random order. An element
that merely vanishes proves nothing: sanitizers remove elements too. A sanitizer cannot drop
`remove` with its content and unwrap a comment; where both are gone and the twin's are
not, it is a lead. A page that fetches any address it is given calls the twin's too.
"""
from __future__ import annotations

import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from . import effects as fx
from .value_probe import CONFIRMED, LEAD, NEGATIVE, Case, Probe, ValueProbeValidator, returned, word


@dataclass(frozen=True)
class Directive:
    """One value with its own words. `twin` is the same text with a mark no processor knows."""
    value: str
    written: re.Pattern[str]        # what only a processor writes
    gone: re.Pattern[str]           # the words with nothing between them
    literal: str

    def computed(self, out: Any) -> bool:
        return self.written.search(out.body or "") is not None

    def shown(self, out: Any) -> bool:
        return self.computed(out) and not returned(self.literal, out.body)


def _years() -> str:
    """The year now, wherever the server's clock stands."""
    now = datetime.now(timezone.utc)
    return "|".join(sorted({str((now + timedelta(days=d)).year) for d in (-1, 0, 1)}))


def _made(value: str, a: str, middle: str, b: str, literal: str) -> Directive:
    return Directive(value, re.compile(rf"{a}\s*(?:{middle})\s*{b}"), re.compile(rf"{a}\s*{b}"), literal)


def date(twin: bool = False) -> Directive:
    a, b, mark = word(), word(), "<!-- " if twin else "<!--#"
    return Directive(f'{mark}config timefmt="{a}%Y{b}" -->{mark}echo var="DATE_LOCAL" -->',
                     re.compile(rf"{a}(?:{_years()}){b}"), re.compile(rf"{a}\s*{b}"), f"{mark}echo")


def condition(twin: bool = False) -> Directive:
    a, b, yes, no, one, two, mark = word(), word(), word(), word(), word(), word(), "<!-- " if twin else "<!--#"
    holds = secrets.choice((True, False))
    return _made(f"""{a}{mark}if expr="'{one}' = '{one if holds else two}'" -->{yes}{mark}else -->{no}{mark}endif -->{b}""",
                 a, yes if holds else no, b, f"{mark}else")


def edge(twin: bool = False) -> Directive:
    a, b, drop, stay, mark = word(), word(), word(), word(), "exi" if twin else "esi"
    return _made(f"{a}<{mark}:remove>{drop}</{mark}:remove><!--{mark} {stay}-->{b}", a, stay, b, f"{mark}:remove")


def include(url: str, twin: bool = False) -> str:
    return f'{word()}<{"exi" if twin else "esi"}:include src="{url}"/>{word()}'


_READERS: tuple[tuple[str, Callable[..., Directive]], ...] = (
    ("a server-side include that prints the date", date),
    ("a server-side include's condition", condition),
    ("edge-side include elements", edge))


class PageDirectivesValidator(ValueProbeValidator):
    name = "page_directives"
    mechanism_class = "page_directive_injection"
    finding_classes = {"page_directive_injection", "page directive injection", "ssi injection", "ssi_injection",
                       "server-side includes injection", "server-side include injection", "esi injection",
                       "esi_injection", "edge-side include injection", "edge side include injection"}
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS, fx.OUT_OF_BAND})
    TITLE = "Page directive injection"

    async def examine(self, probe: Probe) -> Case:
        lead = negative = None
        for what, make in _READERS:
            sent = make()
            out = await probe.ask(sent.value)
            if sent.computed(out):
                case = await self._judge(probe, what, make, sent, out)
                if case.kind != NEGATIVE or case.unsteady:      # an unsteady page gets no second try
                    return case
                negative = case
            elif make is edge and sent.gone.search(out.body or ""):
                lead = await self._vanished(probe)
        call = await self._include(probe)
        return call or lead or negative or Case(NEGATIVE, "no directive was processed")

    async def _judge(self, probe: Probe, what: str, make: Callable[..., Directive], sent: Directive, out: Any) -> Case:
        other = make(twin=True)
        twin = await probe.ask(other.value)
        if other.computed(twin):
            return Case(NEGATIVE, f"the same came for {other.value!r}, which is no directive")
        if returned(sent.literal, out.body):
            return Case(LEAD, f"{what} was processed, but the directive came back as text too")

        def attack() -> tuple[str, Callable[[Any], bool]]:
            new = make()
            return new.value, new.shown

        def control() -> tuple[str, Callable[[Any], bool]]:
            new = make(twin=True)
            return new.value, lambda answer: not new.computed(answer)
        if not await probe.proves(attack, control):
            return Case(NEGATIVE, f"{what} seemed to be processed, but not every time", unsteady=True)
        return Case(CONFIRMED, f"{what} is processed ({sent.value!r})",
                    f"The answer held what only the processor writes and not the directive. The twin {other.value!r} did "
                    f"not give it. {probe.repeats} requests a side in a random order, each with new words, all agreed.",
                    out, (twin,))

    async def _vanished(self, probe: Probe) -> Case | None:
        """Both elements went with their content: a lead unless unknown elements go too."""
        other = edge(twin=True)
        if other.gone.search((await probe.ask(other.value)).body or ""):
            return None
        return Case(LEAD, "edge-side include elements vanish where unknown elements stay; that alone is no proof that a "
                          "cache processes them")

    async def _include(self, probe: Probe) -> Case | None:
        """None when no address of ours was called."""
        return await self.by_call(
            probe, include, lambda url: include(url, twin=True), "esi:include",
            "an edge-side include is processed (its address, one of our listener, was called)")
