"""What the checks of what an SSRF reaches share (validators.ssrf, P24): reach_metadata, reach_services, reach_protocols, reach_filter.

They run on an input for which `ssrf` saw a call to our listener in this run, and on no other. The addresses come from
harness/reach_addresses.py, which the sender asks again before anything leaves.

Proof: the known text comes back every time, and never for the controls, READ_REPEATS requests a side (WRITE_REPEATS on a
write) in a secret random order. The controls take turns: a page of our own listener with a random word, which has to come back (so the answer does
show what was fetched), and addresses where nothing is. Evidence keeps kind, length and the one named field of an answer.
"""
from __future__ import annotations

import contextlib
import re
from collections.abc import Callable, Iterator
from typing import Any
from urllib.parse import urlsplit

from harness import reach_addresses as addresses
from harness.models import Finding, HttpExchange
from . import effects as fx
from .base import ValidationResult
from .callback_listener import callback_listener
from .random_order import out_of_step
from .ssrf_validator import _candidate_params
from .value_probe import MAX_INPUTS, NEGATIVE, UNDECIDED, Case, Probe, ValueProbeValidator, returned, texts, word

MAX_REQUESTS = 40       # one input that is read, before the closing repeats
WRITE_REPEATS = 5       # a side: with 3, a page that shows such a text by chance passed once in 64 times
WRITES_NEEDED = 15      # one input of a write: at least 4 requests, 5 a side, and the captured request
Fits = Callable[[Any], bool]


class Shown:
    """A page of our own listener, and whether an answer shows it."""

    def __init__(self, served: Any, words: str) -> None:
        self.url, self.words, self.served = served.url, words, served
        self.first: Any = None      # the answer that showed it

    def fits(self, out: Any) -> bool:
        return returned(self.words, out.body)


class ReachLeg(ValueProbeValidator):
    finding_class = mechanism_class = ""
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS, fx.OUT_OF_BAND})
    mechanism_version = "1"
    IMPACT = {"confidentiality": True}
    writes_needed = WRITES_NEEDED
    write_repeats = WRITE_REPEATS

    def __init__(self, *, max_requests_per_input: int = MAX_REQUESTS, max_inputs: int = MAX_INPUTS, **more: Any) -> None:
        super().__init__(max_inputs=max_inputs, **more)
        self.max_requests = max(1, min(int(max_requests_per_input), MAX_REQUESTS))
        self._field = ""        # what evidence may show of an answer

    @classmethod
    def candidates(cls, exchange: HttpExchange, finding: Finding | None = None) -> list[tuple[str, str]]:
        return _candidate_params(exchange)

    def write_room(self, finding: Finding) -> int:
        """All the ceiling leaves: more addresses can be asked for than with the least."""
        return max(WRITES_NEEDED, self.run_context.gate.mutating_headroom(finding.finding_id or "", self.name)[0])

    def answer_note(self, status: int, body: str) -> str:       # type: ignore[override]
        found = re.search(self._field, body or "") if self._field else None
        return f"HTTP {status}, {len(body or '')} characters" + (f", the field: {found[0][:200]}" if found else "")

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        inputs = self.candidates(exchange)
        if not any(addresses.fetched(self.run_context, exchange, *t) for t in inputs):
            return self._result("skipped", "the ssrf check has not seen this request fetch an address of ours in this run; nothing was sent")
        return await super().validate(finding, exchange)

    async def examine(self, probe: Probe) -> Case:
        if not addresses.fetched(self.run_context, probe.exchange, probe.loc, probe.param):
            return Case(UNDECIDED, "the ssrf check has not seen this input fetch an address of ours in this run")
        listener, why = callback_listener(self._collaborator, self.oob_callbacks_enabled, probe.exchange.url)
        if listener is None:
            return Case(UNDECIDED, why)
        self._field = ""
        ours = urlsplit(listener.url("x"))
        addresses.open_address(self.run_context, ours.hostname or "", ours.port or 80)
        return await self.reach(probe, listener)

    async def reach(self, probe: Probe, listener: Any) -> Case:
        raise NotImplementedError

    @contextlib.contextmanager
    def _page(self, listener: Any) -> Iterator[Shown]:
        words = f"{word()} {word()}"
        with listener.document(words.encode(), "text/plain; charset=utf-8") as served:
            yield Shown(served, words)

    async def shows(self, probe: Probe, page: Shown) -> Case | None:
        """None when the answer shows the page of ours; else what that means."""
        page.first = await probe.ask(page.url)
        return None if page.fits(page.first) else Case(
            NEGATIVE, "the answer does not show what the server fetches, so nothing it reaches can be read")

    async def stands(self, probe: Probe, attack: str, fits: Fits, page: Shown, *nothing: str) -> bool:
        """The closing repeats (see the module's text). Our page comes first, so no side leaves it out."""
        def absent(out: Any) -> bool:
            return not fits(out)

        def ours(out: Any) -> bool:
            return page.fits(out) and not fits(out)
        return await probe.proves(lambda: (attack, fits), lambda: (page.url, ours),
                                  *((lambda address=address: (address, absent)) for address in nothing),
                                  order=out_of_step(probe.repeats))

    @staticmethod
    def room(probe: Probe, what: str) -> bool:
        """Whether one more request may be made; what is left out is named."""
        if probe.sent < probe.limit:
            return True
        probe.untested.append(f"{what}: the limit of {probe.limit} requests an input was reached")
        return False


def without(address: str, body: str | None) -> str:
    """The answer without the address we sent, in every common spelling."""
    return "\n".join(text.replace(address, " ") for text in texts(body))


__all__ = ["MAX_REQUESTS", "ReachLeg", "Shown", "WRITES_NEEDED", "without"]
