"""The measured impact of a leg that keeps sending after its first hit.

A leg that confirms at its first hit (sqli, IDOR, cross-identity) decides its
verdict exactly as before; then, in active mode only, it tries the rest of the
candidates it already enumerated (within every existing cap) and counts how many
also hit. The count goes on the confirmed result as impact_hits of impact_trials.

The denominator is what was sent and answered. A send that a cap or the gate
refused, or that failed, ends the count: the unit then says "counted until <why>",
so a partial count never reads as the whole set. A refusal never changes the
verdict, which was decided before counting began.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass
class ImpactCount:
    """Hits of trials over one leg's candidates, and why counting stopped ("" = it did not)."""
    unit: str
    hits: int = 0
    trials: int = 0
    stopped: str = ""

    def add(self, hit: bool) -> None:
        """One candidate sent and answered; `hit` when it showed the same flaw."""
        self.trials += 1
        self.hits += int(bool(hit))

    def stop(self, reason: str) -> None:
        """A cap or the gate refused a send, or a send failed: count no further (first reason kept)."""
        if not self.stopped:
            self.stopped = reason or "a send was not answered"

    def stamp(self, result):
        """Put the count on a confirmed `result` (unchanged otherwise); returns it."""
        if getattr(result, "confirmed", False) and self.hits and self.trials >= self.hits:
            unit = self.unit + (f" (counted until {self.stopped})" if self.stopped else "")
            result.impact_hits, result.impact_trials, result.impact_unit = self.hits, self.trials, unit
        return result


async def count_rest(count: ImpactCount, rest, read, is_hit, unanswered) -> ImpactCount:
    """Count each candidate in `rest`: `read(c)` sends it (None when it went
    unanswered) and `is_hit(c, answer)` judges the answer. `unanswered()` names
    an unanswered read so far ("" when there is none); one ends the count.
    Returns `count`."""
    for cand in rest:
        if unanswered():
            count.stop(unanswered())
        if count.stopped:
            break
        answer = await read(cand)
        try:
            hit = answer is not None and bool(is_hit(cand, answer))
        except Exception as exc:  # boundary: a counting judgement never changes the verdict
            count.stop(f"a read could not be judged ({type(exc).__name__})")
            break
        if answer is not None:
            count.add(hit)
    if unanswered():
        count.stop(unanswered())
    return count


def counting_enabled(run_context: Any) -> bool:
    """Whether a leg may send past its first hit: active mode only (validators.active_enabled)."""
    gate = getattr(run_context, "gate", None)
    return bool(getattr(getattr(gate, "config", None), "active_enabled", False))
