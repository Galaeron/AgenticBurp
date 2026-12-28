"""How fast this machine is now, for tests that say how long a text may take.

A limit in seconds alone fails on a slow or busy build machine although nothing got slower. `allowance`
stretches it by how much longer a fixed piece of the same kind of work takes than it did on the machine the limits
were set on, at most MOST times. A pattern that goes over a text again and again takes
hundreds of times longer, so it still fails.
"""
from __future__ import annotations

import re
import time

REFERENCE_SECONDS = 0.11
MOST = 4.0
_WORK = re.compile(r"\b(?:[A-Z][a-z]+\d|token|[a-f0-9]{12,}|key)\s*[:=]\s*\S+")
_TEXT = "a sentence of ordinary words, page 12, 3f2504e04f89 and token: none; " * 100_000


def _work() -> float:
    started = time.process_time()
    _WORK.sub(lambda m: m[0].upper(), _TEXT)
    return time.process_time() - started


def allowance(seconds: float) -> float:
    """`seconds` on the reference machine, in this machine's time. Never less than `seconds`."""
    return seconds * min(MOST, max(1.0, min(_work() for _ in range(3)) / REFERENCE_SECONDS))
