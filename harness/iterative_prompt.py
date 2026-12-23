"""How many PRIOR ATTEMPTS each iterative_agent step prompt re-sends (R13-3);
iterative_budget.prior_attempts_block renders them.

TOK-3 already bounds the step history (a window of recent steps plus a summary
table). The attempt list was bounded only by count: 25 lines of up to ~360
characters each, about 2,200 tokens once a probe has run 25 steps on a long URL.
In r13 (job 979faca0ec90) the replies lost at the output cap came from the long
prompts: 12-15% of calls with a 4,500-8,000-token prompt filled their cap, under
1% below 4,500. So the block now also has a character budget. The newest lines
are kept; older ones are dropped whole, and the header says how many are shown.
The pre-transport duplicate check still rejects any repeat the model proposes,
so a dropped line costs at most one rejected proposal, never a resend. An attempt
counts its harness line plus its fenced request text.
"""
from __future__ import annotations

PRIOR_ATTEMPTS_WINDOW = 25      # attempt lines carried in each prompt, at most
PRIOR_ATTEMPTS_CHARS = 2400     # and at most this many characters of them (about 600 tokens)


def newest_that_fit(attempts: list, window: int, size, max_chars: int | None = None) -> list:
    """The newest `attempts` that fit both `window` and `max_chars` (`size(attempt)` is
    what one attempt adds to the prompt), oldest first. The newest one is always kept."""
    max_chars = PRIOR_ATTEMPTS_CHARS if max_chars is None else max_chars
    shown: list = []
    used = 0
    for attempt in reversed(attempts[-window:] if window > 0 else []):
        used += size(attempt)
        if shown and used > max_chars:
            break
        shown.append(attempt)
    shown.reverse()
    return shown
