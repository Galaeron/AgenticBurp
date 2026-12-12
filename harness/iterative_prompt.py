"""The PRIOR ATTEMPTS block each iterative_agent step prompt re-sends (R13-3).

TOK-3 already bounds the step history (a window of recent steps plus a summary
table). The attempt list was bounded only by count: 25 lines of up to ~360
characters each, about 2,200 tokens once a probe has run 25 steps on a long URL.
In r13 (job 979faca0ec90) the replies lost at the output cap came from the long
prompts: 12-15% of calls with a 4,500-8,000-token prompt filled their cap, under
1% below 4,500. So the block now also has a character budget. The newest lines
are kept; older ones are dropped whole, and the header says how many are shown.
The pre-transport duplicate check still rejects any repeat the model proposes,
so a dropped line costs at most one rejected proposal, never a resend.
"""
from __future__ import annotations

PRIOR_ATTEMPTS_WINDOW = 25      # attempt lines carried in each prompt, at most
PRIOR_ATTEMPTS_CHARS = 2400     # and at most this many characters of them (about 600 tokens)


def prior_attempts_block(attempts: list, duplicates: int, *,
                         window: int | None = None, max_chars: int | None = None) -> str:
    """The compact "PRIOR ATTEMPTS (do not repeat)" block: the newest attempt lines
    that fit both `window` and `max_chars` (the newest line is always shown), one
    line each with its outcome, plus the count of distinct requests tried."""
    window = PRIOR_ATTEMPTS_WINDOW if window is None else window
    max_chars = PRIOR_ATTEMPTS_CHARS if max_chars is None else max_chars
    shown: list[str] = []
    used = 0
    for attempt in reversed(attempts[-window:] if window > 0 else []):
        line = attempt.line()
        if shown and used + len(line) + 1 > max_chars:
            break
        shown.append(line)
        used += len(line) + 1
    shown.reverse()
    head = (f"PRIOR ATTEMPTS (do not repeat) -- distinct requests tried: {len(attempts)}; "
            f"duplicate proposals rejected: {duplicates}")
    if not shown:
        return head + "\n(none yet)"
    if len(shown) < len(attempts):
        head += f"; showing the last {len(shown)}"
    return head + "\n" + "\n".join(shown)
