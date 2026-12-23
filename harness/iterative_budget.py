"""The iterative agent's prompt history, fenced and fitted to the context window (iterative-fit).

Two jobs, both for `iterative_agent._run_loop`:

1. **Request text is fenced.** The step lines, the earlier-steps table and the PRIOR
   ATTEMPTS lines show the request the harness built: the captured URL/body plus the
   model's own payload values. That text goes into ONE fenced block per section (the
   probe's `ProbeFence`), keyed by step or row; the harness wording (step numbers,
   status, length, signals, policy-refusal framing, counters) stays outside it. A
   detailed step puts its request into the block that already fences its response,
   so it costs no extra markers. One block per line would cost about 74 estimated
   tokens per line.

2. **The prompt fits the model's context window.** `fit` measures the prompt as sent
   (`prompt_budget._sent_tokens`, the passive agents' estimate) against the budget
   `prompt_budget.resolve` gives for the model (the window its server reports, else
   `ollama.num_ctx` / `prompt_budget.model_context_tokens`, else
   `prompt_budget.unknown_context_tokens`). A prompt over it is rebuilt along
   SHRINK_ORDER, a fixed sequence of caps applied one after another, until it fits.
   The caps only change how many whole steps, rows and attempt lines are shown and
   how long each response view, request text and the baseline excerpt are. The
   system prompt, the fence markers (every cut happens before `wrap`), the hypothesis
   and the policy-refusal framing of a shown line are never cut. When even the last
   shape does not fit, `fit` returns no prompt and the loop stops the probe with
   STOP_REASON instead of sending a prompt the server would truncate.
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass, replace

from harness import prompt_budget

log = logging.getLogger("harness.iterative_agent")

STOP_REASON = "context_window"
FIT_NOTE = ("\n\n[Context fit: fewer steps, rows or attempt lines, or shorter excerpts, are "
            "shown above so the prompt fits the model's context window.]")


@dataclass(frozen=True)
class Shape:
    """How much of the history one prompt shows. None = uncut."""
    detailed: int                  # latest responses shown in full
    window: int                    # latest steps shown as their own lines
    summary_rows: int              # rows of the earlier-steps table
    prior: int                     # PRIOR ATTEMPTS lines
    view_chars: int | None = None      # each detailed response view
    request_chars: int | None = None   # each request text
    baseline_chars: int | None = None  # the captured response excerpt


# The fixed shrink order. Each step caps fields of the shape before it (a cap never
# raises a value, so a smaller configured history window stays smaller); a step that
# changes nothing is skipped. The last step is the minimum prompt.
SHRINK_ORDER: tuple[tuple[str, dict], ...] = (
    ("detailed_steps", {"detailed": 1}),
    ("history_window", {"window": 4, "summary_rows": 6}),
    ("prior_attempts", {"prior": 10}),
    ("history_window", {"window": 2, "summary_rows": 3}),
    ("prior_attempts", {"prior": 5}),
    ("excerpts", {"view_chars": 600, "request_chars": 300, "baseline_chars": 200}),
    ("excerpts", {"view_chars": 240, "request_chars": 120, "baseline_chars": 80}),
    ("minimum", {"window": 1, "summary_rows": 1, "prior": 3}),
)


def _cap(shape: Shape, caps: dict) -> Shape:
    return replace(shape, **{k: v if getattr(shape, k) is None else min(getattr(shape, k), v)
                             for k, v in caps.items()})


def cut(text: object, limit: int | None) -> str:
    """`text`, cut to `limit` characters and marked when cut."""
    text = str(text or "")
    if limit is None or len(text) <= limit:
        return text
    return text[:limit] + f"...[{len(text) - limit} more characters omitted to fit the context window]"


class Unfenced:
    """A fence that wraps nothing (for rendering outside a probe, e.g. a unit test)."""
    @staticmethod
    def wrap(text: object) -> str:
        return str(text)


# --- history --------------------------------------------------------------------------

@dataclass
class StepEntry:
    """One step in the prompt's history (TOK-3): `text` is its harness line, `request`
    the request text it sent (fenced), `detail` the full response view (responses
    only) shown under `head`, and `row` (action, knob, outcome) with the payload
    `value` is what the summary table keeps once the step has left the window."""
    step: int
    text: str
    row: tuple[str, str, str]
    value: str = ""
    detail: str | None = None
    request: str = ""
    head: str = ""


def summary_table(entries: list[StepEntry], max_rows: int, fence=Unfenced) -> list[str]:
    """Steps that have left the window, one row per distinct (action, knob, outcome):
    a repeat adds to its row's count rather than a line. Only the `max_rows` rows seen
    most recently are listed; each row's knob and last value (request text) are in one
    fenced block after the table."""
    rows: dict[tuple, list] = {}
    for e in entries:
        r = rows.setdefault(e.row, [0, e.step, e.step, ""])
        r[0] += 1
        r[2] = e.step
        r[3] = e.value or r[3]
    ordered = sorted(rows.items(), key=lambda kv: kv[1][2])
    split = len(ordered) - max(0, max_rows)
    omitted, kept = ordered[:split], ordered[split:]
    lines = [f"EARLIER STEPS {entries[0].step}-{entries[-1].step} (summarised, one row per "
             "action, knob and outcome; the latest steps follow in full):",
             "row | action | outcome | steps"]
    if omitted:
        lines.append(f"(+{len(omitted)} older rows covering "
                     f"{sum(r[0] for _, r in omitted)} steps omitted)")
    knobs = []
    for i, ((action, knob, outcome), (n, first, last, value)) in enumerate(kept, 1):
        span = str(first) if first == last else f"{first}-{last}"
        lines.append(f"r{i} | {action} | {outcome} | x{n} (step {span})")
        knobs.append(f"r{i} | {knob} | {json.dumps(value) if value else '-'}")
    if knobs:
        lines += ["Knob and last value of each row (request text, fenced):",
                  fence.wrap("\n".join(knobs))]
    return lines


def render_history(history: list, shape: Shape, fence=Unfenced) -> str:
    """The prompt's history (TOK-3): the header lines (a callable one is built for
    `shape`); steps older than the latest `shape.window` as a compact table; the latest
    steps as their lines, the latest `shape.detailed` responses among them in full
    (request and response in one fenced block), and the request text of the others in
    one fenced block. Its size is bounded however many steps ran."""
    head = [item(shape) if callable(item) else item
            for item in history if not isinstance(item, StepEntry)]
    steps = [item for item in history if isinstance(item, StepEntry)]
    window = max(1, int(shape.window))
    recent, older = steps[-window:], steps[:-window]
    with_detail = [e for e in recent if e.detail is not None]
    full = {id(e) for e in with_detail[-shape.detailed:]} if shape.detailed > 0 else set()
    lines = head + (summary_table(older, shape.summary_rows, fence) if older else [])
    requests = []
    for e in recent:
        if id(e) in full:
            req = f"request: {cut(e.request, shape.request_chars)}\n" if e.request else ""
            what = "request and response" if e.request else "response"
            lines.append(f"{e.head or e.text}: {what} (fenced):\n"
                         f"{fence.wrap(req + cut(e.detail, shape.view_chars))}")
            continue
        lines.append(e.text)
        if e.request:
            requests.append(f"[step {e.step}] {cut(e.request, shape.request_chars)}")
    if requests:
        lines += ["Requests those steps sent (fenced):",
                  fence.wrap("\n".join(requests))]
    return "\n".join(lines)


def prior_attempts_block(attempts: list, duplicates: int, shape: Shape, fence=Unfenced) -> str:
    """The "PRIOR ATTEMPTS (do not repeat)" block: the last `shape.prior` distinct
    attempts that fit iterative_prompt.PRIOR_ATTEMPTS_CHARS, one harness line each with its outcome, their request text (knob, value,
    normalised target) in one fenced block, and the count of distinct requests tried."""
    from harness import iterative_prompt   # R13-3: a character budget as well as a count
    shown = iterative_prompt.newest_that_fit(
        attempts, shape.prior,
        lambda a: len(a.line()) + len(cut(a.request_text(), shape.request_chars)) + 2)
    head = (f"PRIOR ATTEMPTS (do not repeat) -- distinct requests tried: {len(attempts)}; "
            f"duplicate proposals rejected: {duplicates}")
    if not attempts:
        return head + "\n(none yet)"
    if len(shown) < len(attempts):
        head += f"; showing the last {len(shown)}"
    if not shown:
        return head
    return "\n".join([head] + [a.line() for a in shown] + [
        "What each attempt sent (fenced):",
        fence.wrap("\n".join(cut(a.request_text(), shape.request_chars) for a in shown))])


# --- context fit ----------------------------------------------------------------------

def fit(system: str, build, base: Shape, budget: "prompt_budget.PromptBudget"):
    """(user_prompt, record, tokens) within `budget`. `build(shape, fitted)` renders the
    user prompt as sent; `tokens` is the estimate of system + user. The record is None
    when the full prompt fits; the prompt is None when even the last SHRINK_ORDER shape
    does not (the record says by how much)."""
    user = build(base, False)
    original = prompt_budget._sent_tokens(system, user)
    if original <= budget.prompt_tokens:
        return user, None, original
    record = budget.record(original)
    shape, applied, total = base, [], original
    for name, caps in SHRINK_ORDER:
        new = _cap(shape, caps)
        if new == shape:
            continue
        shape = new
        applied.append(name)
        user = build(shape, True)
        total = prompt_budget._sent_tokens(system, user)
        if total <= budget.prompt_tokens:
            record.update(fitted_tokens=total, fits=True, shrunk=applied)
            return user, record, total
    record.update(fitted_tokens=total, fits=False, shrunk=applied)
    return None, record, total


class FitTally:
    """What the fit did over one probe, as `IterativeResult.prompt_fit` reports it:
    prompts measured, prompts shrunk, how often each shrink step was needed (a prompt
    counts once per step it went through), the largest prompt before and after."""

    def __init__(self) -> None:
        self.prompts = 0
        self.shrunk = 0
        self.steps: dict[str, int] = {}
        self.budget: dict = {}
        self.max_original = 0
        self.max_sent = 0
        self.depth = 0       # most SHRINK_ORDER steps one prompt went through

    def note(self, budget: "prompt_budget.PromptBudget", user: str | None,
             record: dict | None, tokens: int) -> None:
        self.prompts += 1
        self.budget = {"context_tokens": budget.context_tokens, "source": budget.source,
                       "budget_tokens": budget.prompt_tokens}
        if record is None:
            self.max_original, self.max_sent = max(self.max_original, tokens), max(self.max_sent, tokens)
            return
        self.max_original = max(self.max_original, record["original_tokens"])
        if user is not None:
            self.shrunk += 1
            self.max_sent = max(self.max_sent, tokens)
        self.depth = max(self.depth, len(record["shrunk"]))
        for name in dict.fromkeys(record["shrunk"]):
            self.steps[name] = self.steps.get(name, 0) + 1

    def to_dict(self) -> dict | None:
        if not self.prompts:
            return None
        return {**self.budget, "prompts": self.prompts, "shrunk": self.shrunk,
                "shrink_steps": dict(self.steps), "max_shrink_depth": self.depth,
                "max_original_tokens": self.max_original,
                "max_sent_tokens": self.max_sent}
