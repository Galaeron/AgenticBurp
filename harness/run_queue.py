"""
One prioritized work queue for the whole engagement run (architecture review item 6).

The engagement grew nine run-time scheduling mechanisms, each added after a run that
failed a different way (the inventory is in the refactor's batch D HANDOFF). They are
one idea: items of work, a run-wide deadline, and rules for who may take time and
requests. `RunQueue` holds that idea once:

- an item is `(phase, kind, key)` (identity `kind/key`) with a priority, an attempt count, a `not_before`
  time and a `max_attempts` cap; `pop()` gives the highest-priority runnable item;
- the run has ONE deadline. A phase's `reserve_seconds` is the time before that
  deadline it may not use (it is kept for the phases after it), and its request
  reserve the requests earlier phases may not spend;
- `phase_deadline()` hands each sliced phase its share of the time left
  (engagement.phase_slices), and `rollover()` the slack the last sliced one left;
- `requeue()` retries an item with `attempt + 1`, budgets grown by `growth ** attempt`,
  a backoff `not_before`, and the `max_attempts` cap;
- a `share_key` with a `share_cap_seconds` is a fairness cap: one endpoint (or route
  template) cannot hold the queue past its share of time;
- work a phase did not reach is still queued: a later drain over the same queue picks
  it up, so nothing is lost when a phase ends early or late.

`RetryRounds` and `FinalPass` are the finish stage's jobs on the queue (they replace
the old retry_rounds.py and final_pass.py). `drain_job()` runs each in priority
order up to each phase's stop time. Config keys are mapped in harness/config.yaml.
"""
from __future__ import annotations

import asyncio
import math
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

__all__ = ["FINAL_STEPS", "PHASES", "FinalPass", "FinalPassConfig", "QueueItem",
           "RETRYABLE_STOPS", "ReservedBudget", "RetryLedger", "RetryRounds", "RetryRoundsConfig", "RunQueue",
           "drain_job", "finish_jobs", "is_settled", "reserve_requests", "round_budgets", "run_final_pass", "run_retry_rounds"]

# The sliceable phases of the engagement, in run order (engagement.phase_slices).
# `final_passes` is the time after the chain rounds: it is reserved, never gated.
PHASES = ("worklist", "recrawl", "capture_review", "chain_rounds", "final_passes")

# The final pass's steps, in priority order.
FINAL_STEPS = ("worklist_nodes", "drive_legs", "held_replays")

# Agent stop reasons a larger step budget or a recovered model can change. Any other
# verdict (found, refused, gave_up, no_progress, ...) is final for the run.
RETRYABLE_STOPS = frozenset({"error", "exhausted_steps"})

_MAX_FACTOR = 1e6      # growth ** attempt never overflows a budget
_WAIT_STEP = 5.0       # a wait for `not_before` checks cancellation this often


# ------------------------------------------------------------------ the queue
@dataclass
class QueueItem:
    phase: str
    kind: str
    key: str
    priority: float = 0.0
    attempt: int = 0
    not_before: float = 0.0
    max_attempts: int = 0            # 0: no cap
    share_key: str | None = None     # fairness bucket (endpoint / route template)
    requests: int = 0                # requests the item expects to spend
    payload: Any = None
    seq: int = 0

    @property
    def identity(self) -> str:
        """Stable across retries and carry-over: attempt, phase and scheduling state
        are not part of it."""
        return f"{self.kind}/{self.key}"


class RunQueue:
    def __init__(self, deadline: float | None = None, *, clock=time.monotonic,
                 phase_shares: dict | None = None, reserves: dict | None = None,
                 request_budget: int | None = None, request_reserves: dict | None = None,
                 share_cap_seconds: float | None = None, growth: float = 1.0,
                 backoff_seconds: float = 0.0):
        self.deadline = deadline
        self.clock = clock
        self.reserves = {p: max(0.0, float(s)) for p, s in (reserves or {}).items()}
        self.request_budget = request_budget
        self.request_reserves = {p: max(0, int(n)) for p, n in (request_reserves or {}).items()}
        self.requests_spent = 0
        self.share_cap_seconds = share_cap_seconds
        self.share_spent: dict[str, float] = {}
        self.growth = max(1.0, float(growth))
        self.backoff_seconds = max(0.0, float(backoff_seconds))
        self.shares: dict[str, float] = {}
        for phase, share in (phase_shares or {}).items():
            try:
                value = float(share)
            except (TypeError, ValueError):
                continue
            if phase in PHASES and value > 0:
                self.shares[phase] = value
        self.granted: dict[str, float] = {}
        self._slice_ends: dict[str, float] = {}
        self._items: list[QueueItem] = []
        self._seq = 0
        self.outcomes: dict[str, dict] = {}   # identity -> {"reason", "attempt", ...}

    @classmethod
    def from_config(cls, config: dict | None, deadline: float | None, **kwargs) -> "RunQueue":
        raw = ((config or {}).get("engagement", {}) or {}).get("phase_slices") or {}
        return cls(deadline, phase_shares=raw if isinstance(raw, dict) else {}, **kwargs)

    # -- items
    def push(self, item: QueueItem) -> QueueItem:
        self._seq += 1
        item.seq = self._seq
        self._items.append(item)
        return item

    def queued(self, phase: str | None = None) -> list[QueueItem]:
        items = [i for i in self._items if phase is None or i.phase == phase]
        return sorted(items, key=lambda i: (-i.priority, i.seq))

    def __len__(self) -> int:
        return len(self._items)

    def stop_at(self, phase: str) -> float | None:
        """The clock value `phase` stops starting work at: the run deadline less the
        phase's reserve. None: no deadline."""
        if self.deadline is None:
            return None
        return self.deadline - self.reserves.get(phase, 0.0)

    def _requests_allowed(self, item: QueueItem) -> bool:
        if self.request_budget is None or not item.requests:
            return True
        # Requests reserved for any OTHER phase are not this item's to spend.
        held = sum(n for p, n in self.request_reserves.items() if p != item.phase)
        return self.requests_spent + item.requests <= self.request_budget - held

    def open_shares(self, cap_seconds: float | None) -> dict:
        """Start a fresh fairness account (one per coverage drive) with `cap_seconds`
        per share key (None: no cap). Returns the spent-seconds dict it keeps."""
        self.share_cap_seconds = cap_seconds
        self.share_spent = {}
        return self.share_spent

    def share_exhausted(self, share_key) -> bool:
        """Whether `share_key` (an endpoint, check and maybe identity) used its share."""
        return (share_key is not None and self.share_cap_seconds is not None
                and self.share_spent.get(share_key, 0.0) >= self.share_cap_seconds)

    def charge_share(self, share_key, seconds: float) -> None:
        self.share_spent[share_key] = self.share_spent.get(share_key, 0.0) + seconds

    def _share_allowed(self, item: QueueItem) -> bool:
        return not self.share_exhausted(item.share_key)

    def runnable(self, item: QueueItem) -> bool:
        now = self.clock()
        stop = self.stop_at(item.phase)
        return (item.not_before <= now and (stop is None or now < stop)
                and self._requests_allowed(item) and self._share_allowed(item))

    def head(self, phases=None) -> QueueItem | None:
        """The highest-priority item (runnable or not) of `phases` (all when None)."""
        items = [i for i in self.queued() if phases is None or i.phase in phases]
        return items[0] if items else None

    def pop(self, phases=None) -> QueueItem | None:
        """The highest-priority runnable item, taken off the queue."""
        for item in self.queued():
            if (phases is None or item.phase in phases) and self.runnable(item):
                self._items.remove(item)
                return item
        return None

    def retire(self, item: QueueItem, reason: str, **detail) -> None:
        if item in self._items:
            self._items.remove(item)
        self.outcomes[item.identity] = {"reason": reason, "attempt": item.attempt, **detail}

    def factor(self, attempt: int) -> float:
        """Budget multiplier for `attempt` (1 = the first retry)."""
        return min(self.growth ** attempt, _MAX_FACTOR)

    def requeue(self, item: QueueItem, reason: str, *, not_before: float | None = None,
                exhausted: str = "max_attempts") -> bool:
        """Put `item` back with attempt + 1 and a backoff. False (and retired with
        `exhausted`) once it has had `max_attempts`."""
        if item.max_attempts and item.attempt + 1 >= item.max_attempts:
            self.retire(item, exhausted, last=reason)
            return False
        item.attempt += 1
        item.not_before = (not_before if not_before is not None
                           else self.clock() + self.backoff_seconds * (2 ** (item.attempt - 1))
                           if self.backoff_seconds else 0.0)
        self.outcomes[item.identity] = {"reason": reason, "attempt": item.attempt - 1}
        if item not in self._items:
            self.push(item)
        return True

    def charge(self, item: QueueItem, *, seconds: float = 0.0, requests: int = 0) -> None:
        """Account what an item spent: its share bucket's time and the run's requests."""
        if item.share_key is not None:
            self.charge_share(item.share_key, seconds)
        self.requests_spent += max(0, int(requests))

    def release_requests(self, phase: str) -> int:
        """The phase begins: its request reserve becomes spendable by it alone."""
        return self.request_reserves.pop(phase, 0)

    # -- phase slices (engagement.phase_slices)
    @property
    def active(self) -> bool:
        return self.deadline is not None and bool(self.shares)

    def deadline_for(self, phase: str, explicit: float | None = None) -> float | None:
        """The deadline `phase` must stop starting work at, decided when it begins:
        its share of the time left, the later phases' shares kept back for them.
        `explicit` (a phase's own cap) wins when earlier. Unsliced: `explicit`."""
        if not self.active or phase not in self.shares:
            return explicit
        now = self.clock()
        remaining = max(0.0, self.deadline - now)
        later = sum(self.shares[p] for p in PHASES[PHASES.index(phase):] if p in self.shares)
        sliced = now + remaining * self.shares[phase] / later
        self.granted[phase] = round(sliced - now, 3)
        self._slice_ends[phase] = sliced
        return sliced if explicit is None else min(sliced, explicit)

    phase_deadline = deadline_for

    def rollover(self) -> float:
        """Seconds the last sliced phase left unused: from now to its slice end."""
        if not self.active:
            return 0.0
        last = next((p for p in reversed(PHASES) if p in self._slice_ends), None)
        if last is None:
            return 0.0
        return max(0.0, self._slice_ends[last] - self.clock())

    def report(self) -> dict:
        return {"shares": dict(self.shares), "granted_seconds": dict(self.granted)}

    # -- running
    async def drain(self, handlers: dict, *, phases=None, cancelled=lambda: False,
                    wait_for=None, sleep=asyncio.sleep) -> dict:
        """Run queued items of `phases` in strict priority order until none is left.

        `handlers[kind](item, waited_s) -> awaitable` runs one item; it retires or
        requeues it (an item it leaves alone is retired as "done"). The head item is
        waited for (its `not_before`, and `wait_for(item)` extra seconds such as an
        open model breaker) but never past its phase's stop time. A handler that
        raises retires its item as "error" and the drain goes on.
        Items a phase did not reach (its stop time came, or the run was cancelled)
        stay queued: `carry_over` hands them to a later phase.
        Returns {phase: stopped_by} for every phase it saw: "cancelled", "deadline",
        or the reason its last item was retired with."""
        stopped: dict[str, str] = {}
        closed: set[str] = set()
        while True:
            open_items = [i for i in self.queued()
                          if (phases is None or i.phase in phases) and i.phase not in closed]
            if not open_items:
                return stopped
            item = open_items[0]
            if cancelled():
                for rest in open_items:
                    stopped.setdefault(rest.phase, "cancelled")
                return stopped
            stop = self.stop_at(item.phase)
            if stop is not None and self.clock() >= stop:
                stopped[item.phase] = "deadline"
                closed.add(item.phase)
                continue
            now = self.clock()
            extra = max(0.0, float(wait_for(item))) if wait_for else 0.0
            wait = left = max(0.0, item.not_before - now, extra)
            if stop is not None:
                wait = left = min(wait, max(0.0, stop - now))
            while left > 0 and not cancelled():
                step = min(_WAIT_STEP, left)
                await sleep(step)
                left -= step
            if cancelled() or (stop is not None and self.clock() >= stop):
                continue   # reported at the top of the loop
            self._items.remove(item)
            self.outcomes.pop(item.identity, None)
            try:
                await handlers[item.kind](item, wait - max(0.0, left))
            except Exception as e:  # one item never sinks the drain
                self.retire(item, "error", error=f"{type(e).__name__}: {e}")
            if item not in self._items:
                if item.identity not in self.outcomes:
                    self.retire(item, "done")
                stopped[item.phase] = self.outcomes[item.identity]["reason"]

    def carry_over(self, src: str, dst: str, *, priority: float | None = None) -> int:
        """Hand the items `src` left queued to the later phase `dst` (R11: drive legs
        never attempted, replays a share held). Returns how many."""
        moved = 0
        for item in self.queued(src):
            item.phase = dst
            if priority is not None:
                item.priority = priority
            moved += 1
        return moved


# ------------------------------------------------------------------ request reserves at the send
class ReservedBudget:
    """The run's request ceiling with the queue's request reserves applied at every
    send (diag 3: earlier stages spent the ceiling and the drive sent 0 of 32 legs).

    It wraps the run's RequestBudget and becomes `run_context.budget`, which the
    transport reads per send: while a phase's reserve is unreleased
    (`RunQueue.request_reserves`), a reservation that would dip into it is denied
    (and counted as denied); `RunQueue.release_requests(phase)` gives it back. With
    nothing reserved it is a pass-through. Replaces RequestBudget.hold."""

    def __init__(self, inner, queue: "RunQueue"):
        import threading
        self.inner, self.queue = inner, queue
        self._denied = 0
        self._lock = threading.Lock()

    def _held(self) -> int:
        return sum(self.queue.request_reserves.values())

    def reserve(self, n: int = 1, label: str = "") -> bool:
        with self._lock:
            left = self.inner.remaining
            if left is not None and n > left - self._held():
                self._denied += n
                return False
            return (self.inner.reserve(n, label=label) if hasattr(self.inner, "by_label")
                    else self.inner.reserve(n))

    @property
    def remaining(self):
        left = self.inner.remaining
        return None if left is None else max(0, left - self._held())

    @property
    def used(self):
        return self.inner.used

    @property
    def by_label(self):
        return self.inner.by_label

    def state(self) -> dict:
        out = dict(self.inner.state())
        out["remaining"] = self.remaining
        out["denied"] = out.get("denied", 0) + self._denied
        out["exhausted"] = bool(out.get("exhausted")) or (
            out.get("max_requests") is not None and out["denied"] > 0)
        return out

    def __getattr__(self, name):
        return getattr(self.inner, name)


def reserve_requests(queue: "RunQueue", run_context, phase: str, n: int):
    """Hold `n` of the run's unspent requests for `phase` (clamped to what is left;
    0 for an unbounded or absent budget) and route the run's sends through a
    ReservedBudget. Returns (held, the budget to use)."""
    budget = getattr(run_context, "budget", None)
    if n <= 0 or budget is None or getattr(budget, "remaining", None) is None:
        return 0, budget
    held = min(int(n), int(budget.remaining))
    queue.request_reserves[phase] = queue.request_reserves.get(phase, 0) + held
    wrapped = budget if isinstance(budget, ReservedBudget) else ReservedBudget(budget, queue)
    try:
        run_context.budget = wrapped
    except Exception:   # a stand-in run object that takes no budget: reserve nothing
        queue.request_reserves.pop(phase, None)
        return 0, budget
    return held, wrapped


# ------------------------------------------------------------------ retry rounds
@dataclass(frozen=True)
class RetryRoundsConfig:
    """engagement.retry_rounds -> the retry_rounds phase of the queue: `growth` is the
    queue's budget growth per attempt, `max_rounds` the item's max_attempts,
    `reserve_seconds` the phase's time reserve, `breaker_wait_seconds` the cap on the
    model-breaker backoff, `max_idle_rounds` when an idle item is retired."""
    enabled: bool = False
    growth: float = 2.0
    max_rounds: int = 0
    reserve_seconds: float = 300.0
    max_step_budget: int = 1024
    breaker_wait_seconds: float = 120.0
    max_idle_rounds: int = 3

    @classmethod
    def from_config(cls, config: dict | None) -> "RetryRoundsConfig":
        raw = ((config or {}).get("engagement", {}) or {}).get("retry_rounds") or {}
        if not isinstance(raw, dict):
            return cls()
        return cls(enabled=bool(raw.get("enabled", False)),
                   growth=max(1.0, float(raw.get("growth", 2.0))),
                   max_rounds=max(0, int(raw.get("max_rounds", 0))),
                   reserve_seconds=max(0.0, float(raw.get("reserve_seconds", 300.0))),
                   max_step_budget=max(1, int(raw.get("max_step_budget", 1024))),
                   breaker_wait_seconds=max(0.0, float(raw.get("breaker_wait_seconds", 120.0))),
                   max_idle_rounds=max(0, int(raw.get("max_idle_rounds", 3))))


def is_settled(outcome: dict) -> bool:
    """Whether a worklist outcome needs no more attempts in this run."""
    if outcome.get("confirmed"):
        return True
    if outcome.get("error"):
        return False
    stop = outcome.get("stop_reason")
    if stop is None:
        # No agent verdict: only the node's legs ran (its agent was over budget),
        # unless it never had an agent hypothesis at all.
        return not outcome.get("specialty")
    return stop not in RETRYABLE_STOPS


def round_budgets(base: dict, cfg: RetryRoundsConfig, round_no: int) -> dict:
    """`base` budgets scaled by `growth ** round_no`. 0 (off) stays 0, None stays None;
    step_budget is capped at max_step_budget (never below its base)."""
    factor = min(cfg.growth ** round_no, _MAX_FACTOR)

    def scale(value):
        if value is None:
            return None
        value = int(value)
        return int(math.ceil(value * factor)) if value > 0 else 0

    out = {name: scale(value) for name, value in base.items()}
    if "step_budget" in out:
        out["step_budget"] = min(out["step_budget"], max(cfg.max_step_budget, int(base["step_budget"])))
    return out


@dataclass
class RetryLedger:
    """Item outcomes of the worklist sweeps and capture reviews: what they settled and
    what they left. `wire` puts it in the worklist kwargs every sweep of the run uses."""
    outcomes: dict = field(default_factory=dict)      # node_key -> latest outcome
    legs_done: set = field(default_factory=set)       # node_keys whose legs were attempted
    review_failed: set = field(default_factory=set)   # capture keys whose model review failed
    capped: set = field(default_factory=set)          # node_keys out of steps at the cap
    step_capped: bool = False                         # the current sweep runs at the cap
    _chained: object = None

    def wire(self, worklist_kwargs: dict) -> dict:
        for key, outcome in (worklist_kwargs.get("completed") or {}).items():
            self.outcomes.setdefault(key, outcome)
        self._chained = worklist_kwargs.get("on_outcome")
        return {**worklist_kwargs, "on_outcome": self.record, "legs_done": self.legs_done}

    def record(self, key: str, outcome: dict) -> None:
        self.outcomes[key] = outcome
        if self.step_capped and outcome.get("stop_reason") == "exhausted_steps":
            self.capped.add(key)  # more steps cannot be given; the verdict stands
        if self._chained is not None:
            self._chained(key, outcome)

    def settled(self) -> dict:
        return {key: outcome for key, outcome in self.outcomes.items()
                if key in self.capped or is_settled(outcome)}

    def sweep_kwargs(self) -> dict:
        return {"completed": self.settled(), "on_outcome": self.record,
                "legs_done": self.legs_done}

    def reopen_reviews(self, seen: set) -> int:
        reopened = len(self.review_failed)
        for key in self.review_failed:
            seen.discard(key)
        self.review_failed.clear()
        return reopened


def _breaker_retry_after() -> float:
    from harness.circuit_breaker import get_ollama_circuit_breaker
    return get_ollama_circuit_breaker("ollama").seconds_until_retry()


class RetryRounds:
    """The retry-rounds job: one item ("retry_rounds", "round") requeued after each
    round with attempt + 1 (budgets grow by growth ** attempt) until it is retired
    as nothing_left / no_progress / max_rounds, or its phase hits the deadline less
    reserve_seconds. Before each round it waits for an open model breaker."""
    PHASE = "retry_rounds"
    PRIORITY = 100.0

    def __init__(self, cfg: RetryRoundsConfig, ledger: RetryLedger, *, base_budgets: dict,
                 sweep, review, reviewed: set, retry_after=None):
        self.cfg, self.ledger = cfg, ledger
        self.base_budgets, self.sweep, self.review, self.reviewed = base_budgets, sweep, review, reviewed
        self.retry_after = retry_after or _breaker_retry_after
        self.idle = 0
        self.report: dict = {"enabled": True, "growth": cfg.growth, "reserve_seconds": cfg.reserve_seconds,
                             "rounds": [], "stopped_by": None, "findings": 0, "confirmed": 0,
                             "reviews_with_findings": 0}

    def enqueue(self, queue: RunQueue) -> None:
        queue.reserves[self.PHASE] = self.cfg.reserve_seconds
        queue.push(QueueItem(self.PHASE, "retry_round", "worklist+review", priority=self.PRIORITY,
                             max_attempts=self.cfg.max_rounds))

    def wait_for(self, item: QueueItem) -> float:
        return min(max(0.0, self.retry_after()), self.cfg.breaker_wait_seconds)

    async def run(self, queue: RunQueue, item: QueueItem, waited: float) -> None:
        cfg, ledger = self.cfg, self.ledger
        round_no = item.attempt + 1
        started = queue.clock()
        stop_at = queue.stop_at(self.PHASE)
        budgets = round_budgets(self.base_budgets, cfg, round_no)
        ledger.step_capped = budgets["step_budget"] >= cfg.max_step_budget
        fresh, summary = await self.sweep(budgets, stop_at)
        for outcome in fresh:
            outcome["retry_round"] = round_no
        reopened = ledger.reopen_reviews(self.reviewed)
        review_count, review_findings = await self.review(budgets, stop_at)
        by_reason = (summary or {}).get("skipped_by_reason") or {}
        entry = {
            "round": round_no, "budgets": budgets, "waited_s": round(waited, 3),
            "ran": len(fresh),
            "settled": sum(1 for o in fresh if is_settled(o)),
            "findings": sum(len(o.get("findings_detail") or []) for o in fresh),
            "confirmed": sum(1 for o in fresh for f in o.get("findings_detail") or []
                             if f.get("confirmed")),
            "budget_exhausted": by_reason.get("budget_exhausted", 0),
            "time_budget": by_reason.get("time_budget", 0),
            "reviews_reopened": reopened, "reviewed": review_count,
            "review_failed": len(ledger.review_failed),
            "reviews_with_findings": review_findings,
            "elapsed_s": round(queue.clock() - started, 3),
        }
        self.report["rounds"].append(entry)
        for name in ("findings", "confirmed", "reviews_with_findings"):
            self.report[name] += entry[name]
        if not entry["ran"] and not entry["reviewed"] and (
                not entry["budget_exhausted"] or cfg.growth <= 1.0):
            return queue.retire(item, "nothing_left")
        progress = (entry["settled"] + entry["findings"] + entry["reviews_with_findings"]
                    + max(0, entry["reviewed"] - entry["review_failed"]))
        self.idle = 0 if progress else self.idle + 1
        if cfg.max_idle_rounds and self.idle >= cfg.max_idle_rounds:
            return queue.retire(item, "no_progress")
        queue.requeue(item, "round_done", not_before=0.0, exhausted="max_rounds")

    def finish(self, stopped: dict) -> dict:
        self.report["stopped_by"] = stopped.get(self.PHASE, self.report["stopped_by"])
        return self.report


# ------------------------------------------------------------------ final pass
@dataclass(frozen=True)
class FinalPassConfig:
    """engagement.final_pass -> the final_pass phase of the queue: `reserve_seconds`
    is the phase's time reserve (kept for finalise)."""
    enabled: bool = False
    reserve_seconds: float = 60.0

    @classmethod
    def from_config(cls, config: dict | None) -> "FinalPassConfig":
        raw = ((config or {}).get("engagement", {}) or {}).get("final_pass") or {}
        if not isinstance(raw, dict):
            return cls()
        try:
            reserve = max(0.0, float(raw.get("reserve_seconds", 60.0)))
        except (TypeError, ValueError):
            reserve = 60.0
        return cls(enabled=bool(raw.get("enabled", False)), reserve_seconds=reserve)


class FinalPass:
    """The work earlier phases left -- budget-skipped worklist nodes, drive legs never
    attempted, replays the endpoint share held -- as queued items of the final_pass
    phase, in FINAL_STEPS priority order, each run once up to the deadline less
    reserve_seconds. `steps` maps a step name to `async fn(stop_at) -> dict | None`."""
    PHASE = "final_pass"

    def __init__(self, cfg: FinalPassConfig, steps: dict):
        self.cfg, self.steps = cfg, steps
        self.t0 = None
        self.report: dict = {"enabled": True, "reserve_seconds": cfg.reserve_seconds,
                             "stop_at_s": None, "stopped_by": None, "steps": [], "skipped": []}

    def enqueue(self, queue: RunQueue) -> None:
        queue.reserves[self.PHASE] = self.cfg.reserve_seconds
        ordered = [name for name in FINAL_STEPS if name in self.steps]
        for rank, name in enumerate(ordered):
            queue.push(QueueItem(self.PHASE, "final_step", name, priority=len(FINAL_STEPS) - rank))

    def start(self, queue: RunQueue) -> None:
        if self.t0 is None:
            self.t0 = queue.clock()
            self.report["stop_at_s"] = round(queue.stop_at(self.PHASE) - self.t0, 3)

    async def run(self, queue: RunQueue, item: QueueItem, waited: float) -> None:
        self.start(queue)
        started = queue.clock()
        entry: dict = {"step": item.key, "started_s": round(started - self.t0, 3)}
        try:
            entry["result"] = await self.steps[item.key](queue.stop_at(self.PHASE))
        except Exception as e:  # the pass is a bonus -- one step never sinks the run
            entry["error"] = f"{type(e).__name__}: {e}"
        entry["elapsed_s"] = round(queue.clock() - started, 3)
        self.report["steps"].append(entry)

    def finish(self, queue: RunQueue, stopped: dict, skipped: list) -> dict:
        self.start(queue)
        self.report["stopped_by"] = stopped.get(self.PHASE, "done")
        self.report["skipped"] = skipped
        return self.report


# ------------------------------------------------------------------ drivers
def finish_jobs(config: dict | None, deadline: float | None, worklist_kwargs: dict,
                review_kwargs: dict) -> tuple:
    """The finish stage's queue jobs, set up when the run starts. With retry rounds or
    the final pass on and a deadline, one RetryLedger records what every worklist
    sweep (and, for the retry rounds, every capture review) settles; the final pass
    shares the retry rounds' ledger. Returns (retry_cfg, retry_ledger, retry_report,
    final_cfg, final_ledger, final_report, worklist_kwargs)."""
    retry_cfg = RetryRoundsConfig.from_config(config)
    retry_ledger = None
    retry_report: dict = {"enabled": False}
    if retry_cfg.enabled and deadline is None:
        retry_report = {"enabled": True, "rounds": [], "stopped_by": "no_deadline"}
    elif retry_cfg.enabled:
        retry_ledger = RetryLedger()
        worklist_kwargs = retry_ledger.wire(worklist_kwargs)
        review_kwargs["model_failed"] = retry_ledger.review_failed
    final_cfg = FinalPassConfig.from_config(config)
    final_ledger = retry_ledger
    final_report: dict = {"enabled": False}
    if final_cfg.enabled and deadline is None:
        final_report = {"enabled": True, "steps": [], "stopped_by": "no_deadline"}
    elif final_cfg.enabled and final_ledger is None:
        final_ledger = RetryLedger()
        worklist_kwargs = final_ledger.wire(worklist_kwargs)
    return retry_cfg, retry_ledger, retry_report, final_cfg, final_ledger, final_report, worklist_kwargs


def _no_deadline(report: dict) -> dict:
    report["stopped_by"] = "no_deadline"
    return report


async def drain_job(queue: RunQueue, job, *, cancelled=lambda: False, sleep=asyncio.sleep) -> dict:
    """Queue `job` (a RetryRounds or a FinalPass) on the run's queue and drain its
    phase. The finish stage drains the retry rounds, then the final pass, on the one
    queue the run built at discovery. Returns the job's report."""
    job.enqueue(queue)
    keys = [i.key for i in queue.queued(job.PHASE)]
    if isinstance(job, RetryRounds):
        handlers = {"retry_round": lambda item, waited: job.run(queue, item, waited)}
        stopped = await queue.drain(handlers, phases={job.PHASE}, cancelled=cancelled,
                                    wait_for=job.wait_for, sleep=sleep)
        return job.finish(stopped)
    job.start(queue)
    handlers = {"final_step": lambda item, waited: job.run(queue, item, waited)}
    stopped = await queue.drain(handlers, phases={job.PHASE}, cancelled=cancelled, sleep=sleep)
    ran = {s["step"] for s in job.report["steps"]}
    return job.finish(queue, stopped, [k for k in keys if k not in ran])


async def run_retry_rounds(cfg: RetryRoundsConfig, ledger: RetryLedger, *, deadline: float | None,
                           base_budgets: dict, sweep, review, reviewed: set, cancelled=lambda: False,
                           retry_after=None, clock=time.monotonic, sleep=asyncio.sleep) -> dict:
    """Retry rounds alone on a fresh queue (see RetryRounds). Returns the report."""
    job = RetryRounds(cfg, ledger, base_budgets=base_budgets, sweep=sweep, review=review,
                      reviewed=reviewed, retry_after=retry_after)
    if deadline is None:
        return _no_deadline(job.report)
    return await drain_job(RunQueue(deadline, clock=clock), job, cancelled=cancelled, sleep=sleep)


async def run_final_pass(cfg: FinalPassConfig, *, deadline: float | None, steps: dict,
                         cancelled=lambda: False, clock=time.monotonic) -> dict:
    """The final pass alone on a fresh queue (see FinalPass). Returns the report."""
    job = FinalPass(cfg, steps)
    if deadline is None:
        return _no_deadline(job.report)
    return await drain_job(RunQueue(deadline, clock=clock), job, cancelled=cancelled)
