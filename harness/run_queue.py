"""
One prioritized work queue for the whole engagement run.

The engagement's run-time scheduling rules, each added after a run that failed a
different way, are one idea: items of work, a run-wide deadline, and rules for who may take time and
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
the old retry_rounds.py and final_pass.py); `ReviewOverlap` and `IdleReview` are the
model-bound capture review as queued items (they replace review_overlap.py), and the
replays the endpoint share held are "held_replay" items carried into the final pass. `drain_job()` runs each in priority
order up to each phase's stop time. Config keys are mapped in harness/config.yaml.
"""
from __future__ import annotations

import asyncio
import functools
import logging
import math
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Awaitable, Callable

if TYPE_CHECKING:
    from harness.config_model import Settings
    from harness.config_settings import EngagementSettings

log = logging.getLogger(__name__)

__all__ = ["FINAL_STEPS", "PHASES", "FinalPass", "FinalPassConfig", "IdleReview", "QueueItem",
           "RETRYABLE_STOPS", "ReservedBudget", "RetryLedger", "RetryRounds", "RetryRoundsConfig",
           "ReviewOverlap", "RunQueue", "drain_job", "finish_jobs", "is_settled",
           "reaps_review_overlaps", "reserve_requests", "review_idle_seconds",
           "review_overlap_enabled", "review_uses_model", "round_budgets", "run_final_pass",
           "run_retry_rounds"]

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

def _settings(config: Any) -> "Settings":
    """Typed settings for `config`: a dict is merged over config.yaml's values and
    parsed strictly (a misspelt or wrong-typed key raises ConfigError)."""
    from harness import config_model
    return config_model.settings_from(config)


def _engagement(config: Any) -> "EngagementSettings":
    return _settings(config).engagement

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
                 backoff_seconds: float = 0.0, review_jobs: list | None = None):
        self.deadline = deadline
        self.clock = clock
        # The review jobs started on this queue; the engagement that owns the queue
        # passes its own list here and reaps it (reaps_review_overlaps).
        self.review_jobs: list = review_jobs if review_jobs is not None else []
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
    def from_config(cls, config, deadline: float | None, **kwargs) -> "RunQueue":
        """A queue with engagement.phase_slices as its phase shares. `config` is
        typed settings, a LoadedConfig or a config dict (parsed strictly)."""
        return cls(deadline, phase_shares=dict(_engagement(config).phase_slices), **kwargs)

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

    def of_kind(self, kind: str) -> list[QueueItem]:
        """Queued items of `kind` in any phase, in priority order."""
        return [i for i in self.queued() if i.kind == kind]

    def find(self, kind: str, key: str) -> QueueItem | None:
        return next((i for i in self._items if i.kind == kind and i.key == key), None)

    def discard(self, kind: str, key: str) -> None:
        """Take the queued item `kind/key` off the queue (no outcome is recorded)."""
        item = self.find(kind, key)
        if item is not None:
            self._items.remove(item)

    def stop_at(self, phase: str) -> float | None:
        """The clock value `phase` stops starting work at: the run deadline less the
        phase's reserve. None: no deadline."""
        if self.deadline is None:
            return None
        return self.deadline - self.reserves.get(phase, 0.0)

    def stop_phase_at(self, phase: str, at: float, *, clamp: bool = True) -> float:
        """Make `at` the stop time of `phase` (its reserve is the time after it to the
        deadline). `clamp`: never past the deadline. Returns the stop time."""
        if self.deadline is None:
            return at
        if clamp:
            at = min(at, self.deadline)
        self.reserves[phase] = self.deadline - at
        return at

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
            except Exception as e:  # boundary: one item never sinks the drain
                self.retire(item, "error", error=f"{type(e).__name__}: {e}")
            if item not in self._items:
                if item.identity not in self.outcomes:
                    self.retire(item, "done")
                stopped[item.phase] = self.outcomes[item.identity]["reason"]

    def carry_over(self, src: str, dst: str, *, priority: float | None = None) -> int:
        """Hand the items `src` left queued to the later phase `dst` (drive legs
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
    nothing reserved it is a pass-through. Replaced the old RequestBudget.hold (deleted)."""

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
    except Exception:  # boundary: stand-in run object that takes no budget: reserve nothing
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
    def from_config(cls, config) -> "RetryRoundsConfig":
        """engagement.retry_rounds from typed settings, a LoadedConfig or a
        config dict (parsed strictly)."""
        raw = _engagement(config).retry_rounds
        return cls(enabled=raw.enabled,
                   growth=max(1.0, float(raw.growth)),
                   max_rounds=max(0, raw.max_rounds),
                   reserve_seconds=max(0.0, float(raw.reserve_seconds)),
                   max_step_budget=max(1, raw.max_step_budget),
                   breaker_wait_seconds=max(0.0, float(raw.breaker_wait_seconds)),
                   max_idle_rounds=max(0, raw.max_idle_rounds))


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


def _breaker_retry_after(run=None) -> float:
    """Seconds until the breaker that governs `run`'s model calls lets one through."""
    from harness.circuit_breaker import ollama_breaker_for
    return ollama_breaker_for(run).seconds_until_retry()


class RetryRounds:
    """The retry-rounds job: one item ("retry_rounds", "round") requeued after each
    round with attempt + 1 (budgets grow by growth ** attempt) until it is retired
    as nothing_left / no_progress / max_rounds, or its phase hits the deadline less
    reserve_seconds. Before each round it waits for an open model breaker."""
    PHASE = "retry_rounds"
    PRIORITY = 100.0

    def __init__(self, cfg: RetryRoundsConfig, ledger: RetryLedger, *, base_budgets: dict,
                 sweep, review, reviewed: set, retry_after=None, handoff=None):
        self.cfg, self.ledger = cfg, ledger
        self.base_budgets, self.sweep, self.review, self.reviewed = base_budgets, sweep, review, reviewed
        self.retry_after = retry_after or _breaker_retry_after
        # Checked before each round: when it returns a reason (the iterative guard's
        # unconfirmed streak tripped), the rounds stop with that reason and the caller
        # gives the rest of the time elsewhere.
        self.handoff = handoff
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
        handed_off = self.handoff() if self.handoff is not None else None
        if handed_off:
            return queue.retire(item, handed_off)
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
    def from_config(cls, config) -> "FinalPassConfig":
        """engagement.final_pass from typed settings, a LoadedConfig or a config
        dict (parsed strictly)."""
        raw = _engagement(config).final_pass
        return cls(enabled=raw.enabled, reserve_seconds=max(0.0, float(raw.reserve_seconds)))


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
        except Exception as e:  # boundary: the pass is a bonus -- one step never sinks the run
            entry["error"] = f"{type(e).__name__}: {e}"
        entry["elapsed_s"] = round(queue.clock() - started, 3)
        self.report["steps"].append(entry)

    def finish(self, queue: RunQueue, stopped: dict, skipped: list) -> dict:
        self.start(queue)
        self.report["stopped_by"] = stopped.get(self.PHASE, "done")
        self.report["skipped"] = skipped
        return self.report


# ------------------------------------------------------------------ drivers
def finish_jobs(config, deadline: float | None, worklist_kwargs: dict,
                review_kwargs: dict) -> tuple:
    """The finish stage's queue jobs, set up when the run starts. With retry rounds or
    the final pass on and a deadline, one RetryLedger records what every worklist
    sweep (and, for the retry rounds, every capture review) settles; the final pass
    shares the retry rounds' ledger. Returns (retry_cfg, retry_ledger, retry_report,
    final_cfg, final_ledger, final_report, worklist_kwargs)."""
    settings = _settings(config)
    retry_cfg = RetryRoundsConfig.from_config(settings)
    retry_ledger = None
    retry_report: dict = {"enabled": False}
    if retry_cfg.enabled and deadline is None:
        retry_report = {"enabled": True, "rounds": [], "stopped_by": "no_deadline"}
    elif retry_cfg.enabled:
        retry_ledger = RetryLedger()
        worklist_kwargs = retry_ledger.wire(worklist_kwargs)
        review_kwargs["model_failed"] = retry_ledger.review_failed
    final_cfg = FinalPassConfig.from_config(settings)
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
                           retry_after=None, clock=time.monotonic, sleep=asyncio.sleep,
                           handoff=None) -> dict:
    """Retry rounds alone on a fresh queue (see RetryRounds). Returns the report."""
    job = RetryRounds(cfg, ledger, base_budgets=base_budgets, sweep=sweep, review=review,
                      reviewed=reviewed, retry_after=retry_after, handoff=handoff)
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


# ------------------------------------------------------------------ model-bound review jobs
# The capture review is the model-bound work of the run; the chain rounds, the coverage
# drive and the server-error pass are request-bound and make no model call.
#
# r9 (20 h, one local model): each phase was awaited in turn, so once the capture-review
# slice (`engagement.phase_slices`) ran out the model sat idle while the retry rounds
# waited: hours 13-14 sent 24k and 30k requests and made no model call, with 279 of 484
# captures unreviewed. `ReviewOverlap` keeps the review going as queued batches
# ("capture_review" items) beside the request-bound phases: the engagement waits for it
# as long as the slice allows (`hold`), then it goes on in the background until the
# coverage request reserve or the retry rounds stop it (`drain`). Each chain round's
# captures are a further batch (`extend`). ON by default (`engagement.review_overlap`),
# and only used when a model reviews the captures and the slice would cut the review
# short of its own deadline.
#
# r10 (one llama.cpp slot): the worklist's model-driven probes were done by hour 3.7 of a
# 7.8 h slice and model calls stayed at 695 while target requests grew by 24k an hour.
# `IdleReview` (`engagement.review_on_idle_seconds` > 0; OFF by default) is one
# "idle_review" item whose `not_before` is the next time the model has sat idle that
# long (harness/model_activity.py): the review starts beside the worklist and recrawl
# rounds then, stops taking captures the moment anything else asks the model for work,
# and is drained when the capture_review phase begins, which reviews what it left. A
# pause is not reported as captures left unreviewed; capture_review_limit and
# capture_review_seconds count its reviews and the phase's together; the content groups
# it reviewed carry over to the phase.
#
# Both review with the same review_captured_exchanges call, seen set, journal hooks,
# stats and error records as an inline review would. Their time bounds are hard: an
# analysis still running when one passes is cancelled and its capture stays
# unreviewed. `reaps_review_overlaps` cancels and awaits any review job an engagement
# leaves running when it returns early, raises or is cancelled.

DRAIN_REASON = "end of the request-bound phases"
ENGAGEMENT_END = "engagement end"
TIME_BUDGET = "capture review time budget"
LIMIT = "capture review limit"
NOTHING_LEFT = "nothing left to review"
MODEL_BUSY = "model busy"
REVIEW_PHASE = "capture review phase"

def review_overlap_enabled(config) -> bool:
    """engagement.review_overlap (typed settings, a LoadedConfig or a dict)."""
    return _engagement(config).review_overlap


def review_idle_seconds(config) -> float:
    """engagement.review_on_idle_seconds: how long the model must sit idle before the
    capture review starts beside the request-bound phases before it; 0 (default) off.
    A non-number raises ConfigError when the config is built."""
    value = float(_engagement(config).review_on_idle_seconds)
    return value if value > 0 else 0.0


def review_uses_model(orch) -> bool:
    """True when analyze() has a model agent to call: only then is the review
    model-bound, and worth running beside the request-bound phases."""
    try:
        return bool(orch.agent_manager.get_enabled_agents())
    except Exception:  # boundary: scheduling hint only
        return False


class _ReviewJob:
    """A background review task on the run queue: its life cycle and reaping."""
    PHASE = ""

    async def _run(self) -> None:  # each job kind runs its own loop
        raise NotImplementedError

    def __init__(self, review, *, deadline: float | None, clock, queue: RunQueue | None):
        self._review = review
        self.deadline = deadline
        self.clock = clock
        self.queue = queue if queue is not None else RunQueue(clock=clock)
        self._task: asyncio.Task | None = None
        self._wake = asyncio.Event()
        self._stop_reason: str | None = None
        self.stopped_by: str | None = None
        self.error: str | None = None
        self.reviewed = 0
        self.produced = 0

    def _launch(self, name: str) -> None:
        self._task = asyncio.create_task(self._run(), name=name)
        self.queue.review_jobs.append(self)

    async def drain(self, reason: str = DRAIN_REASON) -> None:
        """Stop taking captures; let the one in flight finish (never past the
        deadline), then make sure the task is gone."""
        task = self._task
        if task is None:
            return
        if not task.done():
            self._stop_reason = self._stop_reason or reason
            self._wake.set()
            timeout = None if self.deadline is None else max(0.0, self.deadline - self.clock())
            await asyncio.wait({task}, timeout=timeout)
            if not task.done():   # the worker's own timeout should have ended it
                task.cancel()
                await asyncio.wait({task})
        self._retrieve(task)

    async def aclose(self) -> None:
        """Cancel and await: for an engagement that ends with the review running."""
        task = self._task
        if task is None:
            return
        if not task.done():
            self._stop_reason = self._stop_reason or ENGAGEMENT_END
            task.cancel()
            await asyncio.wait({task})
        self._retrieve(task)

    def _retrieve(self, task) -> None:
        for item in self.queue.queued(self.PHASE):   # what it did not reach is not run later
            self.queue.retire(item, self.stopped_by or self._stop_reason or ENGAGEMENT_END)
        if task.cancelled():
            self.stopped_by = self.stopped_by or self._stop_reason or ENGAGEMENT_END
            return
        exc = task.exception()
        if exc is not None:
            self.error = f"{type(exc).__name__}: {exc}"

    async def _call(self, captured, deadline, **bounds) -> None:
        """One review call; a hard `deadline` cancels an analysis still running then
        (the review puts that capture back as unreviewed)."""
        if deadline is None:
            await self._review(captured, deadline=None, **bounds)
            return
        loop = asyncio.get_running_loop()
        async with asyncio.timeout_at(loop.time() + deadline - self.clock()):
            await self._review(captured, deadline=deadline, **bounds)


class ReviewOverlap(_ReviewJob):
    """The capture review as queued batches ("capture_review" items), reviewed in
    order beside the request-bound phases.

    `review(captured, *, deadline, should_stop, outcome_out)` is one
    review_captured_exchanges call over `captured` with everything else bound.
    After a cut by the review limit the next queued one runs; one cut by the deadline or a
    stop ends the review."""
    PHASE = "capture_review"

    def __init__(self, review, *, deadline: float | None, clock=time.monotonic,
                 queue: RunQueue | None = None):
        super().__init__(review, deadline=deadline, clock=clock, queue=queue)
        self._idle = asyncio.Event()
        self._pushed = 0
        self.batches = 0
        # True once hold() let the engagement go on with captures still to review.
        self.background = False

    def _push(self, captured) -> None:
        self._pushed += 1
        self.queue.push(QueueItem(self.PHASE, "review_batch", str(self._pushed), payload=captured))

    def start(self, captured) -> "ReviewOverlap":
        self._push(captured)
        self._launch("capture-review-overlap")
        return self

    @property
    def accepting(self) -> bool:
        """Still reviewing (or waiting for captures): extend() will be reviewed."""
        return self._task is not None and not self._task.done() and self._stop_reason is None

    def extend(self, captured) -> bool:
        if not self.accepting:
            return False
        self._push(captured)
        self._idle.clear()
        self._wake.set()
        return True

    async def hold(self, until: float | None) -> bool:
        """Wait while the review runs, up to `until` (a clock value): the time the
        review had to itself before. True when it has nothing left to review (or has
        ended); False when `until` came first and it goes on in the background."""
        if self._task is None:
            return True
        waiters = {self._task, asyncio.ensure_future(self._idle.wait())}
        try:
            timeout = None if until is None else max(0.0, until - self.clock())
            await asyncio.wait(waiters, timeout=timeout, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for waiter in waiters - {self._task}:
                waiter.cancel()
            await asyncio.gather(*(waiters - {self._task}), return_exceptions=True)
        done = self._task.done() or self._idle.is_set()
        if not done:
            self.background = True
            log.info("capture review: slice ended with captures left -- review continues "
                     "beside the request-bound phases")
        return done

    async def _wait_for_batch(self) -> bool:
        """Nothing queued for review: wait for the next one. False when the review ends instead."""
        self._idle.set()
        self._wake.clear()
        remaining = None if self.deadline is None else self.deadline - self.clock()
        if remaining is not None and remaining <= 0:
            self.stopped_by = TIME_BUDGET
            return False
        try:
            await asyncio.wait_for(self._wake.wait(), timeout=remaining)
        except TimeoutError:
            self.stopped_by = NOTHING_LEFT
            return False
        return True

    async def _run(self) -> None:
        while True:
            if self._stop_reason is not None:
                self.stopped_by = self.stopped_by or self._stop_reason
                return
            pending = self.queue.queued(self.PHASE)
            if not pending:
                if not await self._wait_for_batch():
                    return
                continue
            self._idle.clear()
            item = pending[0]
            outcome: dict = {}
            try:
                await self._call(item.payload, self.deadline, should_stop=lambda: self._stop_reason,
                                 outcome_out=outcome)
            except TimeoutError:
                self._count(outcome)
                self.stopped_by = TIME_BUDGET
                return
            self._count(outcome)
            self.batches += 1
            stopped = outcome.get("stopped_by")
            if stopped and stopped != LIMIT:
                self.stopped_by = stopped
                return
            self.queue.retire(item, "reviewed")

    def _count(self, outcome: dict) -> None:
        self.reviewed += int(outcome.get("reviewed") or 0)
        self.produced += int(outcome.get("produced") or 0)

    def report(self) -> dict:
        return {"background": self.background, "reviewed": self.reviewed,
                "produced": self.produced, "batches": self.batches,
                "stopped_by": self.stopped_by,
                **({"error": self.error} if self.error else {})}


class IdleReview(_ReviewJob):
    """The capture review, taken up while the model sits idle before capture_review:
    one "idle_review" item whose `not_before` is when the model will next have been
    idle `idle_seconds`.

    `review(captured, *, max_reviews, deadline, should_stop, outcome_out)` is one
    review_captured_exchanges call over `captured` with everything else bound (shared
    content groups, report_left=False). `captures()` returns the captures to review
    now (the recrawl rounds extend it). `max_reviews` is the capture_review_limit and
    `review_seconds` the capture_review_seconds (None: unbounded) this review shares
    with the capture_review pass after it; `deadline` the investigation deadline."""
    PHASE = "idle_review"

    def __init__(self, review, captures, *, idle_seconds: float, max_reviews: int,
                 deadline: float | None = None, review_seconds: float | None = None,
                 activity=None, clock=time.monotonic, queue: RunQueue | None = None):
        from harness import model_activity
        super().__init__(review, deadline=deadline, clock=clock, queue=queue)
        self._captures = captures
        self.idle_seconds = float(idle_seconds)
        self.max_reviews = int(max_reviews)
        self.review_seconds = review_seconds
        self.activity = activity if activity is not None else model_activity.ACTIVITY
        self._owner = object()     # this review's model calls (a model_activity owner)
        self._item: QueueItem | None = None
        self._watch_from: float | None = None
        self._exhausted_at: int | None = None   # the capture count when nothing was left
        self.calls = 0
        self.pauses = 0
        self.busy_seconds = 0.0      # wall time spent inside review calls
        self.first_review_at: float | None = None

    def start(self) -> "IdleReview":
        self._watch_from = self.clock()
        self._item = self.queue.push(QueueItem(self.PHASE, "idle_review", "frontier"))
        self._launch("capture-review-idle")
        return self

    async def drain(self, reason: str = REVIEW_PHASE) -> None:
        await super().drain(reason)

    def _retrieve(self, task) -> None:
        self.activity.forget(self._owner)
        super()._retrieve(task)

    @property
    def review_seconds_left(self) -> float | None:
        if self.review_seconds is None:
            return None
        return max(0.0, self.review_seconds - self.busy_seconds)

    def _idle_for(self) -> float:
        return self.activity.idle_for(exclude=self._owner, since=self._watch_from)

    def _should_stop(self) -> str | None:
        """Asked before each capture: a drain, or anyone else using the model."""
        if self._stop_reason is not None:
            return self._stop_reason
        if self._idle_for() < self.idle_seconds:
            return MODEL_BUSY
        return None

    def _bound(self, now: float | None = None) -> tuple[float | None, str | None]:
        """The deadline for a review call started at `now`, and the bound already spent."""
        if self.reviewed >= self.max_reviews:
            return None, LIMIT
        now = self.clock() if now is None else now
        deadline = self.deadline
        left = self.review_seconds_left
        if left is not None:
            deadline = now + left if deadline is None else min(deadline, now + left)
        if deadline is not None and deadline <= now:
            return deadline, TIME_BUDGET
        return deadline, None

    async def _pause(self, seconds: float) -> None:
        """Put the item's `not_before` `seconds` ahead (never past the deadline) and
        sleep until then, or until drained."""
        now = self.clock()
        if self.deadline is not None:
            seconds = min(seconds, self.deadline - now)
        if seconds <= 0:
            return
        self._item.not_before = now + seconds
        try:
            await asyncio.wait_for(self._wake.wait(), timeout=seconds)
        except TimeoutError:
            pass

    async def _run(self) -> None:
        from harness import model_activity
        with model_activity.owned_by(self._owner):
            while True:
                if self._stop_reason is not None:
                    self.stopped_by = self._stop_reason
                    return
                _, spent = self._bound()
                if spent:
                    self.stopped_by = spent
                    return
                wait = self.idle_seconds - self._idle_for()
                if wait > 0:   # the model is (or just was) working for someone else
                    await self._pause(wait)
                    continue
                captured = list(self._captures() or [])
                if self._exhausted_at is not None and len(captured) <= self._exhausted_at:
                    # Nothing new since the frontier ran dry: look again later (a recrawl
                    # round may add captures).
                    await self._pause(max(self.idle_seconds, 1.0))
                    continue
                stopped = await self._review_once(captured)
                if stopped is None:   # the frontier ran dry
                    self._exhausted_at = len(captured)
                elif stopped not in (MODEL_BUSY, LIMIT, TIME_BUDGET):
                    self.stopped_by = stopped
                    return
                if self.stopped_by is not None:
                    return
                # MODEL_BUSY pauses inside _review_once; LIMIT/TIME_BUDGET: _bound() ends it.

    async def _review_once(self, captured) -> str | None:
        """One review call over `captured`. Returns its stop reason (None: the
        frontier ran dry); sets stopped_by when a hard bound ended it."""
        outcome: dict = {}
        started = self.clock()
        # The call's time bound, from the instant its busy time starts.
        deadline, spent = self._bound(started)
        if spent:
            self.stopped_by = spent
            return spent
        if self.first_review_at is None:
            self.first_review_at = started
        try:
            await self._call(captured, deadline, max_reviews=self.max_reviews - self.reviewed,
                             should_stop=self._should_stop, outcome_out=outcome)
        except TimeoutError:
            self._count(outcome, started)
            self.stopped_by = TIME_BUDGET
            return TIME_BUDGET
        self._count(outcome, started)
        stopped = outcome.get("stopped_by")
        if stopped == MODEL_BUSY:
            self.pauses += 1
            if not outcome.get("reviewed"):
                await self._pause(self.idle_seconds)
        return stopped

    def _count(self, outcome: dict, started: float) -> None:
        self.calls += 1
        self.busy_seconds += max(0.0, self.clock() - started)
        self.reviewed += int(outcome.get("reviewed") or 0)
        self.produced += int(outcome.get("produced") or 0)

    def report(self) -> dict:
        return {"idle_seconds": self.idle_seconds, "reviewed": self.reviewed,
                "produced": self.produced, "calls": self.calls, "pauses": self.pauses,
                "busy_seconds": round(self.busy_seconds, 3),
                "first_review_after_seconds": (
                    None if self.first_review_at is None or self._watch_from is None
                    else round(self.first_review_at - self._watch_from, 3)),
                "stopped_by": self.stopped_by,
                **({"error": self.error} if self.error else {})}


def reaps_review_overlaps(fn):
    """Decorate an async engagement taking `review_jobs=`: it is given a fresh list,
    which it hands to its RunQueue (`queue.review_jobs`), so every review job started
    on that queue is cancelled and awaited when the engagement returns, raises or is
    cancelled. A list the caller passes is reaped the same way."""
    @functools.wraps(fn)
    async def wrapper(*args, **kwargs):
        if kwargs.get("review_jobs") is None:
            kwargs["review_jobs"] = []
        jobs = kwargs["review_jobs"]
        try:
            return await fn(*args, **kwargs)
        finally:
            for job in list(jobs):
                await job.aclose()
    return wrapper
