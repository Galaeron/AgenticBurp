"""Process-wide observability counters.

The harness swallows exceptions in ~177 places. Most are legitimately defensive
-- one validator, crawl step, or advisory lookup failing must not kill a whole
run. The danger is that a swallowed exception is INVISIBLE: a run can produce
zero (or very few) findings for a concrete reason -- every agent's prompt
rejected, a validator crashing on every exchange, scope denials, the coordinator
firing all agents -- that today only appears in server logs, if at all. That is
exactly the "green tests, dead pipeline" failure mode one channel over.

This module makes those events COUNTABLE and surfaces them at /telemetry, so the
question "why did this target produce zero/few findings?" is answerable without
reading logs. It is deliberately tiny and dependency-free: a thread-safe counter
registry plus a snapshot() that composes the answer.

Invocation binding: counters are bucketed by an invocation/run id that
the caller passes (`run_id=run_context.run_id`, never an ambient
contextvar), so concurrent runs never blend each other's counts. Call sites
that name no run (most unit tests, ad-hoc scripts, server routes outside a run)
land in the "" bucket, which is what `reset()`/`snapshot()` with no run_id
operate on for backward compatibility. Passing an explicit run_id gets true
per-invocation isolation.
"""
from __future__ import annotations

import logging
import threading
from collections import Counter
from typing import Any

from harness import events as event_stream

_log = logging.getLogger("harness.telemetry")
_LOCK = threading.Lock()
_swallowed: dict[str, Counter] = {}   # run_id ("" = unscoped) -> {"site:ExcType": count, "__total__": count}
_events: dict[str, Counter] = {}      # run_id ("" = unscoped) -> {category: count}

_TOTAL = "__total__"

def record_swallowed_exception(site: str, exc: BaseException | None = None, *,
                               run_id: str = "") -> None:
    """Count one swallowed exception at `site`, in run `run_id`'s bucket ("" =
    unscoped). Never raises -- observability must not itself break the defensive
    handler it lives in."""
    try:
        key = f"{site}:{type(exc).__name__}" if exc is not None else str(site)
        event_stream.emit(str(site), "telemetry.swallowed", {"key": key}, run_id=run_id)
    except Exception:  # boundary: optional telemetry; never decides a result
        pass


def record_error(site: str, exc: BaseException, *, detail: str = "",
                 logger: logging.Logger | None = None, level: int = logging.WARNING,
                 run_id: str = "") -> None:
    """The handler side of docs/ERROR_POLICY.md: a handler that keeps going after
    an error logs it with its type and counts it in the run's telemetry, so
    "nothing found" and "this check errored" stay distinguishable. Never raises."""
    try:
        (logger or _log).log(level, "%s failed%s: %s: %s", site,
                             f" ({detail})" if detail else "", type(exc).__name__, exc)
    except Exception:  # boundary: logging inside an error handler must not raise
        pass
    record_swallowed_exception(site, exc, run_id=run_id)


def record_event(category: str, n: int = 1, *, run_id: str = "") -> None:
    """Count a diagnostic event (e.g. a scope denial, a route fallback), in run
    `run_id`'s bucket ("" = unscoped)."""
    try:
        event_stream.emit("telemetry", "telemetry.event", {"category": category, "n": n},
                          run_id=run_id)
    except Exception:  # boundary: optional telemetry; never decides a result
        pass


def _sink(event: "event_stream.Event") -> None:
    """The telemetry counters: the sink for every `telemetry.*` event."""
    with _LOCK:
        if event.kind == "telemetry.swallowed":
            bucket = _swallowed.setdefault(event.run_id, Counter())
            bucket[event.payload["key"]] += 1
            bucket[_TOTAL] += 1
        elif event.kind == "telemetry.event":
            _events.setdefault(event.run_id, Counter())[event.payload["category"]] += event.payload.get("n", 1)


event_stream.register_sink("telemetry", _sink)


def swallowed_exceptions(run_id: str | None = None) -> dict:
    with _LOCK:
        if run_id is not None:
            return dict(_swallowed.get(run_id, {}))
        merged: Counter = Counter()
        for bucket in _swallowed.values():
            merged.update(bucket)
        return dict(merged)


def events(run_id: str | None = None) -> dict:
    with _LOCK:
        if run_id is not None:
            return dict(_events.get(run_id, {}))
        merged: Counter = Counter()
        for bucket in _events.values():
            merged.update(bucket)
        return dict(merged)


def total_swallowed(run_id: str | None = None) -> int:
    return swallowed_exceptions(run_id).get(_TOTAL, 0)


def known_run_ids() -> list[str]:
    """Every run_id with recorded diagnostics (excluding the unscoped ""
    bucket), for a caller that wants to know what it can ask for."""
    with _LOCK:
        ids = set(_swallowed.keys()) | set(_events.keys())
    ids.discard("")
    return sorted(ids)


# --- Coordinator fail-open counters -------------------------------------------
# The coordinator "fails open to all agents" when routing returns nothing or
# errors -- safe for recall, but the most expensive path and, historically,
# SILENT: a routing layer quietly firing every agent on every exchange looked
# identical to healthy operation. Count it loudly (process-wide) and publish it
# to the activity feed so that state is observable, never silent.
#
# `calls` counts every routing decision (fail-open or not), so a run can
# report the fail-open RATE (count / calls), not just a bare count. A run's own dict
# (RunContext.fail_open_counters) may lack "calls"; every reader and writer tolerates that.
_FAIL_OPEN: dict[str, Any] = {"count": 0, "calls": 0, "by_reason": {}}

# Per-run fail-open counters. A RunContext entered with
# `async with` owns its own {"count": 0, "by_reason": {}} dict
# (RunContext.fail_open_counters); routing for that run names the run -- the run
# its effort budget meters (RunEffortBudget.run) -- and records there, so
# concurrent/sequential runs get independent counters. No run, or a run without
# counters: the module-global _FAIL_OPEN.
def counters_for(run=None) -> dict:
    """The counters dict that records/reports `run`'s fail-opens: the run's own
    dict when it has one, else the process-wide module global."""
    own = getattr(run, "fail_open_counters", None) if run is not None else None
    return own if isinstance(own, dict) else _FAIL_OPEN


def stats_of(counters: dict) -> dict:
    """The reported shape of one fail-open counters dict: `count` fail-opens out of
    `calls` routing decisions, `rate` = count / calls (None before any call)."""
    count = counters.get("count", 0)
    calls = counters.get("calls", 0)
    return {"count": count, "calls": calls,
            "rate": round(count / calls, 4) if calls else None,
            "by_reason": dict(counters.get("by_reason") or {})}


def fail_open_stats(run=None) -> dict:
    """Snapshot of `run`'s coordinator fail-open telemetry (its own counters when
    it has them, else the process-wide ones)."""
    return stats_of(counters_for(run))


def reset_fail_open_stats() -> None:
    """Zero the counters -- for tests, and for a per-run baseline."""
    _FAIL_OPEN["count"] = 0
    _FAIL_OPEN["calls"] = 0
    _FAIL_OPEN["by_reason"].clear()


def record_routing_call(run=None) -> None:
    """Count one routing decision for `run`: the denominator of the fail-open rate."""
    counters = counters_for(run)
    counters["calls"] = counters.get("calls", 0) + 1


def record_fail_open(mode: str, reason: str, run=None) -> dict:
    """Count one coordinator fail-open for `run` under "<mode>:<reason>"; returns
    the counters dict it recorded into."""
    counters = counters_for(run)
    counters["count"] += 1
    key = f"{mode}:{reason}"
    counters["by_reason"][key] = counters["by_reason"].get(key, 0) + 1
    return counters


def snapshot(run_id: str | None = None) -> dict:
    """Everything the "why zero/few findings?" question needs, in one place.

    Pulls the coordinator fail-open counters (the historically-silent
    "fired all agents" state) in alongside the swallowed-exception and event
    counts, so a single /telemetry read explains a disappointing run.

    With `run_id`, the snapshot is scoped to exactly that invocation --
    "scope": "run" -- and is silent about every other run. Without it, the
    snapshot aggregates every bucket this process has ever recorded --
    "scope": "process" -- and says so explicitly, plus how many distinct
    invocations contributed, so a process-wide number is never mistaken for
    one run's explanation.
    """
    swallowed = swallowed_exceptions(run_id)
    ev = events(run_id)
    fail_open = fail_open_stats()
    result = {
        "swallowed_exceptions": {
            "total": swallowed.get(_TOTAL, 0),
            "by_site": {k: v for k, v in swallowed.items() if k != _TOTAL},
        },
        "events": ev,
        "coordinator_fail_open": fail_open,
    }
    if run_id is not None:
        result["scope"] = "run"
        result["run_id"] = run_id
    else:
        result["scope"] = "process"
        result["runs_observed"] = len(known_run_ids())
        result["note"] = ("process-wide aggregate across all bound invocations plus any "
                          "unscoped call sites -- pass run_id for one invocation's own "
                          "diagnostics")
    return result


def reset(run_id: str | None = None) -> None:
    """Clear counters. With no run_id, this is the old process-wide reset (used
    by test setUp and the server's own full-reset paths); with a run_id, only
    that invocation's bucket is cleared -- a concurrent or later run is
    untouched."""
    with _LOCK:
        if run_id is None:
            _swallowed.clear()
            _events.clear()
        else:
            _swallowed.pop(run_id, None)
            _events.pop(run_id, None)
