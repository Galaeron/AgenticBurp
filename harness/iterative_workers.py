"""Several iterative agents at once, inside one worklist sweep.

`concurrency.max_parallel_iterative` (1) is how many endpoints one sweep lets agents
work on at a time. With 1 there is no pool: the sweep is the loop it has always been,
and every function here does nothing. With more, `sweep` starts up to that many probes
and keeps what one agent at a time took for granted:

- one endpoint has one worker: a node whose endpoint is being worked on waits for it, so
  a repeat is judged on a finished probe;
- a proof is alone. `proof` waits for the agents' sends in flight and holds the next ones
  back until it is done, so a proof by delay, a once-in-a-run mark, a write and its
  restore meet the target as they do with one agent;
- the last tokens of the effort budget go to one call: `model_call` admits a call beside
  others only while the budget covers them all (the request budget is atomic on its own);
- a worker that fails ends its endpoint only.

Pace, request budget, listed accounts and the breaker belong to the run and are shared.
"""
from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator
from contextvars import ContextVar
from typing import Any

log = logging.getLogger("harness.iterative_workers")

__all__ = ["WorkerPool", "agent_send", "current", "endpoint_key", "model_call", "proof", "sweep"]

# The pool of the sweep this task belongs to, and whether this task already holds the proof turn.
_POOL: ContextVar["WorkerPool | None"] = ContextVar("iterative_worker_pool", default=None)
_HOLDS: ContextVar[bool] = ContextVar("iterative_proof_turn", default=False)


class WorkerPool:
    """The turns and the model calls the workers of one sweep share."""

    def __init__(self, workers: int):
        self.workers = max(1, int(workers))
        self._changed = asyncio.Condition()
        self._sending = 0           # agents' own sends in flight
        self._proving = False
        self._proofs_waiting = 0    # a waiting proof goes before the next agent send
        self._calls: list[int] = []     # the estimate of each model call in flight

    @contextlib.asynccontextmanager
    async def _proof(self) -> AsyncIterator[None]:
        async with self._changed:
            self._proofs_waiting += 1
            try:
                await self._changed.wait_for(lambda: not self._proving and not self._sending)
                self._proving = True
            finally:
                self._proofs_waiting -= 1
                self._changed.notify_all()
        token = _HOLDS.set(True)
        try:
            yield
        finally:
            _HOLDS.reset(token)
            self._proving = False
            await self._wake()

    @contextlib.asynccontextmanager
    async def _send(self) -> AsyncIterator[None]:
        async with self._changed:
            await self._changed.wait_for(lambda: not self._proving and not self._proofs_waiting)
            self._sending += 1
        try:
            yield
        finally:
            self._sending -= 1
            await self._wake()

    async def _wake(self) -> None:
        # Shielded: a cancelled worker must still wake the others.
        async def wake() -> None:
            async with self._changed:
                self._changed.notify_all()
        await asyncio.shield(asyncio.ensure_future(wake()))

    @contextlib.asynccontextmanager
    async def _model_call(self, budget: Any) -> AsyncIterator[tuple[bool, str]]:
        from harness.effort import CallKind
        async with self._changed:
            while True:
                allowed, reason = budget.allow()
                left = budget.remaining
                estimate = max(1, int(budget.ledger.average_tokens(CallKind.ESCALATION)))
                # Alone, a call is admitted as with one agent; so is one past a limit the operator lifted.
                if not allowed or not self._calls or left is None or budget.exhausted() \
                        or sum(self._calls) + estimate <= left:
                    break
                await self._changed.wait()
            if allowed:
                self._calls.append(estimate)
        try:
            yield allowed, reason
        finally:
            if allowed:
                self._calls.remove(estimate)
                await self._wake()


def current() -> WorkerPool | None:
    return _POOL.get()


@contextlib.asynccontextmanager
async def proof() -> AsyncIterator[None]:
    """Alone at the target, as far as the sweep's agents go. Nested turns are one turn."""
    pool = _POOL.get()
    if pool is None or _HOLDS.get():
        yield
        return
    async with pool._proof():
        yield


@contextlib.asynccontextmanager
async def agent_send() -> AsyncIterator[None]:
    """One send an agent chose: it waits while a proof runs."""
    pool = _POOL.get()
    if pool is None or _HOLDS.get():
        yield
        return
    async with pool._send():
        yield


@contextlib.asynccontextmanager
async def model_call(budget: Any) -> AsyncIterator[tuple[bool, str]]:
    """(allowed, reason) of the effort budget for one model call of an agent, held for the
    length of the call. Without a pool this is `budget.allow()`."""
    pool = _POOL.get()
    if budget is None:
        yield True, ""
    elif pool is None:
        yield budget.allow()
    else:
        async with pool._model_call(budget) as answer:
            yield answer


def endpoint_key(node: dict) -> tuple[str, str]:
    from harness.engagement import normalize_path
    return str(node.get("method") or "GET").upper(), normalize_path(str(node.get("path") or "/"))


class _Running:
    """The probes of one sweep that are going on, by endpoint."""

    def __init__(self, sweep_: Any, pool: WorkerPool):
        self.sweep, self.pool = sweep_, pool
        self.jobs: dict[tuple[str, str], asyncio.Task] = {}
        self.stopped = False

    def _may_start(self, key: tuple[str, str]) -> bool:
        if len(self.jobs) >= self.pool.workers or key in self.jobs:
            return False
        guard = self.sweep.iterative_guard
        # The streak that ends the probing counts finished probes: never start one more than it allows.
        return not (guard is not None and guard.counting and not guard.tripped and self.jobs
                    and guard.streak + len(self.jobs) >= guard.cfg.unconfirmed_streak)

    async def room_for(self, key: tuple[str, str]) -> None:
        while not self.stopped and not self._may_start(key):
            await self.one_ends()

    async def one_ends(self) -> None:
        done, _ = await asyncio.wait(self.jobs.values(), return_when=asyncio.FIRST_COMPLETED)
        for key in [k for k, job in self.jobs.items() if job in done]:
            self.stopped = self.jobs.pop(key).result() or self.stopped

    def start(self, key: tuple[str, str], started: Any) -> None:
        self.jobs[key] = asyncio.ensure_future(self._guarded(started))

    async def _guarded(self, started: Any) -> bool:
        try:
            return bool(await self.sweep.finish(started))
        except Exception as e:  # boundary: one worker's failure ends its endpoint only
            log.warning("iterative worker on %s failed: %s", started.plan.node.get("path"), type(e).__name__)
            self.sweep._errored(started.plan, started.specialty, e, started.precondition_findings, [])
            return False

    async def all_end(self) -> None:
        while self.jobs:
            await self.one_ends()


async def sweep(sweep_: Any, workers: int) -> None:
    """Both passes of `sweep_` (worklist_investigator._WorklistSweep) with `workers`
    agents at once. Plans and shape-driven legs stay in this task, one after another."""
    pool = WorkerPool(workers)
    token = _POOL.set(pool)
    running = _Running(sweep_, pool)

    async def take_up(key: tuple[str, str], started: Any) -> None:
        if isinstance(started, bool):       # settled without an agent
            running.stopped = running.stopped or started
        elif started.specialty is None or not started.runs_agent:
            running.stopped = await sweep_.finish(started) or running.stopped
        else:
            running.start(key, started)

    try:
        for node in sweep_.nodes():
            key = endpoint_key(node)
            await running.room_for(key)
            if running.stopped:
                break
            plan = sweep_.plan(node)
            if plan is not None:
                await take_up(key, await sweep_.begin(plan))
            if running.stopped:
                break
        await running.all_end()
        for plan, probe in ([] if running.stopped else list(sweep_.later)):
            key = endpoint_key(plan.node)
            await running.room_for(key)
            if running.stopped:
                break
            started = sweep_.begin_later(plan, probe)
            if started is not None:
                await take_up(key, started)
            if running.stopped:
                break
        await running.all_end()
    finally:
        for job in running.jobs.values():
            job.cancel()
        await asyncio.gather(*running.jobs.values(), return_exceptions=True)
        _POOL.reset(token)
