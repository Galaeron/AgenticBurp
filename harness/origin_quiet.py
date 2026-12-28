"""One request in flight per origin while a proof by delay runs.

Every transport send counts itself in with `entered`. `quiet` takes an origin when nothing
is in flight to it, and until it is given back only the holder's own sends go out: another
request, of any run in this process, would lengthen the times being compared and would
meet a target one of whose workers is held. A burst (a race check) counts as one entry for
its whole length (`together`), so the two never overlap.

An origin is taken only when it is idle and nothing waits for that inside a send, so a
sender never waits for a holder that waits for it. Tools that send on their own (sqlmap in
its container, a browser) are not seen here.

The state is process-wide and guarded by a threading lock that is never held across an
await, so it holds for every event loop and thread.
"""
from __future__ import annotations

import asyncio
import contextlib
import threading
import time
from collections import Counter
from collections.abc import AsyncIterator, Callable
from contextvars import ContextVar
from typing import Any

from harness import scope_lock

__all__ = ["RunCancelled", "entered", "quiet", "together"]

_POLL_S = 0.02
_lock = threading.Lock()
_in_flight: Counter[str] = Counter()
_holders: dict[str, object] = {}
# The hold this task (and what it starts) sends under: a session check that one of the
# case's own answers sets off must not wait for the case.
_mine: ContextVar[object | None] = ContextVar("origin_quiet_hold", default=None)


class RunCancelled(Exception):
    """The run was cancelled while a send waited; `sent` says whether it had left."""

    def __init__(self, message: str, *, sent: bool = False) -> None:
        super().__init__(message)
        self.sent = sent


def _enter(origin: str) -> bool:
    with _lock:
        holder = _holders.get(origin)
        if holder is not None and holder is not _mine.get():
            return False
        _in_flight[origin] += 1
        return True


def _leave(origin: str) -> None:
    with _lock:
        _in_flight[origin] -= 1
        if _in_flight[origin] <= 0:
            del _in_flight[origin]


@contextlib.asynccontextmanager
async def entered(origin: str, cancelled: Callable[[], bool] = lambda: False) -> AsyncIterator[None]:
    """Count one send (or one burst) to `origin`, after waiting out another's hold.
    RunCancelled when `cancelled()` becomes true while it waits."""
    while not _enter(origin):
        if cancelled():
            raise RunCancelled("the run was cancelled while the send waited for a proof by delay to end")
        await asyncio.sleep(_POLL_S)
    try:
        yield
    finally:
        _leave(origin)


@contextlib.asynccontextmanager
async def together(run: Any, url: str) -> AsyncIterator[None]:
    """Count a whole burst to `url`'s origin as one entry, so that no hold begins between
    its copies. A run cancelled while it waits goes on uncounted: each copy is then refused
    by the send's own check. No run, or an unreadable address: nothing to wait for."""
    parsed = scope_lock.parse_scope_url(url)
    cancel = getattr(run, "cancel", None)
    if parsed is None or cancel is None:
        yield
        return
    async with contextlib.AsyncExitStack() as stack:
        with contextlib.suppress(RunCancelled):
            await stack.enter_async_context(entered(parsed.origin, lambda: bool(cancel.cancelled)))
        yield


@contextlib.asynccontextmanager
async def quiet(origin: str, *, wait_seconds: float,
                cancelled: Callable[[], bool] = lambda: False) -> AsyncIterator[bool]:
    """Hold `origin` for the block. Yields False, holding nothing, when it did not fall
    idle within `wait_seconds` or the run was cancelled first."""
    mark, deadline = object(), time.monotonic() + wait_seconds
    while True:
        with _lock:
            held = origin not in _holders and not _in_flight[origin]
            if not _in_flight[origin]:
                del _in_flight[origin]
            if held:
                _holders[origin] = mark
        if held or cancelled() or time.monotonic() >= deadline:
            break
        await asyncio.sleep(_POLL_S)
    if not held:
        yield False
        return
    token = _mine.set(mark)
    try:
        yield True
    finally:
        _mine.reset(token)
        with _lock:
            del _holders[origin]
