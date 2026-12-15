"""Keep a task's cancel from being lost inside an anyio-backed call (httpx/httpcore).

The lost cancel (batch X, 2026-12-15): httpx's connection layer runs on anyio.
anyio cancels its own scopes with a native `task.cancel(<anyio message>)` and,
when such a scope exits, swallows a CancelledError whose message is its own. When
an outside `task.cancel()` (an operator's engagement stop, a review job's aclose)
reaches the task in the SAME loop tick as one of anyio's own cancels, CPython
delivers one CancelledError for both, carrying anyio's message. anyio's scope
then takes it for its own, uncancels its own requests and returns normally. The
outside request is still counted (`task.cancelling()` stays above zero) but no
exception is ever raised for it again: the engagement goes on sending. Every
connect hits this window, because anyio.connect_tcp cancels its own happy-eyeballs
task group once a connection succeeds; so does an anyio timeout that expires in
the same tick (it then raises a TimeoutError instead).

`keep_cancel()` is asyncio.timeout's own rule applied to such a call: count the
task's cancel requests before it; if more are pending afterwards and the call did
not end in a CancelledError, raise one. A request that arrived and was delivered
leaves the count where it was once its catcher uncancels it, so a call that is not
cancelled is untouched.
"""
from __future__ import annotations

import asyncio

LOST_CANCEL = "a cancel request reached the task inside an anyio call and was swallowed there"


class keep_cancel:
    """`with keep_cancel(): await <anyio-backed call>` re-raises a cancel the call
    swallowed. `lost()`, inside the block, says whether one already was (so the
    caller can close what the call opened before the CancelledError leaves)."""

    def __init__(self) -> None:
        self._task: asyncio.Task | None = None
        self._before = 0

    def __enter__(self) -> "keep_cancel":
        try:
            self._task = asyncio.current_task()
        except RuntimeError:      # no running loop: nothing to guard
            self._task = None
        self._before = self._task.cancelling() if self._task is not None else 0
        return self

    def lost(self) -> bool:
        return self._task is not None and self._task.cancelling() > self._before

    def __exit__(self, exc_type, exc, tb) -> None:
        if exc_type is not None and issubclass(exc_type, asyncio.CancelledError):
            return                # delivered: it propagates as it is
        if self.lost():
            raise asyncio.CancelledError(LOST_CANCEL) from exc
