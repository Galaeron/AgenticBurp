"""Deadline-based waits for tests (refactor item 9).

A fixed-step poll (`for _ in range(50): ...; sleep(0.01)`) gives up after a number
of tries, so a loaded test process (a job finishing through off-loop store reads,
item 17) fails it while an idle one passes. These wait against a wall-clock
deadline instead, checking often, and return the predicate's last value: the
caller asserts on it, so a timeout fails with the caller's own message.
"""
from __future__ import annotations

import asyncio
import time
from typing import Callable, TypeVar

T = TypeVar("T")

DEFAULT_TIMEOUT = 15.0


def wait_until(predicate: Callable[[], T], *, timeout: float = DEFAULT_TIMEOUT,
               interval: float = 0.01) -> T:
    """Call `predicate` until it returns a truthy value or `timeout` seconds pass;
    return its last value."""
    deadline = time.monotonic() + timeout
    while True:
        value = predicate()
        if value or time.monotonic() >= deadline:
            return value
        time.sleep(interval)


async def await_until(predicate: Callable[[], T], *, timeout: float = DEFAULT_TIMEOUT,
                      interval: float = 0.01) -> T:
    """wait_until() for a coroutine: yields to the event loop between checks."""
    deadline = time.monotonic() + timeout
    while True:
        value = predicate()
        if value or time.monotonic() >= deadline:
            return value
        await asyncio.sleep(interval)
