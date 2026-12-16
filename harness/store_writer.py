"""Write-behind queue of the harness state store (review item 17).

Pipeline stages are coroutines, but several of them record evidence through
synchronous helpers (evidence_ledger.emit, the run context's request/response
blobs) that cannot await. Each such call used to open SQLite on the event-loop
thread and stall every other coroutine for the length of the write.

A store write that is append-only and whose result the caller does not read
back at once can instead be queued here: `defer_write` runs it on ONE store
writer thread, in submission order (the ledger hash chain depends on order),
against the database that was selected when it was queued. A write takes
everything it needs by argument (the ledger's LedgerAttribution, G part 8); it
runs in the writer thread's own context, not the caller's. Every reader of the
deferred tables calls `drain_deferred_writes()` first, so a reader on any other
thread sees every write queued before it.

Part of the ARC-9 split of harness.store: import these names from harness.store.
The facade owns the mutable state (`_WRITE_BEHIND*`, `_DB_OVERRIDE`).
"""
from __future__ import annotations
import asyncio
import concurrent.futures
import logging
import threading

_WRITER_THREAD_NAME = "harness-store-writer"


def on_event_loop() -> bool:
    """True when this thread is running an asyncio event loop."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return False
    return True


def _db_path():
    """The database this thread connects to: the path a deferred write captured
    when it was queued, else the store's current _DB_PATH."""
    return getattr(_store._DB_OVERRIDE, "path", None) or _store._DB_PATH


def _writer() -> concurrent.futures.ThreadPoolExecutor:
    with _store._WRITE_BEHIND_LOCK:
        if _store._WRITE_BEHIND is None:
            # One worker: deferred writes run strictly in submission order.
            # ThreadPoolExecutor joins its worker at interpreter exit, so queued
            # writes are not lost on a clean shutdown.
            _store._WRITE_BEHIND = concurrent.futures.ThreadPoolExecutor(
                max_workers=1, thread_name_prefix=_store._WRITER_THREAD_NAME)
        return _store._WRITE_BEHIND


def _run_deferred(db_path, fn, args, kwargs, on_error):
    _store._DB_OVERRIDE.path = db_path
    try:
        return fn(*args, **kwargs)
    except Exception as exc:  # boundary: logged
        with _store._STATS_LOCK:
            _store._DEFERRED_WRITE_STATS["failed"] += 1
        if on_error is not None:
            try:
                on_error(exc)
            except Exception:  # boundary: the failure is already counted; the on_error hook must not raise
                pass
        else:
            logging.getLogger("harness.store").warning("deferred store write %s failed (%s)", getattr(fn, "__name__", fn),
                         type(exc).__name__)
        return None
    finally:
        _store._DB_OVERRIDE.path = None


def defer_write(fn, *args, on_error=None, **kwargs) -> concurrent.futures.Future:
    """Queue `fn(*args, **kwargs)` on the store writer thread and return at once.

    The write runs against the database selected now; it gets nothing from the
    caller's context (no ContextVar is carried), only its arguments. A failure
    is counted and passed to `on_error(exc)` (logged when None); it is never
    raised to the caller, who has already moved on. Queued from an event loop,
    the loop does not finish (asyncio.run, a server's shutdown) before the
    write has run: see _hold_loop_open."""
    db_path = _store._db_path()
    with _store._STATS_LOCK:
        _store._DEFERRED_WRITE_STATS["queued"] += 1
    future = _store._writer().submit(_store._run_deferred, db_path, fn, args, kwargs, on_error)
    _store._hold_loop_open()
    return future


def _hold_loop_open() -> None:
    """Keep the running loop's default executor busy until the writes queued from
    this loop have run. asyncio.run (and loop.shutdown_default_executor) joins
    that executor before returning, so a caller that leaves the loop and then
    reads, copies or deletes the database finds every write in it. One waiter per
    loop at a time; it drains the queue until no write was queued meanwhile."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    with _store._WRITE_BEHIND_LOCK:
        state = _store._LOOP_WAITERS.setdefault(loop, {"pending": 0, "active": False})
        state["pending"] += 1
        if state["active"]:
            return
        state["active"] = True
    try:
        loop.run_in_executor(None, _store._loop_waiter, loop, state)
    except RuntimeError:            # the loop is already shutting its executor down
        with _store._WRITE_BEHIND_LOCK:
            state["active"] = False


def _loop_waiter(loop, state: dict) -> None:
    while True:
        _store.drain_deferred_writes(timeout=None)
        with _store._WRITE_BEHIND_LOCK:
            if not state["pending"]:
                state["active"] = False
                _store._LOOP_WAITERS.pop(loop, None)
                return
            state["pending"] = 0


def drain_deferred_writes(timeout: float | None = 30.0) -> None:
    """Block until every write queued before this call has run. A no-op on the
    writer thread itself (it would wait on itself) and when nothing was queued."""
    executor = _store._WRITE_BEHIND
    if executor is None or threading.current_thread().name.startswith(_store._WRITER_THREAD_NAME):
        return
    try:
        executor.submit(lambda: None).result(timeout=timeout)
    except RuntimeError:        # executor shut down: nothing left to wait for
        return


def write_or_defer(fn, *args, on_error=None, **kwargs):
    """Run `fn` now off the event loop; on an event-loop thread, queue it instead.
    Returns fn's result when run now, None when queued."""
    if _store.on_event_loop():
        _store.defer_write(fn, *args, on_error=on_error, **kwargs)
        return None
    return fn(*args, **kwargs)


# The facade, bound last (see store_schema).
from harness import store as _store  # noqa: E402
