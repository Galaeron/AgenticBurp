"""A temporary store: the harness store pointed at a fresh
database in a temporary folder, with the event-loop guard on, for one test.

    db_path = temp_store(self)                    # setUp
    db_path = temp_store(self, loop_guard="record")
    setUpModule, tearDownModule = module_temp_store()   # module level

The store is put back (database path and loop guard) and the folder removed when
the test ends; writes still queued against the temporary database are drained
first (assigning store._DB_PATH does that, see store._StoreModule).

The guard (HARNESS_STORE_LOOP_GUARD) makes a store connection opened on
a thread running an asyncio event loop raise StoreCallOnEventLoop, so a test of
async code also proves it reaches the store off the loop. "record" appends the
call stacks to store._LOOP_GUARD_HITS instead; "" turns the guard off.

This replaces the per-module `store._DB_PATH = Path(tmp) / "x.db"` setUp/tearDown
pairs, which leaked the path on a setUp failure and ran without the guard.
"""
from __future__ import annotations

import shutil
import tempfile
from pathlib import Path
from typing import Any
from unittest import mock


def temp_store(test, *, loop_guard: str = "raise", name: str = "harness_state.db") -> Path:
    """Point the store at a new database for `test`'s lifetime; returns its path."""
    from harness import store
    folder = Path(tempfile.mkdtemp(prefix="harness_store_"))
    test.addCleanup(shutil.rmtree, folder, ignore_errors=True)
    db_path = folder / name
    for patcher in (mock.patch.object(store, "_DB_PATH", db_path),
                    mock.patch.object(store, "_LOOP_GUARD", loop_guard),
                    mock.patch.object(store, "_LOOP_GUARD_HITS", [])):
        patcher.start()
        test.addCleanup(patcher.stop)
    return db_path


def module_temp_store(*, name: str = "harness_state.db"):
    """(setUpModule, tearDownModule) for a module whose tests reach the store without a
    temp_store of their own: a RunContext persists its evidence-ledger events and proof
    blobs, a server route opens the exchange cache. From the module's first test to its
    last, the store and the exchange cache point at a temporary folder; the loop guard is
    left as it is.

        setUpModule, tearDownModule = module_temp_store()
    """
    patchers: list[Any] = []
    folders: list[Path] = []

    def setUpModule() -> None:
        from harness import cache, store
        folder = Path(tempfile.mkdtemp(prefix="harness_store_module_"))
        folders.append(folder)
        for patcher in (mock.patch.object(store, "_DB_PATH", folder / name),
                        mock.patch.object(cache, "_cache",
                                          cache.ExchangeCache(db_path=folder / "harness_cache.db"))):
            patcher.start()
            patchers.append(patcher)

    def tearDownModule() -> None:
        while patchers:
            patchers.pop().stop()   # restoring the store path drains writes still queued
        while folders:
            shutil.rmtree(folders.pop(), ignore_errors=True)

    return setUpModule, tearDownModule
