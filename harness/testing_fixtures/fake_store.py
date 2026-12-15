"""A temporary store (refactor item 9): the harness store pointed at a fresh
database in a temporary folder, with the event-loop guard on, for one test.

    db_path = temp_store(self)                    # setUp
    db_path = temp_store(self, loop_guard="record")

The store is put back (database path and loop guard) and the folder removed when
the test ends; writes still queued against the temporary database are drained
first (assigning store._DB_PATH does that, see store._StoreModule).

The guard (HARNESS_STORE_LOOP_GUARD, item 17) makes a store connection opened on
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
