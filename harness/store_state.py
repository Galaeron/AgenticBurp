"""Mutable process state of the harness state store.

Every store repository reads and rebinds this state here, as `store_state.<name>` at call
time. The facade (harness.store) shows the same names: an assignment or a patch there
(`store._DB_PATH = path`, `patch.object(store, "_LOOP_GUARD", "raise")`) is forwarded here,
and every rebinding here is copied back onto each registered mirror, so a read on either
module sees the current value.

Pointing the store at another database (rebinding `_DB_PATH`) first runs the switch hooks:
store_writer registers the drain of the writes queued against the current database, so none
lands after the switch -- in a file a test is about to delete, or a store being closed.
"""
from __future__ import annotations
import os
import sys
import threading
import types
from pathlib import Path
from typing import Any, Callable

# The database every repository connects to (tests point it at a temp file).
_DB_PATH = Path(__file__).parent / "harness_state.db"
# Store selection; store_layout.select_engagement_store rebinds these.
_ACTIVE_ENGAGEMENT = ""
_ACTIVE_STORE_PATH: Path | None = None
_LEGACY_DB_PATH = Path(_DB_PATH)
_HELD_STORE_LOCK = None   # open engagement.lock of the selected store, held while selected

# The connection setup (store_schema._initialise_connection) is about 58 statements,
# several of them write-lock takers (+0.33 ms per connection). This process runs it once
# per database file. The key is the absolute path plus the file's identity after setup --
# (st_dev, st_ino, st_ctime_ns) so a deleted or recreated file never matches, and PRAGMA
# schema_version so any DDL since (a table dropped by a test, a migration by another
# process) makes the next connect run the idempotent setup again. busy_timeout is per
# connection and is set every time; WAL mode persists in the file.
_INITIALISED: dict[str, tuple] = {}
_INIT_LOCK = threading.Lock()
_STATS_LOCK = threading.Lock()
_CONNECT_STATS = {"connects": 0, "initialisations": 0, "skipped_initialisations": 0,
                  "connect_ms": 0.0, "init_ms": 0.0, "max_connect_ms": 0.0}
_SAVE_ENGAGEMENT_STATS = {"calls": 0, "bytes": 0, "ms": 0.0, "max_bytes": 0, "max_ms": 0.0}
_ENGAGEMENT_WRITE = threading.local()   # bytes of the snapshot _write_engagement just stored
# A store connection opened on a thread that is running an asyncio event loop blocks
# every coroutine of that loop for the length of the SQLite call. The guard in
# store_schema._connect checks it: "" off (production), "raise" (tests), "record"
# (append the call stack to _LOOP_GUARD_HITS, to survey a code path).
_LOOP_GUARD = os.environ.get("HARNESS_STORE_LOOP_GUARD", "")
_LOOP_GUARD_HITS: list = []
# Write-behind (store_writer): the single store writer thread, created on first use; the
# database a deferred write captured, set on the writer thread while it runs.
_WRITE_BEHIND = None
_WRITE_BEHIND_LOCK = threading.Lock()
_DB_OVERRIDE = threading.local()
_DEFERRED_WRITE_STATS = {"queued": 0, "failed": 0}
_DEFERRED_PENDING = {"writes": 0}   # queued and not finished; the writer keeps its connection until 0
_KEPT_CONNECTION = threading.local()   # .conn: the store writer thread's open connection
_LOOP_WAITERS: dict = {}   # event loop -> {"pending", "active"}: see store_writer._hold_loop_open
# Blobs stored under the "flag" policy that the redactors would still change.
_UNREDACTED_BLOB_FLAGS = 0

STATE_NAMES = frozenset({
    "_DB_PATH", "_ACTIVE_ENGAGEMENT", "_ACTIVE_STORE_PATH", "_LEGACY_DB_PATH", "_HELD_STORE_LOCK",
    "_INITIALISED", "_INIT_LOCK", "_STATS_LOCK", "_CONNECT_STATS", "_SAVE_ENGAGEMENT_STATS",
    "_ENGAGEMENT_WRITE", "_LOOP_GUARD", "_LOOP_GUARD_HITS", "_WRITE_BEHIND", "_WRITE_BEHIND_LOCK",
    "_DB_OVERRIDE", "_DEFERRED_WRITE_STATS", "_DEFERRED_PENDING", "_KEPT_CONNECTION", "_LOOP_WAITERS", "_UNREDACTED_BLOB_FLAGS",
})

# Callables run before `_DB_PATH` is rebound (store_writer adds its drain).
_DB_SWITCH_HOOKS: list[Callable[[], Any]] = []
# Callables the store writer runs when no write is waiting (store_schema closes its connection).
_WRITER_IDLE_HOOKS: list[Callable[[], Any]] = []
# Namespaces (the facade's globals) that show the state; each rebinding is copied there.
_MIRRORS: list[dict] = []


def add_mirror(namespace: dict) -> None:
    """Copy the current state into `namespace` and keep it current from now on."""
    namespace.update({name: globals()[name] for name in STATE_NAMES})
    _MIRRORS.append(namespace)


class _StateModule(types.ModuleType):
    def __setattr__(self, name, value):
        if name == "_DB_PATH":
            for hook in self.__dict__.get("_DB_SWITCH_HOOKS", ()):
                hook()
        super().__setattr__(name, value)
        if name in STATE_NAMES:
            for mirror in self.__dict__.get("_MIRRORS", ()):
                mirror[name] = value


sys.modules[__name__].__class__ = _StateModule
