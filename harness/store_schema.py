"""Connection and schema of the harness state store.

The connect path (one-time setup per file, which runs the numbered migrations in
store_migrations), the proof read query and the event-loop guard. The DDL strings
live in store_ddl.

Part of the split of harness.store. Callers outside the store import these names from
harness.store, the facade. Other store modules import this module and read its names at
call time (`store_schema.<name>`), so a patch reaches them on the owner; the mutable state lives in
store_state.
"""
from __future__ import annotations
import asyncio
import sqlite3
import traceback
import time
import random
import os
from pathlib import Path
from harness import store_ddl
from harness import store_state
from harness import store_writer


# Concurrent first callers on a fresh on-disk DB race on schema setup: switching
# to WAL and the check-then-act migrations below all take a write lock, and SQLite
# returns SQLITE_BUSY *immediately* -- bypassing busy_timeout -- when a connection
# holding a read lock from a PRAGMA table_info() must upgrade to write while a peer
# already holds one (its deadlock-avoidance path). So busy_timeout alone does not
# save the losers; they fail fast with "database is locked" and, unclosed, go on to
# lock the DB file (a Windows teardown error in the test). The whole setup is
# idempotent (CREATE IF NOT EXISTS, guarded ALTERs, DROP/CREATE INDEX IF EXISTS,
# user_version guard), so on a lock error we close and retry: once any caller wins,
# the losers reopen an already-migrated DB and sail through.
_CONNECT_MAX_ATTEMPTS = 12
_CONNECT_RETRY_BASE_SLEEP = 0.02


def _db_identity(conn: sqlite3.Connection) -> tuple[str, tuple] | None:
    """(absolute path, file identity) for the database `conn` is open on, or None
    when it cannot be read (no file yet, in-memory, or locked mid-setup)."""
    try:
        st = os.stat(store_writer._db_path())
        version = conn.execute("PRAGMA schema_version").fetchone()[0]
    except (OSError, sqlite3.Error):
        return None
    # A creation time tells a recreated file from the original. Windows reports it
    # as st_ctime; macOS/BSD as st_birthtime. Linux has neither (st_ctime there is
    # the inode CHANGE time, which moves on every write and would make the file
    # look new on each connect); a recreated file still differs by inode or by
    # schema_version (a fresh file reads 0).
    born = (st.st_ctime_ns if os.name == "nt"
            else getattr(st, "st_birthtime_ns", None) or int(getattr(st, "st_birthtime", 0) * 1e9))
    return os.path.abspath(store_writer._db_path()), (st.st_dev, st.st_ino, born, version)


def timing_snapshot() -> dict:
    """Plain-data view of connection and snapshot-write timing."""
    with store_state._STATS_LOCK:
        connect = {k: (round(v, 3) if isinstance(v, float) else v) for k, v in store_state._CONNECT_STATS.items()}
        save = {k: (round(v, 3) if isinstance(v, float) else v) for k, v in store_state._SAVE_ENGAGEMENT_STATS.items()}
    return {**connect, "save_engagement": save}


class StoreCallOnEventLoop(RuntimeError):
    """A store connection was opened on a thread running an asyncio event loop."""


def _check_loop_guard() -> None:
    """Refuse (or record) a store connection opened on an event-loop thread.
    Async code reaches the store through asyncio.to_thread / run_in_executor, whose
    worker threads run no loop. Off unless harness.store._LOOP_GUARD is set."""
    mode = store_state._LOOP_GUARD
    if not mode:
        return
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return
    if mode == "record":
        store_state._LOOP_GUARD_HITS.append(traceback.extract_stack()[:-2])
        return
    raise StoreCallOnEventLoop(
        "store connection opened on the event-loop thread: wrap the call in asyncio.to_thread")


def _connect() -> sqlite3.Connection:
    _check_loop_guard()
    started = time.perf_counter()
    try:
        return _connect_counted()
    finally:
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        with store_state._STATS_LOCK:
            store_state._CONNECT_STATS["connects"] += 1
            store_state._CONNECT_STATS["connect_ms"] += elapsed_ms
            store_state._CONNECT_STATS["max_connect_ms"] = max(store_state._CONNECT_STATS["max_connect_ms"], elapsed_ms)


class _KeptConnection(sqlite3.Connection):
    """The store writer thread's connection: `close()` ends the write (what was not committed
    is rolled back) and leaves it open for the next queued one. Opening and closing the only
    connection of a WAL database for each write also checkpoints, syncs and deletes the log
    each time, which on Windows is slower than a scan queues writes.

    A commit on it survives this process being killed; a power failure can lose the latest
    ones (synchronous=NORMAL), which is less than the queue in memory loses. The file is
    synced when the connection closes, which is when no write is waiting."""
    identity: tuple[str, tuple] | None = None      # set once it is kept
    in_use = False      # a write that connects twice at once gets a second connection

    def close(self) -> None:
        if self.identity is None:
            super().close()
            return
        self.in_use = False
        if self.in_transaction:
            self.rollback()

    def close_file(self) -> None:
        super().close()


def _kept_connection() -> sqlite3.Connection | None:
    """The writer thread's open connection when it is still on the selected file, else None.
    The file identity is compared too: a deleted or recreated database is opened anew."""
    conn = getattr(store_state._KEPT_CONNECTION, "conn", None)
    if conn is None:
        return None
    identity = _db_identity(conn)
    if identity is not None and identity == conn.identity:
        conn.in_use = True
        return conn
    close_kept_connection()
    return None


def close_kept_connection() -> None:
    """Close this thread's kept connection, if it has one."""
    conn = getattr(store_state._KEPT_CONNECTION, "conn", None)
    store_state._KEPT_CONNECTION.conn = None
    if conn is not None:
        conn.close_file()


store_state._WRITER_IDLE_HOOKS.append(close_kept_connection)


def _keep(conn: sqlite3.Connection, identity: tuple[str, tuple] | None) -> sqlite3.Connection:
    if isinstance(conn, _KeptConnection) and identity is not None:
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.identity, conn.in_use = identity, True
        store_state._KEPT_CONNECTION.conn = conn
    return conn


def _connect_counted() -> sqlite3.Connection:
    on_writer = store_writer.running_deferred()
    if on_writer and getattr(getattr(store_state._KEPT_CONNECTION, "conn", None), "in_use", False):
        on_writer = False
    kept = _kept_connection() if on_writer else None
    if kept is not None:
        return kept
    factory = _KeptConnection if on_writer else sqlite3.Connection
    last_exc: sqlite3.OperationalError | None = None
    for attempt in range(_CONNECT_MAX_ATTEMPTS):
        conn = sqlite3.connect(store_writer._db_path(), timeout=10.0, factory=factory)
        try:
            identity = _db_identity(conn)
            if identity is not None and store_state._INITIALISED.get(identity[0]) == identity[1]:
                conn.execute("PRAGMA busy_timeout=10000")
                with store_state._STATS_LOCK:
                    store_state._CONNECT_STATS["skipped_initialisations"] += 1
                return _keep(conn, identity)
            init_started = time.perf_counter()
            _initialise_connection(conn)
            after = _db_identity(conn)
            if after is not None:
                with store_state._INIT_LOCK:
                    store_state._INITIALISED[after[0]] = after[1]
            with store_state._STATS_LOCK:
                store_state._CONNECT_STATS["initialisations"] += 1
                store_state._CONNECT_STATS["init_ms"] += (time.perf_counter() - init_started) * 1000.0
            return _keep(conn, after)
        except sqlite3.OperationalError as exc:
            conn.close()
            if "locked" not in str(exc).lower():
                raise
            last_exc = exc
            time.sleep(_CONNECT_RETRY_BASE_SLEEP * (attempt + 1) + random.random() * 0.01)
        except BaseException:
            # Setup can fail outside SQLite's OperationalError class too.
            # Ownership transfers to the caller only after successful setup.
            conn.close()
            raise
    assert last_exc is not None  # loop only exits early via return/raise
    raise last_exc


def _initialise_connection(conn: sqlite3.Connection) -> None:
    """Per-file connection setup: WAL, then the numbered migrations (store_migrations)."""
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=10000")
    from harness import store_migrations   # local: the migrations build on this module's DDL
    store_migrations.migrate(conn)


_PROOF_COLUMNS = (
    "proof_id, run_id, case_id, principal_id, request_template_id, check_id, "
    "parameter_location, parameter_name, workflow_state_id, finding_ref, validator, validator_version, "
    "verdict, executed, legacy, baseline_artifact_id, attack_artifact_id, "
    "control_artifact_ids_json, expected_invariant, observed_result, limitation, created_at"
)
# Every proof read joins its persisted policy fingerprint ("" when absent).
_PROOF_SELECT = (
    ", ".join(f"p.{col.strip()}" for col in _PROOF_COLUMNS.split(","))
    + ", COALESCE(i.policy_fingerprint, ''), COALESCE(es.evidence_source, ''),"
    " COALESCE(pa.assessment_json, '')"
    " FROM proof_records p LEFT JOIN proof_identity i"
    f" ON i.proof_id = p.proof_id AND i.identity_version = {store_ddl._PROOF_IDENTITY_VERSION}"
    " LEFT JOIN proof_evidence_source es ON es.proof_id = p.proof_id"
    " LEFT JOIN proof_assessment pa ON pa.proof_id = p.proof_id"
)


def _open_read_only(db_path) -> sqlite3.Connection:
    """A read-only connection that never creates, migrates or locks the file --
    what a verifier run against a delivered copy of the store needs."""
    _check_loop_guard()
    path = Path(db_path if db_path is not None else store_writer._db_path())
    if not path.is_file():
        raise FileNotFoundError(f"no store at {path}")
    return sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=10.0)
