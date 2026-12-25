"""Store persistence.

1. Event-loop guard: a store connection opened on a thread running an asyncio
   loop raises (guard on), and the async paths fixed here (evidence_ledger.emit,
   put_evidence_blob, the investigate job's accounting) run clean under it.
2. Engagement snapshots stored as parts: real snapshots round-trip unchanged, and
   a save writes only the parts that changed.
3. Versioned migrations: a database built by origin/main c1d0db35's schema code
   (testing_fixtures/state_schema_c1d0db35.sql) migrates to the current version
   with its data intact; a newer-than-known version is refused; a failing
   migration leaves no trace; concurrent first opens apply each migration once.
"""
from __future__ import annotations

import asyncio
import contextlib
import copy
import json
import os
import shutil
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from harness import evidence_ledger, store, store_engagement, store_ledger, store_migrations, store_rows, store_schema, store_writer

_FIXTURES = Path(__file__).resolve().parent / "testing_fixtures"
_C1D0DB35_SQL = _FIXTURES / "state_schema_c1d0db35.sql"
_REAL_SNAPSHOT = _FIXTURES / "engagement_snapshot_juiceshop.json"


class _TempStore(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.mkdtemp(prefix="item17_")
        self.db = Path(self._tmp) / "state.db"
        patcher = patch.object(store, "_DB_PATH", self.db)
        patcher.start()
        self.addCleanup(shutil.rmtree, self._tmp, True)
        self.addCleanup(patcher.stop)

    def guard(self, mode="raise"):
        patcher = patch.object(store, "_LOOP_GUARD", mode)
        patcher.start()
        self.addCleanup(patcher.stop)


# ---------------------------------------------------------------------------
# 1. The event-loop guard
# ---------------------------------------------------------------------------
class LoopGuardTests(_TempStore):
    def test_a_store_call_on_the_event_loop_raises(self):
        self.guard()

        async def on_loop():
            return store.list_knowledge_notes()

        with self.assertRaises(store.StoreCallOnEventLoop):
            asyncio.run(on_loop())

    def test_control_the_same_call_off_the_loop_passes(self):
        self.guard()

        async def off_loop():
            return await asyncio.to_thread(store.list_knowledge_notes)

        self.assertEqual(asyncio.run(off_loop()), [])
        self.assertEqual(store.list_knowledge_notes(), [])     # no loop at all

    def test_control_guard_off_lets_the_blocking_call_through(self):
        self.guard("")

        async def on_loop():
            return store.list_knowledge_notes()

        self.assertEqual(asyncio.run(on_loop()), [])

    def test_record_mode_collects_the_call_site(self):
        self.guard("record")
        hits = patch.object(store, "_LOOP_GUARD_HITS", [])
        hits.start()
        self.addCleanup(hits.stop)

        async def on_loop():
            store.list_knowledge_notes()

        asyncio.run(on_loop())
        self.assertEqual(len(store._LOOP_GUARD_HITS), 1)
        self.assertTrue(any(frame.name == "on_loop" for frame in store._LOOP_GUARD_HITS[0]))

    def test_read_only_connections_are_guarded_too(self):
        store._connect().close()
        self.guard()

        async def on_loop():
            return list(store.iter_evidence_blobs(self.db))

        with self.assertRaises(store.StoreCallOnEventLoop):
            asyncio.run(on_loop())


class WriteBehindTests(_TempStore):
    """emit and put_evidence_blob are synchronous and called from coroutines: on
    the loop their writes are queued on the store writer thread."""

    def test_emit_and_blobs_from_a_coroutine_never_touch_the_loop_and_all_land(self):
        self.guard()
        ledger = evidence_ledger.EvidenceLedger()

        async def pipeline():
            owner = evidence_ledger.LedgerAttribution("eng-A")
            digests = [store.put_evidence_blob(f"body {i}".encode()) for i in range(5)]
            events = [evidence_ledger.emit(evidence_ledger.EventType.EXECUTION, "f-1", f"send {i}",
                                           ledger=ledger, attribution=owner) for i in range(20)]
            return digests, events

        digests, events = asyncio.run(pipeline())
        # asyncio.run returned: every queued write has run, in order.
        rows = store.ledger_events_for("f-1")
        self.assertEqual([r["event_id"] for r in rows], [e.event_id for e in events])
        conn = sqlite3.connect(self.db)
        try:
            owners = {row[0] for row in conn.execute("SELECT engagement_id FROM ledger_events")}
        finally:
            conn.close()
        self.assertEqual(owners, {"eng-A"}, "the caller's attribution travels with the write")
        self.assertTrue(all(store.evidence_blob_resolves(d) for d in digests))
        chain = [row for row in store.iter_ledger_chain_rows(self.db)]
        self.assertEqual(len(chain), 20)

    def test_a_write_queued_inside_a_run_carries_its_owner_not_the_run(self):
        """defer_write carries no run. A ledger write queued inside an entered run
        lands with the attribution it was given."""
        from harness import run_context as rc

        async def pipeline():
            async with rc.RunContext.create(allowed_hosts=["a.test"], config={}) as run:
                evidence_ledger.emit(evidence_ledger.EventType.EXECUTION, "f-run", "send",
                                     ledger=evidence_ledger.EvidenceLedger(),
                                     attribution=evidence_ledger.LedgerAttribution("eng-R", "alice"))
                return run

        asyncio.run(pipeline())
        conn = sqlite3.connect(self.db)
        try:
            rows = conn.execute("SELECT engagement_id, captured_principal_id FROM ledger_events "
                                "WHERE finding_ref = 'f-run'").fetchall()
        finally:
            conn.close()
        self.assertEqual(rows, [("eng-R", "alice")])

    def test_control_without_deferral_the_same_pipeline_trips_the_guard(self):
        self.guard()
        before = evidence_ledger._PERSISTENCE_FAILURES
        self.addCleanup(setattr, evidence_ledger, "_PERSISTENCE_FAILURES", before)

        async def blob():
            store.put_evidence_blob(b"body")

        async def emit():
            evidence_ledger.emit(evidence_ledger.EventType.EXECUTION, "f-1", "send",
                                 ledger=evidence_ledger.EvidenceLedger())

        with patch.object(store_writer, "write_or_defer", lambda fn, *a, on_error=None, **k: fn(*a, **k)), \
                patch.object(store, "write_or_defer", lambda fn, *a, on_error=None, **k: fn(*a, **k)):
            with self.assertRaises(store.StoreCallOnEventLoop):
                asyncio.run(blob())
            asyncio.run(emit())      # emit swallows storage errors: the event is lost
        self.assertEqual(evidence_ledger._PERSISTENCE_FAILURES, before + 1)
        self.assertEqual(store.ledger_events_for("f-1"), [])

    def test_a_deferred_write_lands_in_the_store_selected_when_it_was_queued(self):
        other = Path(self._tmp) / "other.db"
        release = threading.Event()

        async def queue_then_switch():
            store.defer_write(release.wait, 5)          # hold the writer
            store.put_evidence_blob(b"first store")
            release.set()

        asyncio.run(queue_then_switch())
        store._DB_PATH = other                          # drains before the switch
        self.assertFalse(store.evidence_blob_resolves(
            __import__("hashlib").sha256(b"first store").hexdigest()))
        store._DB_PATH = self.db
        self.assertTrue(store.evidence_blob_resolves(
            __import__("hashlib").sha256(b"first store").hexdigest()))

    def test_a_failed_deferred_ledger_write_is_counted_and_marked(self):
        ledger = evidence_ledger.EvidenceLedger()
        before = evidence_ledger._PERSISTENCE_FAILURES

        async def pipeline():
            evidence_ledger.emit(evidence_ledger.EventType.EXECUTION, "f-x", "send", ledger=ledger)

        with patch.object(store, "persist_ledger_event", side_effect=sqlite3.OperationalError("disk")):
            asyncio.run(pipeline())
        self.addCleanup(setattr, evidence_ledger, "_PERSISTENCE_FAILURES", before)
        self.assertEqual(evidence_ledger._PERSISTENCE_FAILURES, before + 1)
        self.assertTrue(ledger._persistence_degraded)


class KeptConnectionTests(_TempStore):
    """While writes wait, the writer thread keeps one connection instead of opening the file for each."""

    def setUp(self):
        super().setUp()
        store._connect().close()        # the schema exists
        self.opened = []
        real = store_schema.sqlite3.connect

        def connect(*args, **kwargs):
            conn = real(*args, **kwargs)
            if threading.current_thread().name.startswith(store._WRITER_THREAD_NAME):
                self.opened.append(conn)
            return conn
        patcher = patch.object(store_schema.sqlite3, "connect", connect)
        patcher.start()
        self.addCleanup(patcher.stop)

    def queue(self, *writes):
        """Queue `writes` so that all wait behind the first, then let them run."""
        go = threading.Event()
        store.defer_write(go.wait, 10)
        futures = [store.defer_write(fn, *args) for fn, *args in writes]
        go.set()
        store.drain_deferred_writes()
        return [f.result() for f in futures]

    @staticmethod
    def blob(n):
        return store._insert_evidence_blob, f"{n:064d}", b"x", 1.0

    def rows(self, path=None):
        with contextlib.closing(sqlite3.connect(path or self.db)) as conn:
            return [int(r[0]) for r in conn.execute("SELECT sha256 FROM evidence_blobs ORDER BY rowid")]

    def assertClosed(self):
        for conn in self.opened:
            with self.assertRaises(sqlite3.ProgrammingError):
                conn.execute("SELECT 1")

    def test_waiting_writes_share_a_connection_that_closes_with_the_last(self):
        self.queue(*(self.blob(n) for n in range(50)))
        self.assertEqual(self.rows(), list(range(50)))
        self.assertEqual(len(self.opened), 1)
        self.assertClosed()
        self.assertFalse(Path(str(self.db) + "-wal").exists())     # nothing holds the file
        self.queue(self.blob(50))                                  # and the next one opens it again
        self.assertEqual((len(self.opened), len(self.rows())), (2, 51))

    def test_each_write_is_committed_by_itself(self):
        def seen():
            return len(self.rows())
        self.assertEqual(self.queue(self.blob(1), (seen,), self.blob(2), (seen,))[1::2], [1, 2])

    def test_a_write_that_fails_halfway_leaves_nothing_and_the_next_ones_land(self):
        def half():
            conn = store._connect()
            try:
                conn.execute("INSERT INTO evidence_blobs (sha256, data, created_at) VALUES ('7', x'00', 1)")
                raise RuntimeError("halfway")
            finally:
                conn.close()
        with self.assertLogs("harness.store", "WARNING"):
            self.queue(self.blob(1), (half,), self.blob(2))
        self.assertEqual(self.rows(), [1, 2])
        self.assertEqual(len(self.opened), 1)

    def test_a_write_that_connects_twice_keeps_its_own_transaction(self):
        def nested():
            conn = store._connect()
            try:
                conn.execute("INSERT INTO evidence_blobs (sha256, data, created_at) VALUES ('7', x'00', 1)")
                store._connect().close()
                conn.commit()
            finally:
                conn.close()
        self.queue(self.blob(1), (nested,), self.blob(2))
        self.assertEqual(self.rows(), [1, 7, 2])
        self.assertClosed()

    def test_writes_for_two_databases_reach_their_own(self):
        other = Path(self.db).with_name("other.db")
        go = threading.Event()
        store.defer_write(go.wait, 10)
        store.defer_write(*self.blob(1))
        # Both queued before either runs: rebinding store._DB_PATH would drain the queue first.
        with patch.object(store_writer, "_db_path", lambda: other):
            store.defer_write(*self.blob(2))
        store.defer_write(*self.blob(3))
        go.set()
        store.drain_deferred_writes()
        self.assertEqual((self.rows(), self.rows(other)), ([1, 3], [2]))
        self.assertClosed()

    @unittest.skipIf(os.name == "nt", "Windows refuses to delete an open database")
    def test_a_database_recreated_meanwhile_is_opened_anew(self):
        def recreate():
            for suffix in ("", "-wal", "-shm"):
                Path(str(self.db) + suffix).unlink(missing_ok=True)
        self.queue(self.blob(1), (recreate,), self.blob(2))
        self.assertEqual(self.rows(), [2])
        self.assertClosed()

    def test_other_threads_keep_the_full_sync(self):
        def level():
            with contextlib.closing(store._connect()) as conn:
                return conn.execute("PRAGMA synchronous").fetchone()[0]
        self.assertEqual((level(), self.queue((level,))[0]), (2, 1))


class ChainHeadTests(_TempStore):
    def test_the_head_is_the_event_with_the_highest_seq_and_needs_no_sort(self):
        def add(n, ref):
            store.persist_ledger_event({"event_id": f"{ref}{n}", "event_type": "t", "finding_ref": ref,
                                        "created_at": 1.0})
        for n in range(6):
            add(n, "a")
            add(n, "b")
        with contextlib.closing(sqlite3.connect(self.db)) as conn:
            conn.execute("DELETE FROM ledger_chain WHERE event_id = 'a5'")      # an event without a chain row
            conn.execute("DELETE FROM ledger_events WHERE event_id IN ('b0', 'b5')")
            conn.commit()
            conn.execute("VACUUM")
            add(6, "b")
            for ref in ("a", "b", "none"):
                by_seq = conn.execute(
                    "SELECT c.row_hash FROM ledger_chain c JOIN ledger_events e ON e.event_id = c.event_id "
                    "WHERE e.finding_ref = ? ORDER BY c.seq DESC LIMIT 1", (ref,)).fetchone()
                self.assertEqual(conn.execute(store_ledger._CHAIN_HEAD, (ref,)).fetchone(), by_seq, ref)
            plan = str(conn.execute("EXPLAIN QUERY PLAN " + store_ledger._CHAIN_HEAD, ("a",)).fetchall())
        self.assertIn("idx_ledger_finding_ref", plan)
        self.assertNotIn("TEMP B-TREE", plan)


class InvestigateAccountingOffLoopTests(_TempStore):
    """The investigate job's done path read findings and proofs on the loop (the
    survey's largest route hit); it now awaits them in a worker thread."""

    def test_done_path_awaits_store_reads_in_a_thread(self):
        import inspect
        from harness import server_routes_investigate as routes
        source = inspect.getsource(routes)
        # Behaviour through the routes: test_run_end_off_loop. A cancelled job's reads go the same way.
        self.assertIn("await asyncio.to_thread(self._add_accounting, result)", source)
        self.assertIn('await self._finish("cancelled", self._cancelled_result)', source)
        self.assertEqual(source.count("srv._attempt_findings("), 2)   # one in each of the two

    def test_the_accounting_helpers_trip_the_guard_when_called_on_the_loop(self):
        # Negative control for the change above: called directly in a coroutine,
        # the same helper is a store call on the event loop.
        from harness.server_app import HarnessServer
        self.guard()

        async def on_loop():
            return HarnessServer._attempt_findings("http://shop.test", ["run-1"])

        async def off_loop():
            return await asyncio.to_thread(HarnessServer._attempt_findings, "http://shop.test", ["run-1"])

        with self.assertRaises(store.StoreCallOnEventLoop):
            asyncio.run(on_loop())
        self.assertEqual(asyncio.run(off_loop()), [])


# ---------------------------------------------------------------------------
# 2. Engagement snapshots stored as parts
# ---------------------------------------------------------------------------
def _real_snapshot() -> dict:
    return json.loads(_REAL_SNAPSHOT.read_text(encoding="utf-8"))


def _rich_snapshot() -> dict:
    """An EngagementState with every optional section, via its own to_dict()."""
    from harness import engagement
    st = engagement.EngagementState.from_dict(_real_snapshot())
    st.owners = [{"path": "/rest/basket/{id}", "owner_field": "UserId"}]
    st.protected_paths = ["/rest/admin", "/api/Users"]
    st.identities = [{"name": "alice", "role": "customer"}, {"name": "admin", "role": "admin"}]
    return st.to_dict()


class EngagementPartsTests(_TempStore):
    def _bytes_of(self, save):
        before = store.timing_snapshot()["save_engagement"]["bytes"]
        out = save()
        return store.timing_snapshot()["save_engagement"]["bytes"] - before, out

    def test_real_snapshots_round_trip_unchanged(self):
        for name, snapshot in (("real", _real_snapshot()), ("rich", _rich_snapshot())):
            with self.subTest(name):
                host = f"{name}.example"
                saved = store.save_engagement(host, copy.deepcopy(snapshot))
                loaded = store.load_engagement(host)
                self.assertEqual(loaded, saved)
                self.assertEqual(list(loaded), list(saved), "key order is kept")
                self.assertEqual(list(loaded["endpoints"]), list(snapshot["endpoints"]),
                                 "endpoint order is kept")
                expected = dict(snapshot, host=host, _engagement_id="", _snapshot_revision=1)
                self.assertEqual(json.dumps(loaded, sort_keys=True), json.dumps(expected, sort_keys=True))

    def test_mutate_round_trips_through_engagement_state(self):
        from harness import engagement
        store.save_engagement("rt.example", _real_snapshot(), engagement_id="eng-A")
        out = store.mutate_engagement(
            "rt.example", lambda s: engagement.EngagementState.from_dict(s).to_dict(), engagement_id="eng-A")
        loaded = store.load_engagement("rt.example", engagement_id="eng-A")
        self.assertEqual(loaded, out)
        self.assertEqual(engagement.EngagementState.from_dict(loaded).to_dict(),
                         engagement.EngagementState.from_dict(dict(_real_snapshot(), host="rt.example")).to_dict())

    def test_a_save_writes_only_the_changed_parts(self):
        snapshot = _real_snapshot()
        whole = len(json.dumps(snapshot))
        first, saved = self._bytes_of(lambda: store.save_engagement("inc.example", snapshot))
        self.assertGreater(first, whole * 0.9)               # the first save writes it all
        key = next(iter(saved["endpoints"]))
        changed = copy.deepcopy(saved)
        changed["endpoints"][key]["status"] = "tested"
        second, saved = self._bytes_of(lambda: store.save_engagement("inc.example", changed))
        one_endpoint = len(json.dumps(changed["endpoints"][key]))
        self.assertLess(second, one_endpoint + 200)          # that endpoint + the revision
        self.assertLess(second * 20, whole)
        self.assertEqual(store.load_engagement("inc.example")["endpoints"][key]["status"], "tested")

    def test_removed_and_reordered_entries_are_saved(self):
        saved = store.save_engagement("rm.example", _real_snapshot())
        keys = list(saved["endpoints"])
        smaller = copy.deepcopy(saved)
        del smaller["endpoints"][keys[0]]
        smaller["endpoints"] = dict(reversed(list(smaller["endpoints"].items())))
        smaller.pop("task_graph")
        store.save_engagement("rm.example", smaller)
        loaded = store.load_engagement("rm.example")
        self.assertNotIn(keys[0], loaded["endpoints"])
        self.assertNotIn("task_graph", loaded)
        self.assertEqual(list(loaded["endpoints"]), list(reversed(keys[1:])))

    def test_a_non_dict_endpoints_value_is_stored_whole(self):
        saved = store.save_engagement("odd.example", {"endpoints": ["not", "a", "map"], "n": None})
        self.assertEqual(store.load_engagement("odd.example"), saved)
        empty = store.save_engagement("empty.example", {"endpoints": {}})
        self.assertEqual(store.load_engagement("empty.example")["endpoints"], {})
        self.assertEqual(empty["endpoints"], {})

    def test_control_without_the_diff_every_save_rewrites_everything(self):
        real = store._write_engagement_parts

        def rewrite_all(conn, host, engagement_id, state):
            conn.execute("DELETE FROM engagement_parts WHERE engagement_id = ? AND host = ?",
                         (engagement_id, host))
            return real(conn, host, engagement_id, state)

        saved = store.save_engagement("ctl.example", _real_snapshot())
        with patch.object(store_rows, "_write_engagement_parts", rewrite_all):
            again, _ = self._bytes_of(lambda: store.save_engagement("ctl.example", saved))
        self.assertGreater(again, len(json.dumps(saved)) * 0.9)

    def test_partitions_stay_apart_and_wipe_removes_parts(self):
        store.save_engagement("p.example", {"endpoints": {"GET /a": {"n": 1}}}, engagement_id="eng-A")
        store.save_engagement("p.example", {"endpoints": {"GET /b": {"n": 2}}}, engagement_id="eng-B")
        self.assertEqual(list(store.load_engagement("p.example", engagement_id="eng-A")["endpoints"]), ["GET /a"])
        self.assertEqual(list(store.load_engagement("p.example", engagement_id="eng-B")["endpoints"]), ["GET /b"])
        counts = store.wipe_engagement("p.example")
        self.assertGreater(counts["engagement_parts"], 0)
        self.assertIsNone(store.load_engagement("p.example", engagement_id="eng-A"))

    def test_a_legacy_whole_json_row_still_reads_and_converts_on_save(self):
        store._connect().close()
        legacy = dict(_real_snapshot(), host="old.example", _engagement_id="", _snapshot_revision=4)
        conn = sqlite3.connect(self.db)
        conn.execute("INSERT INTO scoped_engagement_state VALUES ('', 'old.example', 4, ?, 1.0)",
                     (json.dumps(legacy),))
        conn.commit()
        conn.close()
        self.assertEqual(store.load_engagement("old.example"), legacy)
        store.save_engagement("old.example", store.load_engagement("old.example"))
        conn = sqlite3.connect(self.db)
        try:
            self.assertEqual(conn.execute("SELECT state_json, revision FROM scoped_engagement_state "
                                          "WHERE host = 'old.example'").fetchone(), ("", 5))
        finally:
            conn.close()
        self.assertEqual(store.load_engagement("old.example"), dict(legacy, _snapshot_revision=5))


# ---------------------------------------------------------------------------
# 3. Versioned migrations
# ---------------------------------------------------------------------------
def _build_c1d0db35(db: Path) -> dict:
    """The c1d0db35 schema plus one row in each table the upgrade touches. Returns
    the snapshot it stored, as that build wrote it."""
    snapshot = dict(_real_snapshot(), host="legacy.example", _engagement_id="eng-L", _snapshot_revision=7)
    conn = sqlite3.connect(db)
    try:
        conn.executescript(_C1D0DB35_SQL.read_text(encoding="utf-8"))
        conn.execute("INSERT INTO state_metadata VALUES ('principal-hmac-v1', ?)", ("22" * 32,))
        conn.execute(
            "INSERT INTO findings (host, url, method, agent, vulnerability_class, severity, confidence, "
            "summary, basis, fingerprint, created_at) VALUES ('legacy.example', 'https://legacy.example/a', "
            "'GET', 'idor', 'idor', 'low', 0.4, 'legacy finding', 'assumed', 'fp-legacy', 1.0)")
        conn.execute("INSERT INTO scoped_engagement_state VALUES ('eng-L', 'legacy.example', 7, ?, 1.0)",
                     (json.dumps(snapshot),))
        conn.execute("INSERT INTO engagement_state VALUES ('host-only.example', ?, 1.0)",
                     (json.dumps({"host": "host-only.example", "endpoints": {"GET /x": {"n": 1}}}),))
        conn.execute("INSERT INTO knowledge_notes VALUES ('kn-1', '[]', 'legacy note', 'manual', 1.0, '')")
        conn.execute("INSERT INTO work_items (item_id, engagement_id, created_at, updated_at) "
                     "VALUES ('w-1', 'eng-L', 1.0, 1.0)")
        conn.commit()
    finally:
        conn.close()
    return snapshot


def _tables(db: Path) -> set[str]:
    conn = sqlite3.connect(db)
    try:
        return {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    finally:
        conn.close()


class MigrationTests(_TempStore):
    def test_c1d0db35_database_migrates_to_current_with_data_intact(self):
        snapshot = _build_c1d0db35(self.db)
        conn = store._connect()
        try:
            self.assertEqual(store.schema_version(conn), store.LATEST_SCHEMA_VERSION)
            self.assertEqual([row[0] for row in conn.execute("SELECT version FROM schema_version ORDER BY 1")],
                             [n for n, _, _ in store._MIGRATIONS])
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 3,
                             "user_version stays the fingerprint algorithm's")
            self.assertEqual(conn.execute("SELECT value FROM state_metadata WHERE name = "
                                          "'principal-hmac-v1'").fetchone()[0], "22" * 32)
        finally:
            conn.close()
        self.assertNotIn("work_items", _tables(self.db))
        self.assertIn("engagement_parts", _tables(self.db))
        # Data intact: the snapshot (now stored as parts), findings, notes, the
        # host-only legacy snapshot.
        self.assertEqual(store.load_engagement("legacy.example", engagement_id="eng-L"), snapshot)
        self.assertEqual(store.load_engagement("host-only.example")["endpoints"], {"GET /x": {"n": 1}})
        self.assertEqual([f["summary"] for f in store.all_host_findings("https://legacy.example/a")],
                         ["legacy finding"])
        self.assertEqual([n["note"] for n in store.list_knowledge_notes()], ["legacy note"])
        conn = sqlite3.connect(self.db)
        try:
            self.assertEqual(conn.execute("SELECT state_json FROM scoped_engagement_state").fetchone(), ("",))
        finally:
            conn.close()
        # A save after the migration keeps the revision line and writes parts.
        saved = store.save_engagement("legacy.example", store.load_engagement(
            "legacy.example", engagement_id="eng-L"), engagement_id="eng-L")
        self.assertEqual(saved["_snapshot_revision"], 8)

    def test_reopening_a_migrated_database_applies_nothing(self):
        _build_c1d0db35(self.db)
        store._connect().close()
        store._INITIALISED.clear()
        with patch.object(store_migrations, "_m1_baseline", side_effect=AssertionError("re-ran")):
            store._connect().close()

    def test_a_fresh_database_is_created_at_the_latest_version(self):
        conn = store._connect()
        try:
            self.assertEqual(store.schema_version(conn), store.LATEST_SCHEMA_VERSION)
        finally:
            conn.close()
        self.assertNotIn("work_items", _tables(self.db))
        # The repair check knows every table a fresh store has (a new table must be
        # added to a *_SCHEMA string or _INLINE_TABLES, or a dropped one never heals).
        self.assertEqual(store.expected_tables(), _tables(self.db) - {"schema_version", "sqlite_sequence"})

    def test_a_newer_than_known_version_is_refused_and_left_untouched(self):
        store._connect().close()
        conn = sqlite3.connect(self.db)
        conn.execute("INSERT INTO schema_version VALUES (?, 'from the future', 1.0)",
                     (store.LATEST_SCHEMA_VERSION + 1,))
        conn.execute("DROP TABLE knowledge_notes")       # a repair would recreate it
        conn.commit()
        conn.close()
        store._INITIALISED.clear()
        with self.assertRaises(store.StoreSchemaTooNew):
            store._connect()
        self.assertNotIn("knowledge_notes", _tables(self.db))

    def test_a_failing_migration_rolls_back_wholly(self):
        store._connect().close()

        def half_done(conn):
            conn.execute("CREATE TABLE half_done (x)")
            conn.execute("INSERT INTO half_done VALUES (1)")
            raise RuntimeError("migration 99 failed")

        migrations = (*store._MIGRATIONS, (store.LATEST_SCHEMA_VERSION + 1, "boom", "_m_boom"))
        store._INITIALISED.clear()
        with patch.object(store_migrations, "_m_boom", half_done, create=True), \
                patch.object(store_migrations, "_MIGRATIONS", migrations), \
                patch.object(store_migrations, "LATEST_SCHEMA_VERSION", store.LATEST_SCHEMA_VERSION + 1):
            with self.assertRaises(RuntimeError):
                store._connect()
        self.assertNotIn("half_done", _tables(self.db))
        conn = sqlite3.connect(self.db)
        try:
            self.assertEqual(store.schema_version(conn), store.LATEST_SCHEMA_VERSION)
        finally:
            conn.close()

    def test_a_dropped_table_is_repaired_without_a_new_version(self):
        store._connect().close()
        conn = sqlite3.connect(self.db)
        conn.execute("DROP TABLE engagement_parts")
        conn.commit()
        conn.close()
        store._INITIALISED.clear()
        conn = store._connect()
        try:
            self.assertEqual(conn.execute("SELECT count(*) FROM schema_version").fetchone()[0],
                             store.LATEST_SCHEMA_VERSION)
        finally:
            conn.close()
        self.assertIn("engagement_parts", _tables(self.db))

    def test_concurrent_first_opens_apply_each_migration_once(self):
        _build_c1d0db35(self.db)
        errors, barrier = [], threading.Barrier(6)

        def open_store():
            try:
                barrier.wait()
                store._connect().close()
            except Exception as exc:   # pragma: no cover - reported below
                errors.append(exc)

        threads = [threading.Thread(target=open_store) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        conn = sqlite3.connect(self.db)
        try:
            self.assertEqual(conn.execute("SELECT count(*) FROM schema_version").fetchone()[0],
                             store.LATEST_SCHEMA_VERSION)
            self.assertEqual(conn.execute("SELECT count(*) FROM engagement_parts WHERE part = 'host'"
                                          ).fetchone()[0], 1)
        finally:
            conn.close()

    def test_control_without_version_rows_the_baseline_runs_again(self):
        store._connect().close()
        conn = sqlite3.connect(self.db)
        conn.execute("DELETE FROM schema_version")
        conn.commit()
        conn.close()
        store._INITIALISED.clear()
        calls = []
        real = store._m1_baseline
        with patch.object(store_migrations, "_m1_baseline", side_effect=lambda c: (calls.append(1), real(c))):
            store._connect().close()
        self.assertEqual(calls, [1])


if __name__ == "__main__":
    unittest.main()
