"""The run list reads stored summaries, never a run's result (job_status.JobStatusStore).

Through the real routes over a job database an earlier build wrote: the list shows the same
facts, fills the missing summaries once, and afterwards does not touch the payloads or the
results; its store work runs off the event loop. Also the numbered schema and who counts as
the live owner of a running job."""
import asyncio
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from harness import job_status
from harness.job_status import JobStatusStore
from harness.run_journal import RunJournal
from harness.test_pairing_contract import PairingCallerTests
from harness.testing_fixtures.server_app import set_section

HOST = "captured.example"
REVIEW = {"status": "incomplete", "reason": "1 of 2 exchange(s) got no model review", "cause": "", "exchanges": {"total": 2}}


def old_database(path: Path, jobs: list[tuple[dict, dict | None]]) -> None:
    """The job database of a build before numbered migrations: a small result is in the
    payload too, a large one only in job_results."""
    with closing(sqlite3.connect(path)) as conn, conn:
        job_status._m1_baseline(conn)
        for job, result in jobs:
            content = json.dumps(result, sort_keys=True).encode()
            digest = hashlib.sha256(content).hexdigest()
            large = len(content) > 100_000
            payload = {"host": HOST, "base_url": f"https://{HOST}/", "status": "done", "error": None,
                       "attempt_run_ids": [job["job_id"]], "result": None if large else result, **job}
            if result is not None:
                payload.update(result_available=True, result_ref="/r", result_size_bytes=len(content), result_sha256=digest,
                               result_summary={"findings": len(result["findings"]), "request_count": 7})
                conn.execute("INSERT INTO job_results VALUES (?,?,?)", (job["job_id"], content, digest))
            conn.execute("INSERT INTO jobs VALUES (?,?,?,?,?,?,?)",
                         (job["job_id"], "earlier", 999_999_999, payload["status"], payload["started_at"],
                          payload["finished_at"], json.dumps(payload)))


class RunListTests(unittest.TestCase):
    def setUp(self):
        self.fixture = PairingCallerTests("test_health_is_liveness_and_pairing_requires_credential")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.server, self.client, self.auth = self.fixture.server, self.fixture.client, dict(self.fixture.auth)
        set_section(self.server, "runs", {"output_dir": self.fixture.tmp.name})
        self.path = self.server._job_store().path
        now = time.time()
        old_database(self.path, [
            ({"job_id": f"run{n}", "started_at": now - 90 + n, "finished_at": now - 50 + n},
             {"run_id": f"run{n}", "findings": [{"evidence": "e" * 1000}] * (300 if n % 2 else 3), "model_review": REVIEW})
            for n in range(4)])

    def get(self, path):
        reply = self.client.get(path, headers=self.auth)
        self.assertEqual(reply.status_code, 200, reply.text)
        return reply.json()

    def test_old_rows_are_filled_in_once_and_the_list_then_reads_no_result(self):
        first = self.get("/ui/api/runs")["jobs"]
        self.assertEqual([j["job_id"] for j in first], ["run3", "run2", "run1", "run0"])
        self.assertEqual([j["counts"]["findings"] for j in first], [300, 3, 300, 3])
        # A fact the old row did not hold comes from its result, read that one time.
        self.assertEqual({j["model_review"]["reason"] for j in first}, {REVIEW["reason"]})
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute("UPDATE jobs SET payload='unreadable'")
            conn.execute("UPDATE job_results SET content=x'00'")
        with patch.object(JobStatusStore, "read_result", side_effect=AssertionError("the list read a result")):
            again = self.get("/ui/api/runs")["jobs"]
            by_host = self.get(f"/engagement/{HOST}/investigate")["jobs"]
        for job in first + again:
            job.pop("progress")
        self.assertEqual(again, first)
        self.assertEqual([j["job_id"] for j in by_host], ["run3", "run2", "run1", "run0"])
        self.assertNotIn("result", by_host[0])

    def test_control_one_run_still_checks_and_returns_its_result(self):
        self.assertEqual(len(self.get("/ui/api/runs/run0")["result"]["findings"]), 3)
        self.assertNotIn("result", self.get("/ui/api/runs/run0?result=false"))
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute("UPDATE job_results SET content=x'00' WHERE job_id='run0'")
        self.assertIn("corrupt", self.get("/ui/api/runs/run0")["delivery_error"])

    def test_a_poll_works_off_the_event_loop(self):
        where = []

        def spy(name):
            real = getattr(JobStatusStore, name)

            def called(store, *args, **kwargs):
                try:
                    asyncio.get_running_loop()
                    where.append((name, "loop"))
                except RuntimeError:
                    where.append((name, "worker"))
                return real(store, *args, **kwargs)
            return patch.object(JobStatusStore, name, called)
        with spy("summaries"), spy("prune"), spy("recover_interrupted"), spy("get_summary"), spy("get"):
            for path in ("/ui/api/runs", "/ui/api/runs/run0?result=false", "/ui/api/runs/run0", "/ui/api/runs/run0/findings",
                         "/ui/api/runs/run0/events", f"/engagement/{HOST}/investigate"):
                self.get(path)
        self.assertEqual({name for name, _ in where}, {"summaries", "prune", "recover_interrupted", "get_summary", "get"})
        self.assertEqual({place for _, place in where}, {"worker"})

    def test_a_row_an_older_build_wrote_later_is_read_again(self):
        self.get("/ui/api/runs")
        with closing(sqlite3.connect(self.path)) as conn, conn:   # it does not know the summaries table
            payload = json.loads(conn.execute("SELECT payload FROM jobs WHERE job_id='run0'").fetchone()[0])
            conn.execute("UPDATE jobs SET status='cancelled', payload=? WHERE job_id='run0'",
                         (json.dumps({**payload, "status": "cancelled"}),))
        self.assertEqual({j["job_id"]: j["status"] for j in self.get("/ui/api/runs")["jobs"]}["run0"], "cancelled")

    def test_whether_a_stopped_run_can_be_resumed(self):
        journal = self.server._run_journal_path()
        now = time.time()
        with closing(sqlite3.connect(self.path)) as conn, conn:
            for name in ("kept", "empty"):
                conn.execute("INSERT INTO jobs VALUES (?,?,?,?,?,?,?)", (
                    name, "earlier", 999_999_999, "running", now - 5, None, json.dumps(
                        {"job_id": name, "host": HOST, "base_url": f"https://{HOST}/", "status": "running", "started_at": now - 5,
                         "attempt_run_ids": [name], "journal_root": name})))
        RunJournal(journal, "kept", "context").put("unit", {"done": True})

        def resume():
            return {j["job_id"]: (j["status"], (j["resume"] or {}).get("possible")) for j in self.get("/ui/api/runs")["jobs"]}
        set_section(self.server, "runs", {"output_dir": self.fixture.tmp.name, "journal": True})
        states = resume()
        self.assertEqual((states["kept"], states["empty"]), (("interrupted", True), ("interrupted", False)))
        set_section(self.server, "runs", {"output_dir": self.fixture.tmp.name, "journal": False})
        self.assertEqual(resume()["kept"], ("interrupted", False))
        self.assertIn("journal is off", self.get("/ui/api/runs/kept")["resume"]["note"])
        self.assertFalse(self.get("/ui/api/runs/run0")["resume"]["possible"])   # finished, no coverage kept


class JobStoreSchemaTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "jobs.db"
        self.store = JobStatusStore(self.path, "me")

    def versions(self):
        with closing(sqlite3.connect(self.path)) as conn:
            return [tuple(r) for r in conn.execute("SELECT version, name FROM schema_version ORDER BY version")]

    def test_the_numbered_migrations_are_applied_once_and_a_newer_database_is_refused(self):
        old_database(self.path, [({"job_id": "a", "started_at": 1.0, "finished_at": 2.0}, {"findings": []})])
        with closing(self.store._connect()) as conn:   # opening does not fill anything in
            self.assertEqual(conn.execute("SELECT count(*) FROM job_summaries").fetchone()[0], 0)
        self.assertEqual(self.versions(), [(1, "baseline"), (2, "job-summaries")])
        self.assertEqual([j["job_id"] for j in self.store.summaries()], ["a"])
        self.assertEqual(self.versions(), [(1, "baseline"), (2, "job-summaries")])
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute("INSERT INTO schema_version VALUES (99, 'later', 0)")
        with self.assertRaises(job_status.JobStoreTooNew):
            self.store.summaries()

    def test_deleting_and_pruning_take_the_summaries_too(self):
        for name, host in (("a", "x.test"), ("b", "y.test"), ("c", "y.test")):
            job = {"job_id": name, "host": host, "base_url": f"https://{host}/", "status": "running", "started_at": time.time()}
            self.store.create(job)
            self.store.update({**job, "status": "incomplete", "finished_at": time.time(), "result": {"findings": []}})
        self.store.delete_host("x.test")
        with closing(self.store._connect()) as conn:
            self.assertEqual([r[0] for r in conn.execute("SELECT job_id FROM job_summaries ORDER BY job_id")], ["b", "c"])
        self.store.max_terminal = 1
        self.store.prune()
        with closing(self.store._connect()) as conn:
            kept = [conn.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in ("jobs", "job_results", "job_summaries")]
        self.assertEqual(kept, [1, 1, 1])

    def test_a_process_younger_than_the_job_is_not_its_owner(self):
        started = time.time()
        # Another server object of this very process, which was running before the job started.
        self.assertTrue(job_status.job_process_alive(os.getpid(), started))
        # A restarted server that got the old one's pid.
        with patch.object(job_status, "_LOADED_AT", started + 1):
            self.assertFalse(job_status.job_process_alive(os.getpid(), started))
        # Another program that got it (its start time is known), or one whose start is not readable.
        with patch.object(job_status, "process_alive", return_value=True):
            for born, alive in ((started + 3600, False), (started - 3600, True), (None, True)):
                with self.subTest(born=born), patch.object(job_status, "_process_started", return_value=born):
                    self.assertIs(job_status.job_process_alive(1, started), alive)
        child = subprocess.Popen([sys.executable, "-c", "input()"], stdin=subprocess.PIPE)
        self.addCleanup(child.wait)
        self.addCleanup(child.stdin.close)
        self.assertLess(abs((job_status._process_started(child.pid) or started) - started), 60)

    def test_a_summary_never_holds_the_result(self):
        summary = JobStatusStore.summary({"job_id": "a", "host": HOST, "base_url": "https://u:p@h/", "status": "done",
                                          "result": {"findings": [1, 2], "secret": "body"}})
        self.assertEqual((summary["result_summary"], summary["result_available"]), ({"findings": 2}, True))
        self.assertNotIn("result", summary)
        self.assertNotIn("u:p@", summary["base_url"])


if __name__ == "__main__":
    unittest.main()
