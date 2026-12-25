"""The end of an investigation is built, stored and read without holding up the server.

Through the HTTP routes: each step of the end is stopped half-way in its thread, and the
server must answer another request meanwhile. The job reads as ended only once its result is
stored, whatever arrives while it is being stored."""
import asyncio
import contextlib
import threading
import time
import unittest
from unittest.mock import patch

from harness import run_handoff, test_job_status_passive as passive, test_review_overlap as overlap
from harness.orchestrator import Orchestrator
from harness.run_manifest import RunManifest
from harness.server_routes_investigate import _InvestigateJob
from harness.testing_fixtures.fake_store import module_temp_store

setUpModule, tearDownModule = module_temp_store()


class Gate:
    """Stands in front of a function: its first call waits until the test opens the gate."""

    def __init__(self, real):
        self.real, self.reached, self.open, self.threads = real, threading.Event(), threading.Event(), []

    def __call__(self, *args, **kwargs):
        self.threads.append(threading.get_ident())
        self.reached.set()
        if not self.open.wait(10):
            raise AssertionError("the gate was never opened: the caller held up the server")
        return self.real(*args, **kwargs)


class EndOfARunTests(unittest.TestCase):
    def setUp(self):
        self.jobs = passive.DurableJobCallerTests("test_export_retains_child_execution_without_parent_completion")
        self.jobs.setUp()
        self.addCleanup(self.jobs.doCleanups)
        self.server, self.client = self.jobs.server, self.jobs.client

    @contextlib.contextmanager
    def _held(self, owner, name):
        gate = Gate(getattr(owner, name))
        method = isinstance(owner, type)
        with patch.object(owner, name, (lambda *a, **k: gate(*a, **k)) if method else gate):
            try:
                yield gate
            finally:
                gate.open.set()

    def _status(self, job_id):
        return self.client.get(f"/engagement/captured.example/investigate/{job_id}").json()["status"]

    def _ended(self, job_id) -> dict:
        deadline = time.monotonic() + 15
        while self._status(job_id) in ("running", "cancelling"):
            self.assertLess(time.monotonic(), deadline, "the job never ended")
            time.sleep(0.02)
        return self.server._job_store().get(job_id)

    def _cancel(self, job_id):
        return self.client.post(f"/engagement/captured.example/investigate/{job_id}/cancel")

    def _until_stored(self):
        """The steps between the engagement's return and the job's stored row."""
        return ((self.server, "_attempt_findings"), (self.server, "_attempt_accounting"), (run_handoff, "finish"),
                (RunManifest, "finish"), (self.server, "_save_job_status"))

    def test_the_server_answers_and_the_job_runs_until_its_result_is_stored(self):
        for owner, name in self._until_stored():
            with self.subTest(name), self._held(owner, name) as gate:
                job_id = self.jobs.start()
                self.assertTrue(gate.reached.wait(10))
                started = time.monotonic()
                self.assertEqual(self.client.get("/health").status_code, 200)
                self.assertLess(time.monotonic() - started, 5)
                self.assertEqual((self._status(job_id), self.server._job_store().get(job_id)["status"]), ("running", "running"))
                gate.open.set()
                stored = self._ended(job_id)
                self.assertEqual(stored["status"], self._status(job_id))
                self.assertTrue(stored["result_ref"])
                self.assertNotIn("finishing", stored)

    def test_a_cancel_while_the_result_is_stored_changes_nothing(self):
        with self._held(self.server, "_save_job_status") as gate:
            job_id = self.jobs.start()
            self.assertTrue(gate.reached.wait(10))
            self.assertEqual(self._cancel(job_id).json()["status"], "running")
            gate.open.set()
            stored = self._ended(job_id)
        self.assertEqual(stored["status"], "done")
        self.assertEqual(len(gate.threads), 1)   # no second row over the finished one

    def test_a_cancel_before_that_ends_the_run_as_cancelled(self):
        with self._held(self.server, "_attempt_accounting") as gate:
            job_id = self.jobs.start()
            self.assertTrue(gate.reached.wait(10))
            self.assertEqual(self._cancel(job_id).json()["status"], "cancelling")
            gate.open.set()
            stored = self._ended(job_id)
        self.assertEqual(stored["status"], "cancelled")
        self.assertTrue(stored["result_ref"])

    def _stop_the_task(self, job_id):
        task = self.server._INVESTIGATE_JOBS[job_id]["task"]
        task.get_loop().call_soon_threadsafe(task.cancel)   # as when the server goes down

    def test_a_server_that_stops_waits_for_the_result(self):
        with self._held(self.server, "_save_job_status") as gate:
            job_id = self.jobs.start()
            self.assertTrue(gate.reached.wait(10))
            self._stop_the_task(job_id)
            self.client.get("/health")
            self.assertEqual(self._status(job_id), "running")
            gate.open.set()
            self.assertEqual(self._ended(job_id)["status"], "done")

    def test_a_second_cancel_does_not_lose_the_partial_result(self):
        entered = threading.Event()

        async def endless(*_args, **_kwargs):
            entered.set()
            await asyncio.Event().wait()
        self.server.orchestrator.investigate_engagement = endless
        with self._held(self.server, "_attempt_findings") as gate:
            job_id = self.jobs.start()
            self.assertTrue(entered.wait(10))
            self._cancel(job_id)
            self.assertTrue(gate.reached.wait(10))
            self._cancel(job_id)
            self._stop_the_task(job_id)
            self.assertEqual(self.client.get("/health").status_code, 200)
            self.assertEqual(self._status(job_id), "cancelling")
            gate.open.set()
            stored = self._ended(job_id)
        self.assertEqual((stored["status"], self.server._INVESTIGATE_JOBS[job_id]["result"]["partial"]), ("cancelled", True))

    def test_a_result_that_cannot_be_made_still_ends_the_job(self):
        entered = threading.Event()

        async def endless(*_args, **_kwargs):
            entered.set()
            await asyncio.Event().wait()
        self.server.orchestrator.investigate_engagement = endless
        with patch.object(_InvestigateJob, "_cancelled_result", side_effect=OSError("disk")):
            job_id = self.jobs.start()
            self.assertTrue(entered.wait(10))
            self._cancel(job_id)
            stored = self._ended(job_id)
        self.assertEqual((stored["status"], bool(stored.get("result_ref"))), ("cancelled", False))
        self.assertIn("result could not be made", stored["delivery_error"])

    def test_a_finished_run_is_read_without_holding_up_the_server(self):
        job_id = self.jobs.start()
        self._ended(job_id)
        with self._held(self.server, "_job_public") as gate:
            answers = []
            reader = threading.Thread(target=lambda: answers.append(self._status(job_id)))
            reader.start()
            self.assertTrue(gate.reached.wait(10))
            self.assertEqual(self.client.get("/health").status_code, 200)
            gate.open.set()
            reader.join(10)
        self.assertEqual(answers, ["done"])


class EngagementResultTests(unittest.TestCase):
    def test_the_result_is_put_together_in_a_worker(self):
        threads, real = [], Orchestrator._finish_result

        def seen(orch, *args, **kwargs):
            threads.append(threading.current_thread())
            return real(orch, *args, **kwargs)
        with patch.object(Orchestrator, "_finish_result", seen):
            result, _ = overlap._Run({}, drive_requests=1, model_seconds=0).run()
        self.assertEqual((len(threads), threads[0] is threading.main_thread()), (1, False))
        self.assertEqual(result["model_review"]["status"], "complete")


if __name__ == "__main__":
    unittest.main()
