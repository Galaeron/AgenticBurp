"""Item 4 (G part 7, slice A): every event a run's work emits names that run.

Since `events._current_run` went (part 6), an event carries the run id its writer
passes and "" otherwise; a per-run event view drops "" events. This drives the
real writers under one RunContext -- the phase recorder, the coordinator's
fail-open note, the model client's context-window warning, the confirmation path
through the real TargetTransport, and the job store -- taps the one event stream,
and checks that every activity, evidence, phase and job event carries the run's id.
"""
from __future__ import annotations

import shutil
import tempfile
import time
import unittest
from pathlib import Path

import httpx

from harness import events, store
from harness.coordinator import _record_fail_open
from harness.instrumentation import RunInstrumentation
from harness.job_status import JobStatusStore
from harness.models import AgentReport, Finding, HttpExchange
from harness.ollama_client import OllamaClient, OllamaContextTruncatedError, staged
from harness.run_context import RunContext
from harness.test_evidence_ledger_wiring import (_EchoValidator, _FakeOrchestrator, _NoopRegistry,
                                                 _mock_transport)
from harness.test_ollama_context_window import LONG_PROMPT, FakeOllama, _FreshBreaker, _install

FAMILIES = ("activity", "evidence", "phase", "job")


class RunScopedEventsTests(_FreshBreaker, unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        super().setUp()
        self._tmp = tempfile.mkdtemp()
        self._orig_db = store._DB_PATH
        store._DB_PATH = Path(self._tmp) / "run_scoped_events.db"
        self.seen: list[events.Event] = []
        self.addCleanup(events.tap(self.seen.append))

    def tearDown(self):
        store._DB_PATH = self._orig_db
        shutil.rmtree(self._tmp, ignore_errors=True)
        super().tearDown()

    async def _fake_engagement(self, run: RunContext) -> None:
        # Phases (phase.* events and the activity feed's "phase finished" note).
        instr = RunInstrumentation(None, run)
        instr.phases.begin("discovery")
        instr.phases.finish()
        # Routing failed open: an activity note.
        _record_fail_open("llm", "fallback (timeout)", 3, run=run)
        # A model call that did not fit the window: the client's activity warning,
        # governed by the run's own breaker (staged(..., run=)).
        _install(self, FakeOllama(prompt_eval_count=2051, eval_count=600,
                                  loaded={"qwen3:8b": 4096}))
        client = OllamaClient(base_url="http://fake-ollama:11434")
        with self.assertRaises(OllamaContextTruncatedError):
            await staged(client, "critique", run=run).chat_json_metered(
                model="qwen3:8b", system_prompt="s", user_prompt=LONG_PROMPT)
        # Confirmation through the real transport: evidence events.
        exchange = HttpExchange(url="https://a.test/api/tickets/1", method="GET",
                                request_headers={}, response_headers={},
                                response_body="", response_status=200)
        finding = Finding(vulnerability_class="idor", confidence=0.6, severity="medium",
                          summary="ticket readable cross-tenant", evidence="x",
                          suggested_test="y", basis="derived", finding_id="f-run-scoped-1")
        run._default_client = httpx.AsyncClient(transport=_mock_transport(b"other-users-data"))
        orch = _FakeOrchestrator(config={}, allowed_hosts=["a.test"],
                                 validator_registry=_NoopRegistry(_EchoValidator(run)))
        await orch._validate_findings(exchange, [AgentReport(agent="dummy", model="m",
                                                             findings=[finding])],
                                      run_context=run)
        # The job whose run this is (server_routes_investigate: job_id is the run id).
        jobs = JobStatusStore(Path(self._tmp) / "jobs.db", "run-scoped-owner")
        job = dict(job_id=run.run_id, host="a.test", base_url="https://a.test",
                   status="running", started_at=time.time(), result=None)
        jobs.create(job)
        jobs.update({**job, "status": "completed", "finished_at": time.time()})

    async def test_every_run_scoped_event_names_its_run(self):
        async with RunContext.create(allowed_hosts=["a.test"], config={}) as run:
            await self._fake_engagement(run)
        scoped = [e for e in self.seen if e.family in FAMILIES]
        self.assertEqual({e.family for e in scoped}, set(FAMILIES),
                         [e.kind for e in self.seen])
        stray = [(e.kind, e.run_id) for e in scoped if e.run_id != run.run_id]
        self.assertEqual(stray, [], f"events not naming run {run.run_id!r}")
        kinds = {e.kind for e in scoped}
        for kind in ("phase.begin", "phase.end", "activity.coordinator_fail_open",
                     "activity.note", "evidence.validation_decision", "job.create", "job.update"):
            self.assertIn(kind, kinds)
        warns = [e for e in scoped if e.kind == "activity.note" and e.payload.get("context_truncated")]
        self.assertEqual(len(warns), 1, "the context-window warning was not announced")

    async def test_control_writer_outside_a_run_names_no_run(self):
        """The id comes from the writer, not from the stream: no run, no id."""
        _record_fail_open("llm", "fallback (timeout)", 3, run=None)
        notes = [e for e in self.seen if e.kind == "activity.coordinator_fail_open"]
        self.assertEqual([e.run_id for e in notes], [""])


if __name__ == "__main__":
    unittest.main()
