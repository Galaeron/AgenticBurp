"""POST /analyze as a job (/analyze/jobs): a caller gets a job_id at once, polls the reply
POST /analyze would have given, and can stop the work.

The cancel is driven through the real orchestrator against a model that never answers:
its call must be abandoned, no further model call made and nothing stored. The control
runs the same analysis with a model that does answer."""
from __future__ import annotations

import asyncio
import time
import unittest
from unittest.mock import patch

import httpx

from harness import store, tool_runner_tags
from harness.models import AnalysisRequest, AnalysisResponse
from harness.ollama_client import OllamaCloudModelRefusedError
from harness.run_context import RunContext
from harness.testing_fixtures.fake_model import FakeModel
from harness.testing_fixtures.fake_store import module_temp_store, temp_store
from harness.testing_fixtures.polling import wait_until
from harness.testing_fixtures.server_app import auth_client, endpoint, make_app, server_of

_URL = "http://shop.test/api/items?id=1"
_BODY = {"exchange": {"url": _URL, "method": "GET", "response_status": 200,
                      "response_headers": {"Content-Type": "application/json"},
                      "response_body": '{"id": 1}'},
         "force_agents": ["business_logic"]}
_FINDING = {"findings": [{"vulnerability_class": "business_logic", "confidence": 0.9,
                          "summary": "price is client-supplied", "severity": "high",
                          "evidence": '{"id": 1}', "suggested_test": "", "basis": "observed"}]}


setUpModule, tearDownModule = module_temp_store()   # a wipe opens the exchange cache


class _HangingModel(FakeModel):
    """Every chat call waits until it is cancelled (or, with `answer`, replies)."""

    def __init__(self, *, answer: bool = False):
        super().__init__(default=_FINDING)
        self.answer, self.abandoned = answer, 0

    def handle(self, request: httpx.Request):
        if self.answer or not request.url.path.endswith(("/api/chat", "/v1/chat/completions")):
            return super().handle(request)
        return self._hang(request)

    async def _hang(self, request: httpx.Request):
        super().handle(request)     # counted
        try:
            await asyncio.sleep(60)
        except asyncio.CancelledError:
            self.abandoned += 1
            raise
        raise AssertionError("the hung model call was never cancelled")


class _JobCase(unittest.TestCase):
    def setUp(self):
        temp_store(self)
        self.app = make_app()
        self.srv = server_of(self.app)
        self.srv.orchestrator.allowed_hosts = ["shop.test"]
        self.client = auth_client(self.app)
        self.client.__enter__()     # one event loop for the whole test, as in a real server
        self.addCleanup(self.client.__exit__, None, None, None)

    def start(self, **body) -> str:
        reply = self.client.post("/analyze/jobs", json={**_BODY, **body})
        self.assertEqual((reply.status_code, reply.json().get("status")), (200, "running"), reply.text)
        return reply.json()["job_id"]

    def poll(self, job_id: str, *statuses: str) -> dict:
        def settled():
            reply = self.client.get(f"/analyze/jobs/{job_id}")
            self.assertEqual(reply.status_code, 200, reply.text)
            return reply.json() if reply.json()["status"] in statuses else None
        return wait_until(settled)

    def cancel(self, job_id: str) -> dict:
        reply = self.client.post(f"/analyze/jobs/{job_id}/cancel")
        self.assertEqual(reply.status_code, 200, reply.text)
        return reply.json()

    def stub(self, analyze) -> None:
        patcher = patch.object(self.srv.orchestrator, "analyze", analyze)
        patcher.start()
        self.addCleanup(patcher.stop)


class RealAnalysisTests(_JobCase):
    def _model(self, **kwargs) -> _HangingModel:
        model = _HangingModel(**kwargs)
        model.attach(self, self.srv.orchestrator.ollama)
        runs: list[RunContext] = []     # the start check's probe run, then the analysis
        create = RunContext.create.__func__

        def recording(cls, *a, **kw):
            runs.append(create(cls, *a, **kw))
            return runs[-1]
        patcher = patch.object(RunContext, "create", classmethod(recording))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.runs = runs
        return model

    def test_cancel_abandons_the_model_call_and_stores_nothing(self):
        model = self._model()
        job_id = self.start()
        wait_until(lambda: model.calls)
        self.assertIn(self.cancel(job_id)["status"], ("cancelling", "cancelled"))
        job = self.poll(job_id, "cancelled")
        self.assertEqual((job["result"], job["error"]), (None, None))
        calls = model.calls
        self.assertEqual(model.abandoned, calls, "a model call outlived the cancel")
        self.assertEqual(self.runs[-1].cancel.state()["reason"], "operator_cancel")
        time.sleep(0.3)
        self.assertEqual(model.calls, calls, "the analysis went on after the cancel")
        self.assertEqual(store.all_host_findings("http://shop.test"), [])

    def test_control_the_same_analysis_finishes_with_the_analyze_reply(self):
        model = self._model(answer=True)
        job = self.poll(self.start(), "done")
        self.assertGreater(model.calls, 0)
        self.assertFalse(self.runs[-1].cancel.cancelled)
        reply = AnalysisResponse.model_validate(job["result"])
        self.assertEqual(reply.dispatched_agents, ["business_logic"])
        self.assertTrue(store.all_host_findings("http://shop.test"), "vacuous: nothing is stored either way")
        direct = self.client.post("/analyze", json=_BODY)
        self.assertEqual(set(direct.json()), set(job["result"]))


class JobRouteTests(_JobCase):
    def setUp(self):
        super().setUp()
        self.release = None
        self.seen: list[tuple] = []

        async def analyze(exchange, force_agents, attempt_rediscovery, **partition):
            self.seen.append((exchange.url, force_agents, partition, tool_runner_tags.current_run_tag()))
            self.release = asyncio.Event()
            await self.release.wait()
            return AnalysisResponse(coordinator_model="m", dispatched_agents=[], agent_reports=[], summary="s")
        self.stub(analyze)

    def _started(self, **body) -> str:
        before = len(self.seen)
        job_id = self.start(**body)
        wait_until(lambda: len(self.seen) > before)
        return job_id

    def _finish(self, job_id: str) -> dict:
        self.client.portal.call(self.release.set)
        return self.poll(job_id, "done")

    def test_request_reaches_the_analysis_and_the_finished_job_ignores_a_cancel(self):
        job_id = self._started(engagement_id="review-1")
        self.assertEqual(self.seen[0][:3], (_URL, ["business_logic"], {"engagement_id": "review-1"}))
        self.assertEqual(self._finish(job_id)["result"]["summary"], "s")
        self.assertEqual(self.cancel(job_id)["status"], "done")
        self.assertEqual(self.poll(job_id, "done")["result"]["summary"], "s")

    def test_cancel_stops_the_tools_of_this_analysis_only(self):
        class Tree:
            kill_requested = False
        job_id = self._started()
        mine, other = Tree(), Tree()
        for tag, tree in ((self.seen[0][3], mine), ("another-run", other)):
            tool_runner_tags.register(tag, tree)
            self.addCleanup(tool_runner_tags.unregister, tag, tree)
        self.cancel(job_id)
        self.poll(job_id, "cancelled")
        self.assertEqual((mine.kill_requested, other.kill_requested), (True, False))

    def test_cancel_before_the_first_step_is_terminal(self):
        start, cancel = endpoint(self.app, "analysis_job_start"), endpoint(self.app, "analysis_job_cancel")
        auth = f"Bearer {self.srv._mutation_token()}"

        async def both():
            job = await start(AnalysisRequest(**_BODY), authorization=auth)
            await cancel(job["job_id"], authorization=auth)
            return job["job_id"]
        job_id = asyncio.run(both())
        self.assertEqual(self.poll(job_id, "cancelled")["result"], None)
        self.assertEqual(self.seen, [], "vacuous: the analysis had started")

    def test_the_cap_refuses_and_a_finished_job_frees_its_place(self):
        with patch.object(self.srv, "_MAX_RUNNING_ANALYSIS_JOBS", 1):
            job_id = self._started()
            refused = self.client.post("/analyze/jobs", json=_BODY)
            self.assertEqual((refused.status_code, refused.headers.get("retry-after")), (503, "5"))
            self.assertEqual(len(self.seen), 1, "a refused analysis ran")
            self._finish(job_id)
            self._started()

    def test_finished_jobs_expire_and_running_ones_stay(self):
        done = self._started()
        self._finish(done)
        running = self._started()
        later = time.time() + self.srv._JOB_MEMORY_SECONDS + 5
        self.srv._evict_analysis_jobs(now=later)
        self.assertEqual(list(self.srv._ANALYSIS_JOBS), [running])
        self.assertEqual(self.client.get(f"/analyze/jobs/{done}").status_code, 404)

    def test_the_newest_finished_jobs_are_kept(self):
        jobs = []
        for _ in range(3):
            jobs.append(self._started())
            self._finish(jobs[-1])
        with patch.object(self.srv, "_MAX_RETAINED_TERMINAL_JOBS", 2):
            self.srv._evict_analysis_jobs()
        self.assertEqual(list(self.srv._ANALYSIS_JOBS), jobs[1:])

    def test_the_evidence_wipe_covers_the_hosts_finished_jobs(self):
        mine = self._started()
        self._finish(mine)
        other = self._started(exchange={**_BODY["exchange"], "url": "http://notshop.test/a"})
        self._finish(other)
        with patch.object(self.srv, "_WIPE_ENDPOINT_ENABLED", True):
            reply = self.client.delete("/engagement/shop.test/evidence")
        self.assertEqual(reply.json()["wiped"]["analysis_jobs"], 1, reply.text)
        self.assertEqual(list(self.srv._ANALYSIS_JOBS), [other])

    def test_refusals(self):
        self.assertEqual(self.client.get("/analyze/jobs/none").status_code, 404)
        self.assertEqual(self.client.post("/analyze/jobs/none/cancel").status_code, 404)
        self.assertEqual(self.client.post("/analyze/jobs", json={**_BODY, "unsafe_mode": True}).status_code, 403)
        anonymous = {"Authorization": "Bearer wrong"}
        job_id = self._started()
        for method, path in (("POST", "/analyze/jobs"), ("GET", f"/analyze/jobs/{job_id}"),
                             ("POST", f"/analyze/jobs/{job_id}/cancel")):
            with self.subTest(path=path):
                reply = self.client.request(method, path, headers=anonymous,
                                            json=_BODY if path == "/analyze/jobs" else None)
                self.assertEqual(reply.status_code, 401)
        self.assertEqual(len(self.seen), 1)
        self.assertEqual(self.poll(job_id, "running")["status"], "running")

    def test_a_failed_analysis_reports_the_status_analyze_answers_with(self):
        for error, status in ((OllamaCloudModelRefusedError("cloud model refused"), 409),
                              (RuntimeError("boom"), 500)):
            async def failing(*args, **kwargs):
                raise error
            with self.subTest(status=status), patch.object(self.srv.orchestrator, "analyze", failing):
                job = self.poll(self.start(), "error")
                self.assertEqual((job["error_status"], job["result"]), (status, None))
                self.assertTrue(job["error"])
                self.assertEqual(self.client.post("/analyze", json=_BODY).status_code, status)


if __name__ == "__main__":
    unittest.main()
