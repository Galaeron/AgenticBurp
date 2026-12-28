"""A run ends as what it is when its model review did not take place (review_outcome.py).

Through the server's HTTP routes with the real agents and an unreachable model: the job, the
run list, the manifest, the handoff, the report and the SARIF export name the failed review;
the control, the same run with a model that answers, ends `done` with a complete review and no
notice. The rest are the counting rules and the page of a partly reviewed run."""
import asyncio
import contextlib
import json
import socket
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from harness import (assessment_health, model_cost, orchestrator_review, review_outcome, run_context, run_handoff, run_queue,
                     server_routes_reports, test_review_overlap as overlap, test_server_run_e2e as e2e)
from harness.models import AgentReport, AnalysisResponse, HttpExchange
from harness.ollama_client_errors import ModelCostLimitError
from harness.orchestrator import Orchestrator
from harness.testing_fixtures.fake_store import module_temp_store

setUpModule, tearDownModule = module_temp_store()


def closed_port() -> int:
    """A loopback port nobody listens on."""
    with contextlib.closing(socket.socket()) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def _exchange(n: int) -> HttpExchange:
    return HttpExchange(url=f"https://captured.example/item?id={n}", method="GET", response_status=200,
                        response_headers={"Content-Type": "application/json"}, response_body="{}")


class UnreachableModelRunTests(unittest.TestCase):
    setUp, tearDown = e2e.ServerRunEndToEndTest.setUp, e2e.ServerRunEndToEndTest.tearDown
    _fixture = e2e.ServerRunEndToEndTest._fixture

    def _run(self, *, answers: bool, engagement: dict | None = None):
        config = e2e._config(active=True)
        config["engagement"].update(engagement or {})
        config["ollama"] = {"base_url": f"http://127.0.0.1:{closed_port()}", "timeout_seconds": 2, "transient_retries": 0}
        install = patch("harness.test_server_run_e2e._install_silent_model")
        with patch("harness.test_server_run_e2e._config", lambda active: config):
            if answers:
                run = e2e._ServerRun(self, active=True)
            else:
                with install:   # the real client, at a port nobody listens on
                    run = e2e._ServerRun(self, active=True)
        fixture = self._fixture("patched")
        job = run.poll(run.start(fixture).json()["job_id"])
        listed = next(j for j in run.client.get("/ui/api/runs").json()["jobs"] if j["job_id"] == job["job_id"])
        read = lambda suffix: json.loads((run.output_dir / f"{job['job_id']}{suffix}").read_text(encoding="utf-8"))
        report = run.client.get("/report", params={"url": fixture.base}).text
        sarif = run.client.get("/report/sarif", params={"url": fixture.base}).json()
        return job, listed, read(".json"), read(".handoff.json"), report, sarif

    def test_an_unreachable_model_ends_the_run_as_failed_everywhere(self):
        job, listed, manifest, handoff, report, sarif = self._run(answers=False)
        review = job["result"]["model_review"]
        exchanges = review["exchanges"]
        self.assertGreater(exchanges["total"], 0)
        self.assertEqual((review["status"], exchanges["failed"], exchanges["reviewed"]), ("failed", exchanges["total"], 0))
        self.assertGreater(review["agents"]["run"], 0)
        self.assertEqual(review["agents"]["failed"], review["agents"]["run"])
        self.assertEqual(job["status"], "error")
        self.assertIn(f"{exchanges['total']} of {exchanges['total']} exchange(s) got no model review", job["error"])
        self.assertIn("First error:", job["error"])
        # The result with what the deterministic checks did is kept, and every surface agrees.
        self.assertTrue(job["result_available"])
        self.assertEqual((listed["status"], listed["model_review"]["status"]), ("error", "failed"))
        self.assertEqual((manifest["completion_status"], manifest["model_review"]["status"]), ("error", "failed"))
        self.assertEqual((handoff["status"], handoff["model_review"]["status"]), ("error", "failed"))
        self.assertIn(f"Newest run `{job['job_id']}` (error): The model review did not take place", report)
        newest = sarif["runs"][0]["properties"]["newest_run"]
        self.assertEqual((newest["run_id"], newest["status"], newest["model_review"]["status"]), (job["job_id"], "error", "failed"))

    def test_control_a_model_that_answers_ends_done_with_a_complete_review(self):
        job, listed, manifest, handoff, report, sarif = self._run(answers=True)
        review = job["result"]["model_review"]
        self.assertEqual((job["status"], job["error"], review["status"], review["reason"]), ("done", None, "complete", ""))
        self.assertGreater(review["exchanges"]["reviewed"], 0)
        self.assertEqual({listed["status"], manifest["completion_status"], handoff["status"],
                          sarif["runs"][0]["properties"]["newest_run"]["status"]}, {"done"})
        self.assertNotIn("model review", report)

    def test_a_run_only_the_operators_limit_stopped_ends_done_and_names_the_limit_everywhere(self):
        job, listed, manifest, handoff, report, sarif = self._run(answers=True, engagement={"capture_review_limit": 1})
        review = job["result"]["model_review"]
        total = review["exchanges"]["total"]
        why = f"reviewed 1 of {total}: the limit engagement.capture_review_limit was reached"
        self.assertGreater(total, 1)
        self.assertEqual((job["status"], job["error"], review["reason"]), ("done", None, why))
        newest = sarif["runs"][0]["properties"]["newest_run"]
        for block in (review, listed["model_review"], manifest["model_review"], handoff["model_review"], newest["model_review"]):
            self.assertEqual((block["status"], block["reason"], [x["setting"] for x in block["limits"]]),
                             ("limited", why, ["engagement.capture_review_limit"]))
        self.assertEqual({listed["status"], manifest["completion_status"], handoff["status"], newest["status"]}, {"done"})
        self.assertIn(f"(done): The model review stopped at a limit: {why}.", report)
        self.assertIn(why, run_handoff.render_markdown({"handoff": handoff}))


class SettingOfALimitTests(unittest.TestCase):
    """Which setting a run names, through investigate_engagement and analyze."""

    def test_the_deadline_that_ended_the_review_is_the_one_named(self):
        inline = {"investigation_seconds": 12, "review_overlap": False, "phase_slices": {"capture_review": 1, "final_passes": 11}}
        beside = {"investigation_seconds": 60, "capture_review_seconds": 2, "phase_slices": {"capture_review": 1, "final_passes": 59}}
        own, run = "engagement.capture_review_seconds", "engagement.investigation_seconds"
        cases = [("its own seconds", {"capture_review_seconds": 1, "investigation_seconds": 60}, own, {}),
                 ("its share of the investigation", inline, run, {}),
                 ("that share, sooner than its own seconds", {**inline, "capture_review_seconds": 8}, run, {}),
                 ("its own seconds, beside the drive", beside, own, {"drive_seconds": 3.5})]
        for name, engagement, setting, more in cases:
            with self.subTest(name):
                more = more or {"drive_requests": 1}
                result, _ = overlap._Run({**engagement, "retry_rounds": {"max_rounds": 0}}, model_seconds=0.15, **more).run()
                block = result["model_review"]
                self.assertEqual((block["status"], [x["setting"] for x in block["limits"]]), ("limited", [setting]), block)

    def _analyze(self, error=None, **config):
        orch = Orchestrator({**e2e._config(active=False), **config})
        orch.allowed_hosts = ["captured.example"]
        model = overlap._SlowModel(0)
        if error is not None:
            async def refuse(*_args, **_kwargs):
                raise error
            model.chat_json = model.chat_json_metered = refuse
        overlap._install(orch, model)
        run = run_context.RunContext.create(allowed_hosts=orch.allowed_hosts)

        async def go():
            async with run:
                if error is not None:
                    run._model_spend = model_cost.RunSpend(1.0)
                    run._model_spend.stopped = str(error)
                return await orch.analyze(_exchange(7), _from_discovery=True, run_context=run)
        return asyncio.run(go()).review

    def test_an_analysis_the_token_budget_or_the_cost_limit_stopped_names_it(self):
        self.assertEqual(self._analyze(effort_budget={"mode": "hard", "total_tokens": 0}).limit, "effort_budget.total_tokens")
        cost = self._analyze(ModelCostLimitError("model cost limit reached: $1 spent"))
        self.assertEqual((cost.status, cost.limit), ("failed", "ollama.max_cost_usd"))
        self.assertEqual(self._analyze(ModelCostLimitError("model cost limit cannot be kept: no price")).limit, "")
        self.assertEqual(self._analyze().status, "complete")   # control


class CountingTests(unittest.TestCase):
    ok = review_outcome.of_analysis(3, [])
    part = review_outcome.of_analysis(3, ["TimeoutError: slow"])
    lost = review_outcome.of_analysis(2, ["down", "down"])

    def test_one_analysis(self):
        self.assertEqual([b["status"] for b in (self.ok, self.part, self.lost)], ["complete", "incomplete", "failed"])
        self.assertIn("1 of 3 agent(s) failed: TimeoutError: slow", self.part["reason"])
        blocked = review_outcome.of_analysis(0, [], not_analyzed="no agent ran: budget spent")
        self.assertEqual((blocked["status"], blocked["reason"]), ("failed", "no agent ran: budget spent"))

    def test_a_run_is_complete_only_when_every_exchange_and_probe_was_reviewed(self):
        probe = {"path": "/a", "specialty": "sqli", "stop_reason": "gave_up"}
        broken = {"path": "/a", "specialty": "sqli", "error": "ConnectError()"}
        cases = [([self.ok, self.ok], {}, "complete", "done"),
                 ([self.ok, self.part], {}, "incomplete", "incomplete"),
                 ([self.ok, self.lost], {}, "incomplete", "incomplete"),
                 ([self.lost, self.lost], {}, "failed", "error"),
                 ([self.lost], {"unreviewed": 2}, "failed", "error"),
                 ([self.ok], {"unreviewed": 1}, "incomplete", "incomplete"),
                 ([], {}, "incomplete", "incomplete"),
                 ([self.ok], {"outcomes": [broken]}, "incomplete", "incomplete"),
                 ([self.ok], {"outcomes": [broken, probe]}, "complete", "done"),   # a later probe replaced it
                 ([self.ok], {"outcomes": [probe]}, "complete", "done")]
        for blocks, more, status, job in cases:
            with self.subTest(blocks=[b["status"] for b in blocks], **{k: str(v) for k, v in more.items()}):
                block = review_outcome.summary(blocks, **more)
                self.assertEqual(block["status"], status, block)
                self.assertEqual(review_outcome.job_status({"model_review": block})[0], job)
                self.assertEqual(bool(block["reason"]), status != "complete")
                self.assertEqual(block["limits"], [])
        # A result that says nothing about its review is not turned into a failure.
        self.assertEqual(review_outcome.job_status({"findings": []}), ("done", None))

    def test_a_review_only_a_limit_stopped_is_done_and_says_which(self):
        cost = ["ModelCostLimitError: operation failed", "model cost limit reached: $1 spent"]
        capped = review_outcome.of_analysis(3, cost, cost_limited=True)
        budget = review_outcome.of_analysis(0, [], not_analyzed="no agent ran", limit=review_outcome.TOKENS)
        self.assertEqual((capped["limit"], budget["limit"]), ("ollama.max_cost_usd", "effort_budget.total_tokens"))
        # Another failure beside it, or a cost limit that cannot be kept, is a failure.
        mixed = review_outcome.of_analysis(3, [*cost, "TimeoutError: slow"], cost_limited=True)
        unkept = review_outcome.of_analysis(3, cost)
        self.assertEqual((mixed["limit"], unkept["limit"], self.ok["limit"]), ("", "", ""))
        by_count = {"unreviewed": 2, "limits": {review_outcome.REVIEW_COUNT: 2}}
        stopped = {"path": "/a", "specialty": "sqli", "stop_reason": "error", "handoff_note": "LLM call failed: model cost limit reached: $1"}
        cases = [([self.ok], by_count, "limited", "done", "reviewed 1 of 3: the limit engagement.capture_review_limit was reached"),
                 ([self.ok, budget], {}, "limited", "done", "reviewed 1 of 2: the limit effort_budget.total_tokens was reached"),
                 ([self.ok, capped], by_count, "limited", "done", "reviewed 1 of 4: the limits engagement.capture_review_limit and ollama.max_cost_usd were reached"),
                 ([self.ok], {"outcomes": [stopped], "cost_limited": True}, "limited", "done", "the limit ollama.max_cost_usd was reached"),
                 ([self.ok], {"outcomes": [stopped]}, "incomplete", "incomplete", "1 of 1 agent probe(s) failed"),
                 ([self.ok, self.part], by_count, "incomplete", "incomplete", "1 of 4 exchange(s) were reviewed by only some of their agents; "),
                 ([self.ok, self.lost], by_count, "incomplete", "incomplete", "reviewed 1 of 4: the limit engagement.capture_review_limit was reached"),
                 ([self.ok, mixed], {}, "incomplete", "incomplete", "agent review(s) failed"),
                 ([self.ok], {"unreviewed": 3, "limits": {review_outcome.REVIEW_COUNT: 2, "": 1}}, "incomplete", "incomplete", "1 of 4 exchange(s) were not reviewed before"),
                 ([self.lost], by_count, "failed", "error", "1 of 3 exchange(s) got no model review"),
                 # A limit does not excuse a run that reviewed nothing.
                 ([budget], {}, "failed", "error", "reviewed 0 of 1"),
                 ([], by_count, "incomplete", "incomplete", "reviewed 0 of 2")]
        for blocks, more, status, job, reason in cases:
            with self.subTest(blocks=[b["status"] for b in blocks], more=str(more)):
                block = review_outcome.summary(blocks, **more)
                self.assertEqual((block["status"], review_outcome.job_status({"model_review": block})[0]), (status, job), block)
                self.assertIn(reason, block["reason"])
        block = review_outcome.summary([self.ok], **by_count)
        self.assertEqual(block["limits"], [{"setting": "engagement.capture_review_limit", "reason": "capture review limit", "exchanges": 2}])
        self.assertEqual(review_outcome.line(block), "The model review stopped at a limit: reviewed 1 of 3: "
                                                     "the limit engagement.capture_review_limit was reached.")

    def test_the_cost_limit_counts_only_when_it_was_reached(self):
        for stopped, reached in (("model cost limit reached: $1", True), ("model cost limit cannot be kept: no price", False), ("", False)):
            run = SimpleNamespace(_model_spend=model_cost.RunSpend(1.0))
            run._model_spend.stopped = stopped
            self.assertEqual(review_outcome.cost_limit_reached(run), reached)
        self.assertFalse(review_outcome.cost_limit_reached(None))

    def test_the_report_notice_only_opens_a_report_whose_newest_run_was_not_reviewed(self):
        def notice(blocks):
            return server_routes_reports.review_notice(
                {"job_id": "r1", "status": "x", "result_summary": {"model_review": review_outcome.summary(blocks)}})
        self.assertIn("2 of 2 exchange(s)", notice([self.lost, self.lost]))
        self.assertEqual((notice([self.ok]), server_routes_reports.review_notice(None),
                          server_routes_reports.review_notice({"job_id": "old", "status": "done"})), ("", "", ""))


class CaptureReviewTests(unittest.IsolatedAsyncioTestCase):
    async def _review(self, run, fail, journal, **bounds):
        class Orchestrator:
            async def analyze(self, exchange, **_kwargs):
                bad = exchange.url[-1] in fail
                report = AgentReport(agent="sqli", model="m", findings=[], raw_error="model gone" if bad else None)
                return AnalysisResponse(coordinator_model="m", dispatched_agents=["sqli"], agent_reports=[report], summary="",
                                        review=review_outcome.of_analysis(1, ["model gone"] if bad else []))
        state = SimpleNamespace(record_template=lambda *a: None, ingest_findings=lambda *a: None)
        captured, seen, failed = [_exchange(n) for n in range(3)], bounds.pop("seen", set()), set()
        await orchestrator_review.review_captured_exchanges(
            Orchestrator(), state, captured, run_context=run, seen=seen, model_failed=failed,
            on_review=lambda key, value: journal.append(key), **bounds)
        return review_outcome.run_summary(run, captured, seen), seen, failed

    async def test_failed_captures_are_counted_retried_and_not_journaled(self):
        run, journal = SimpleNamespace(), []
        block, seen, failed = await self._review(run, "1", journal)
        self.assertEqual((block["status"], block["exchanges"]["failed"], block["exchanges"]["reviewed"]), ("incomplete", 1, 2))
        self.assertIn("model gone", block["cause"])
        bad = assessment_health.observation_key(_exchange(1))
        self.assertEqual(failed, {bad})
        self.assertEqual(len(journal), 2)
        self.assertNotIn(bad, journal)   # a resumed run reviews it again
        # A retry round that succeeds makes the review complete.
        block, _, _ = await self._review(run, "", journal, seen=seen - failed)
        self.assertEqual((block["status"], block["exchanges"]["total"]), ("complete", 3))
        self.assertIn(bad, journal)

    async def test_captures_a_limit_left_are_counted(self):
        block, _, _ = await self._review(SimpleNamespace(), "", [], max_reviews=1)
        self.assertEqual((block["status"], block["exchanges"]["unreviewed"], block["exchanges"]["reviewed"]), ("limited", 2, 1))
        block, _, _ = await self._review(SimpleNamespace(), "0", [], max_reviews=2)   # one of the two reviewed failed
        self.assertEqual((block["status"], block["limits"][0]["exchanges"]), ("incomplete", 1))

    async def test_each_stop_names_the_setting_behind_it(self):
        async def stopped(reason=None, *, own=False, **bounds):
            run, asked = SimpleNamespace(), []
            review_outcome.name_deadline(run, own=own)
            if reason:   # after the first capture
                bounds["should_stop"] = lambda: asked.append(1) or (reason if len(asked) > 1 else None)
            block, _, _ = await self._review(run, "", [], **bounds)
            return block["status"], [x["setting"] for x in block["limits"]]
        self.assertEqual(await stopped(run_queue.TIME_BUDGET, own=True), ("limited", ["engagement.capture_review_seconds"]))
        self.assertEqual(await stopped(run_queue.TIME_BUDGET), ("limited", ["engagement.investigation_seconds"]))
        self.assertEqual(await stopped(run_queue.DRAIN_REASON, own=True), ("limited", ["engagement.investigation_seconds"]))
        for other in (run_queue.ENGAGEMENT_END, "cancellation"):   # no limit of the operator
            self.assertEqual(await stopped(other), ("incomplete", []))
        # What a limit left and a later round reviewed is no gap.
        run = SimpleNamespace()
        _, seen, _ = await self._review(run, "", [], max_reviews=1)
        block, _, _ = await self._review(run, "", [], seen=seen)
        self.assertEqual((block["status"], block["limits"]), ("complete", []))


if __name__ == "__main__":
    unittest.main()
