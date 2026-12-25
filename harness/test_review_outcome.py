"""A run ends as what it is when its model review did not take place (review_outcome.py).

Through the server's HTTP routes with the real agents and an unreachable model: the job, the
run list, the manifest, the handoff, the report and the SARIF export name the failed review;
the control, the same run with a model that answers, ends `done` with a complete review and no
notice. The rest are the counting rules and the page of a partly reviewed run."""
import contextlib
import json
import socket
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from harness import assessment_health, orchestrator_review, review_outcome, server_routes_reports, test_server_run_e2e as e2e
from harness.models import AgentReport, AnalysisResponse, HttpExchange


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

    def _run(self, *, answers: bool):
        config = e2e._config(active=True)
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
        # A result that says nothing about its review is not turned into a failure.
        self.assertEqual(review_outcome.job_status({"findings": []}), ("done", None))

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
        self.assertEqual((block["status"], block["exchanges"]["unreviewed"], block["exchanges"]["reviewed"]), ("incomplete", 2, 1))


if __name__ == "__main__":
    unittest.main()
