"""What the coverage ledger, the report and the run state claim about untested surface.

Driven through the real writer (ConfirmMixin._validate_findings and dispatch_plans, into
a temporary store) and the real readers (store.coverage_report, generate_report_for_host).
"""
from __future__ import annotations

import asyncio
import json
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from harness import plan_dispatch, planner, report_generator, run_handoff, store
from harness.control_outcome import CONTROL_FAILED, CONTROL_HELD, PARTIAL_COVERAGE
from harness.models import AgentReport, Finding, HttpExchange, TestPlan, ValidationReport, ValidationSubmission
from harness.orchestrator_confirm import ConfirmMixin
from harness.run_context import RunContext
from harness.testing_fixtures.fake_store import module_temp_store, temp_store
from harness.validators.base import ValidationResult
from harness.validators.registry import ValidatorRegistry

setUpModule, tearDownModule = module_temp_store()
HOST = "shop.example.com"
BASE = f"https://{HOST}"


class _Leg:
    """A validator with its own plan that answers with the next scripted result."""
    active, run_context, version, name = False, None, "test", "scripted"

    def __init__(self):
        self.answer = None

    def applies(self, finding, exchange):
        return True

    def plan(self, finding, exchange):
        return TestPlan(id=planner._plan_id("sql_injection_validation", finding, exchange),
                        capability="sql_injection_validation", finding_class="sqli", category="sqli",
                        source_exchange_url=exchange.url, execution_plane="local_tool",
                        source_exchange_hash=planner.exchange_fingerprint(exchange))

    async def validate(self, finding, exchange):
        await asyncio.sleep(0)
        if isinstance(self.answer, Exception):
            raise self.answer
        status, control = self.answer
        return ValidationResult(self.name, status, "sqli", summary=f"{status} {control}", control_outcome=control)


def _confirm(status, control="", *, path="/a?id=1", parameter="id"):
    """One finding through the real confirmation caller; its result is stored."""
    async def run():
        config = {"validators": {"enabled": True}}
        caller = ConfirmMixin()
        caller.config, caller.allowed_hosts = config, [HOST]
        caller.validator_registry = ValidatorRegistry(config)
        leg = _Leg()
        leg.answer = status if isinstance(status, Exception) else (status, control)
        caller.validator_registry.validators = {"scripted": leg}
        finding = Finding(vulnerability_class="sqli", confidence=0.6, severity="medium", summary="s", evidence="e",
                          suggested_test="t", basis="derived", parameter_name=parameter, parameter_location="query")
        context = RunContext.create(allowed_hosts=[HOST], config=config)
        try:
            await caller._validate_findings(HttpExchange(url=BASE + path, method="GET"),
                                            [AgentReport(agent="sqli", model="t", findings=[finding])],
                                            run_context=context)
        finally:
            await context.aclose()
    asyncio.run(run())


def _cell():
    return next(c for c in store.coverage_report(HOST) if c["category"] == "sqli")


class LedgerTests(unittest.TestCase):
    def setUp(self):
        temp_store(self)

    def test_a_held_control_over_every_planned_input_is_clean(self):
        _confirm("not_confirmed", CONTROL_HELD)
        cell = _cell()
        self.assertEqual((cell["status"], cell["not_tested"]), ("tested_clean", []))
        self.assertEqual((cell["tested"][0]["target"], cell["tested"][0]["parameter"]), (f"GET {BASE}/a?id=1", "id"))

    def test_a_negative_without_a_held_control_is_partly_tested(self):
        for control, why in ((PARTIAL_COVERAGE, "only part"), ("inconclusive", "inconclusive"),
                             ("not_run", "not run"), (CONTROL_FAILED, "did not behave"), ("", "no held control")):
            with self.subTest(control=control):
                temp_store(self)
                _confirm("not_confirmed", control)
                cell = _cell()
                self.assertEqual((cell["status"], cell["tested"]), ("partly_tested", []))
                self.assertIn(why, cell["not_tested"][0]["why"])

    def test_a_newer_failure_of_the_same_input_replaces_an_older_clean_result(self):
        for later, status in ((("error", ""), "blocked"), (("inconclusive", ""), "not_tested"),
                              ((RuntimeError("boom"), ""), "blocked")):
            with self.subTest(later=later):
                temp_store(self)
                _confirm("not_confirmed", CONTROL_HELD)
                _confirm(*later)
                self.assertEqual(_cell()["status"], status)

    def test_a_newer_clean_result_replaces_an_older_error_and_a_skip_replaces_nothing(self):
        _confirm("error")
        _confirm("not_confirmed", CONTROL_HELD)
        self.assertEqual(_cell()["status"], "tested_clean")
        _confirm("skipped")
        self.assertEqual(_cell()["status"], "tested_clean")

    def test_a_newer_skip_that_names_no_input_does_not_replace_an_older_unnamed_error(self):
        store.persist_test_plans(HttpExchange(url=BASE + "/a", method="GET"), [TestPlan(
            id="p1", capability="sql_injection_validation", finding_class="sqli", category="sqli",
            source_exchange_url=BASE + "/a", source_exchange_hash="h")])
        for status, expected in (("error", "blocked"), ("skipped", "blocked"), ("inconclusive", "not_tested")):
            ok, why = store.persist_validation_submission(ValidationSubmission(
                plan_id="p1", status=status, summary=status, executor="burp:sql_injection_validation",
                source_exchange_hash="h"))
            self.assertTrue(ok, why)
            self.assertEqual(_cell()["status"], expected, status)     # the last one is a real, newer result

    def test_one_error_does_not_hide_a_clean_run_of_another_endpoint_or_parameter(self):
        for other in ({"path": "/b?id=1"}, {"parameter": "sort"}):
            with self.subTest(other=other):
                temp_store(self)
                _confirm("not_confirmed", CONTROL_HELD)
                _confirm("error", **other)
                cell = _cell()
                self.assertEqual(cell["status"], "partly_tested")
                self.assertEqual((len(cell["tested"]), len(cell["not_tested"])), (1, 1))
                self.assertEqual(cell["not_tested"][0]["why"], "the attempt failed")
                # Plans carry no engagement: a URL no finding of this report lies on is not named.
                report = report_generator.generate_report_for_host(BASE)
                self.assertIn("**sqli** tested on `an input outside this report's findings`", report)
                self.assertNotIn(BASE + "/a", report)
                for path in ("/a?id=1", other.get("path", "/a?id=1")):
                    store.persist_findings(HttpExchange(url=BASE + path, method="GET"), "sqli", [Finding(
                        vulnerability_class="sqli", confidence=0.6, summary="s", evidence="e",
                        suggested_test="t", basis="derived")])
                report = report_generator.generate_report_for_host(BASE)
                self.assertIn(f"**sqli** tested on `GET {BASE}/a?id=1, parameter id`", report)
                self.assertIn("## Not Fully Tested", report)

    def test_a_planned_check_that_never_ran_is_named(self):
        _confirm("not_confirmed", CONTROL_HELD)
        exchange = HttpExchange(url=BASE + "/never", method="GET")
        store.persist_test_plans(exchange, [TestPlan(
            id="p-never", capability="sql_injection_validation", finding_class="sqli", category="sqli",
            source_exchange_url=exchange.url, source_exchange_hash="h")])
        cell = _cell()
        self.assertEqual(cell["status"], "partly_tested")
        self.assertEqual((cell["not_tested"][0]["target"], cell["not_tested"][0]["why"]),
                         (BASE + "/never", "planned, never run"))

    def test_dispatch_records_every_parameter_the_validator_answered_for(self):
        exchange = HttpExchange(url=BASE + "/a?id=1&sort=2", method="GET")
        plan = TestPlan(id="p1", capability="sql_injection_validation", finding_class="sqli", category="sqli",
                        source_exchange_url=exchange.url, source_exchange_hash="h")
        store.persist_test_plans(exchange, [plan])
        reports = [ValidationReport(validator="sqlmap", status=s, finding_class="sqli", method="GET", parameter=p,
                                    control_outcome=c)
                   for p, s, c in (("id", "not_confirmed", CONTROL_HELD), ("sort", "error", ""))]
        out = asyncio.run(plan_dispatch.dispatch_plans(object(), exchange, [plan], [], reports, max_dispatch=0))
        self.assertEqual(out["bound"], ["p1"])
        cell = _cell()
        self.assertEqual(cell["status"], "partly_tested")
        self.assertEqual(([e["parameter"] for e in cell["tested"]], [e["parameter"] for e in cell["not_tested"]]),
                         (["id"], ["sort"]))

    def test_a_row_stored_before_controls_were_recorded_is_not_clean(self):
        _confirm("not_confirmed", CONTROL_HELD)
        conn = store._connect()
        try:
            conn.execute("DELETE FROM validation_run_legs")
            conn.commit()
        finally:
            conn.close()
        self.assertEqual(_cell()["status"], "partly_tested")


    def test_a_database_of_the_version_before_gains_the_table_and_keeps_its_runs(self):
        _confirm("not_confirmed", CONTROL_HELD)
        conn = sqlite3.connect(store._DB_PATH)
        conn.execute("DROP TABLE validation_run_legs")
        conn.execute("DELETE FROM schema_version WHERE version >= 6")
        conn.commit()
        conn.close()
        older = Path(shutil.copy(store._DB_PATH, Path(store._DB_PATH).with_name("older.db")))
        with mock.patch.object(store, "_DB_PATH", older):       # a file this process never set up
            self.assertEqual(_cell()["status"], "partly_tested")
            _confirm("not_confirmed", CONTROL_HELD)
            self.assertEqual(_cell()["status"], "tested_clean")


class ControlledNegativeOrderTests(unittest.TestCase):
    PROOF = {"verdict": "controlled_negative", "validator": "v", "created_at": 1, "executed": True}

    def _entries(self, *later, **finding):
        from harness.report_negatives import tested_clean_entries
        row = {"vulnerability_class": "sqli", "method": "GET", "url": BASE, "case_id": "c", **finding}
        return tested_clean_entries([row], {"c": [self.PROOF, *later]}, [])

    def test_only_the_newest_attempt_of_a_check_counts(self):
        self.assertEqual(len(self._entries()), 1)
        self.assertEqual(self._entries({**self.PROOF, "verdict": "error", "created_at": 2}), [])
        self.assertEqual(len(self._entries({**self.PROOF, "validator": "w", "verdict": "error", "created_at": 2})), 1)
        self.assertEqual(self._entries(confirmed=True), [])


class RunStateTests(unittest.TestCase):
    """GET /report's entry point, after the run states a job leaves behind."""

    def setUp(self):
        temp_store(self)
        self.out = tempfile.TemporaryDirectory()
        self.addCleanup(self.out.cleanup)
        self.config = {"runs": {"output_dir": self.out.name}}

    def _run(self, status, *, phases=(), sent=0, answered=0, clean=False):
        handoff = run_handoff.RunHandoff("run1", host=HOST, base_url=BASE, output_dir=self.out.name)
        for name in phases:
            handoff.phase_event("begin", name)
            handoff.phase_event("end", name)
        for _ in range(answered):
            handoff.note_send(method="GET", url=BASE, executed=True, outcome="ok")
        for _ in range(sent - answered):
            handoff.note_send(method="GET", url=BASE, executed=True, outcome="error")
        ctx = type("Ctx", (), {"handoff": handoff, "budget": type("B", (), {"used": sent})()})()
        run_handoff.finish(ctx, status)
        if clean:
            _confirm("not_confirmed", CONTROL_HELD)
        return report_generator.generate_report_for_host(BASE, config=self.config)

    def test_never_run(self):
        report = report_generator.generate_report_for_host(BASE, config=self.config)
        self.assertIn("No engagement run is recorded for this host: no active testing was run.", report)
        self.assertNotIn("This run recorded", report)

    def test_cancelled_run_says_how_far_it_got(self):
        report = self._run("cancelled", phases=run_handoff.RUN_PHASES[:2], sent=4, answered=4, clean=True)
        self.assertIn(f"was cancelled after 2 of {len(run_handoff.RUN_PHASES)} phases", report)
        self.assertNotIn("That is the result", report)
        self.assertIn("before its first phase and sent no request", self._run("cancelled"))

    def test_a_run_that_sent_nothing_or_got_no_answer(self):
        self.assertIn("sent no request, so it tested nothing", self._run("done", phases=run_handoff.RUN_PHASES))
        self.assertIn("got no answer to its own requests (3 counted)",
                      self._run("done", phases=run_handoff.RUN_PHASES, sent=3))

    def test_control_a_completed_run_reports_its_result(self):
        report = self._run("done", phases=run_handoff.RUN_PHASES, sent=9, answered=9, clean=True)
        self.assertIn("This run recorded **zero findings**. That is the result: 1 class/target", report)
        self.assertNotIn("The latest run on this host", report)

    def test_findings_of_a_stopped_run_carry_its_state(self):
        store.persist_findings(HttpExchange(url=BASE + "/x", method="GET"), "xss", [Finding(
            vulnerability_class="xss", confidence=0.7, summary="s", evidence="e", suggested_test="t", basis="derived")])
        quiet = report_generator.generate_report_for_host(BASE, config=self.config)
        self.assertNotIn("## Run Status", quiet)
        self.assertIn("## Run Status", self._run("error", phases=("discovery",), sent=1, answered=1))
        doc = json.loads((Path(self.out.name) / "run1.handoff.json").read_text())
        self.assertEqual((doc["requests_sent"], doc["requests_answered"]), (1, 1))


if __name__ == "__main__":
    unittest.main()
