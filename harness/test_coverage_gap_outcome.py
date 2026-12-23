"""The coverage gap feed's outcome and its report section.

A fed gap's cell takes the verdict the sweep's shape leg returned for it: a clean run
of the cell's own leg marks it not_detected, a refused or failed send keeps it untested
with the reason, a finding marks it detected. The engagement legs log each shape-leg
dispatch (`_EngagementLegs.precondition`), the worklist sweep hands this sweep's part of
that log to the gap feed, and the report prints the run's `gap_feedback`. Each rule has
a negative control."""
from __future__ import annotations

import asyncio
import tempfile
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest import mock

from harness import coverage_tracker
from harness import coverage_tracker_gaps as gaps
from harness import report_generator, report_sections, run_handoff, worklist_investigator
from harness.coverage_model import CellStatus
from harness.coverage_tracker import CoverageTracker
from harness.models import HttpExchange
from harness.orchestrator_chain_coverage import ChainCoverageMixin
from harness.orchestrator_chain_legs import _EngagementLegs
from harness.orchestrator_chain_worklist import _WorklistSweep
from harness.safety_gate import SafetyGateBlocked

SQLI, CORS = "WSTG-INJT-05", "WSTG-CLNT-07"      # sqlmap, cors: both caller-independent
CSRF = "WSTG-SESS-05"                            # csrf: depends on the caller
EP = "GET /api/items"
ALICE, BOB = "alice", "bob"
_UNREACHED = "endpoint not reached in this run's node budget (leg available, not attempted)"
_REAL_REFRESH = coverage_tracker.refresh_after_retry_rounds


def _tracker(*cells):
    t = CoverageTracker()
    for ident, check in cells:
        t.matrix.record(ident, EP, check, status=CellStatus.SKIPPED, reason=_UNREACHED)
    t.endpoints[EP] = {"method": "GET", "path": "/api/items"}
    return t


def _leg(leg, status, *, principal=ALICE, confirmed=False, reason=""):
    return {"endpoint": EP, "vulnerability_class": "sqli", "principal": principal,
            "runs": [{"leg": leg, "status": status, "confirmed": confirmed, "reason": reason}]}


class _Sweep:
    def __init__(self, legs=(), outcomes=None):
        self.legs, self.outcomes = list(legs), outcomes or [{"path": "/api/items", "findings_detail": []}]

    async def __call__(self, st, rs, deadline=None, only=None, summary_out=None):
        if summary_out is not None:
            summary_out.update(skipped=[], legs=list(self.legs))
        return [dict(o) for o in self.outcomes], []


def _run_step(tracker, sweep, *, state=None, roles=()):
    orch = SimpleNamespace(validator_registry=SimpleNamespace(active_enabled=True))
    disc = SimpleNamespace(_run_budget=SimpleNamespace(remaining=None), _investigation_deadline=None,
                           state=state or SimpleNamespace(endpoints={}), _errors=[])
    wl = SimpleNamespace(_investigate=sweep, outcomes=[], all_findings=[])
    cov = SimpleNamespace(_coverage_trackers=[tracker], coverage={"legs_driven": 3}, investigated_keys=set())
    asyncio.run(ChainCoverageMixin._coverage_step_gap_feed(
        orch, SimpleNamespace(roles=list(roles)), disc, wl, cov))
    return cov.coverage


def _fed(coverage):
    return {g["check"]: g for g in coverage["gap_feedback"]["fed"]}


class FedGapOutcomeTests(unittest.TestCase):
    def test_clean_sweep_marks_the_cell_not_detected(self):
        t = _tracker((ALICE, SQLI))
        coverage = _run_step(t, _Sweep([_leg("sqlmap", "not_confirmed")]))
        g = _fed(coverage)[SQLI]
        self.assertEqual((g["outcome"], g["status_after"]), ("tested", "not_detected"))
        self.assertNotIn("reason", g)
        self.assertTrue(t.matrix.get(ALICE, EP, SQLI).executed)
        self.assertEqual(coverage["gap_feedback"]["still_untested"], 0)
        self.assertEqual(coverage["not_detected"], 1)     # the report is re-issued

    def test_control_no_leg_run_stays_untested(self):
        t = _tracker((ALICE, SQLI))
        g = _fed(_run_step(t, _Sweep([])))[SQLI]
        self.assertEqual((g["outcome"], g["status_after"]), ("still_untested", "skipped"))
        self.assertEqual(g["reason"], "no leg verdict for this cell")
        self.assertFalse(t.matrix.get(ALICE, EP, SQLI).executed)

    def test_refused_send_stays_untested_with_the_reason(self):
        t = _tracker((ALICE, SQLI))
        g = _fed(_run_step(t, _Sweep([_leg(None, "blocked", reason="SafetyGateBlocked: write denied")])))[SQLI]
        self.assertEqual((g["outcome"], g["status_after"]), ("still_untested", "blocked"))
        self.assertIn("refused", g["reason"])
        self.assertIn("write denied", g["reason"])
        self.assertFalse(t.matrix.get(ALICE, EP, SQLI).executed)

    def test_failed_send_stays_untested_with_the_reason(self):
        g = _fed(_run_step(_tracker((ALICE, SQLI)),
                           _Sweep([_leg(None, "error", reason="ConnectError: reset")])))[SQLI]
        self.assertEqual((g["outcome"], g["status_after"]), ("still_untested", "error"))
        self.assertIn("failed", g["reason"])

    def test_a_leg_with_no_verdict_is_not_a_clean_sweep(self):
        g = _fed(_run_step(_tracker((ALICE, SQLI)), _Sweep([_leg("sqlmap", "skipped")])))[SQLI]
        self.assertEqual(g["outcome"], "still_untested")
        self.assertIn("sqlmap leg skipped", g["reason"])

    def test_confirming_leg_marks_the_cell_confirmed(self):
        g = _fed(_run_step(_tracker((ALICE, SQLI)),
                           _Sweep([_leg("sqlmap", "confirmed", confirmed=True)])))[SQLI]
        self.assertEqual((g["outcome"], g["status_after"]), ("tested", "confirmed"))

    def test_another_legs_verdict_does_not_test_the_cell(self):
        t = _tracker((ALICE, SQLI), (ALICE, CORS))
        fed = _fed(_run_step(t, _Sweep([_leg("cors", "not_confirmed")])))
        self.assertEqual(fed[CORS]["status_after"], "not_detected")
        self.assertEqual(fed[SQLI]["outcome"], "still_untested")
        self.assertIn("no sqlmap leg ran", fed[SQLI]["reason"])

    def test_identity_must_match_for_a_caller_dependent_check(self):
        fed = _fed(_run_step(_tracker((ALICE, CSRF)), _Sweep([_leg("csrf", "not_confirmed", principal=BOB)])))
        self.assertEqual(fed[CSRF]["outcome"], "still_untested")
        fed = _fed(_run_step(_tracker((ALICE, CSRF)), _Sweep([_leg("csrf", "not_confirmed")])))
        self.assertEqual(fed[CSRF]["status_after"], "not_detected")
        # sqlmap's verdict does not depend on the caller: another identity's run counts.
        fed = _fed(_run_step(_tracker((ALICE, SQLI)), _Sweep([_leg("sqlmap", "not_confirmed", principal=BOB)])))
        self.assertEqual(fed[SQLI]["status_after"], "not_detected")

    def test_a_finding_marks_the_cell_detected(self):
        ident = "anonymous"   # the probe identity when the run has no roles
        t = CoverageTracker()
        t.matrix.record(ident, EP, SQLI, status=CellStatus.SKIPPED, reason=_UNREACHED)
        t.endpoints[EP] = {"method": "GET", "path": "/api/items"}
        ep = SimpleNamespace(path="/api/items", method="GET", access={}, reachable_roles=[],
                             object_scoped=False, template=None,
                             findings=[{"vulnerability_class": "SQL Injection", "confirmed": False}])
        state = SimpleNamespace(endpoints={EP: ep})
        g = _fed(_run_step(t, _Sweep([]), state=state))[SQLI]
        self.assertEqual((g["outcome"], g["status_after"]), ("tested", "detected"))

    def test_refresh_keeps_previous_when_nothing_changed(self):
        t = _tracker((ALICE, SQLI))
        previous = {"legs_driven": 3}
        state = SimpleNamespace(endpoints={})
        self.assertIs(_REAL_REFRESH(t, previous, state, []), previous)
        self.assertIsNot(_REAL_REFRESH(t, previous, state, [], recorded=1), previous)


def _legs_object(confirm):
    legs = _EngagementLegs.__new__(_EngagementLegs)
    legs.args = SimpleNamespace(roles=[], base_url="http://t", run_context=None, objective_class=None)
    legs.leg_log = []
    legs.confirm = confirm.__get__(legs)
    return legs


_NODE = {"method": "GET", "path": "/api/items"}
_EX = HttpExchange(url="http://t/api/items?q=1", method="GET", request_headers={})


class LegLogTests(unittest.TestCase):
    def _precondition(self, confirm):
        legs = _legs_object(confirm)
        with mock.patch("harness.orchestrator_chain_legs.shape_precondition_legs",
                        return_value=[("sqli", _EX)]):
            out = asyncio.run(legs.precondition(_NODE, _EX))
        return legs.leg_log, out

    def test_unconfirmed_verdict_is_logged_and_not_returned(self):
        async def confirm(self, f, ex):
            await self.apply(f, SimpleNamespace(status="not_confirmed", confirmed=False, summary="clean",
                                                manual_verification=""), "sqlmap", 0.95, ex)
        log, out = self._precondition(confirm)
        self.assertEqual(out, [])
        (entry,) = log
        self.assertEqual((entry["endpoint"], entry["principal"]), (EP, "anonymous"))
        self.assertEqual(entry["runs"], [{"leg": "sqlmap", "status": "not_confirmed", "confirmed": False,
                                          "reason": "clean"}])

    def test_failed_leg_is_logged_as_error(self):
        from harness.orchestrator_chain_legs import _leg_failed

        async def confirm(self, f, ex):
            return _leg_failed(RuntimeError("reset"), ex, None, f)
        log, _ = self._precondition(confirm)
        self.assertEqual([r["status"] for r in log[0]["runs"]], ["error"])

    def test_refused_send_is_logged_as_blocked_and_still_raised(self):
        async def confirm(self, f, ex):
            raise SafetyGateBlocked(SimpleNamespace(reason="write denied"))
        legs = _legs_object(confirm)
        with mock.patch("harness.orchestrator_chain_legs.shape_precondition_legs",
                        return_value=[("sqli", _EX)]):
            with self.assertRaises(SafetyGateBlocked):
                asyncio.run(legs.precondition(_NODE, _EX))
        self.assertEqual([r["status"] for r in legs.leg_log[0]["runs"]], ["blocked"])

    def test_returned_finding_carries_no_leg_runs(self):
        async def confirm(self, f, ex):
            f["confirmed"] = True
        _, out = self._precondition(confirm)
        self.assertEqual(len(out), 1)
        self.assertNotIn("_leg_runs", out[0])


class SweepLegSliceTests(unittest.TestCase):
    def test_summary_out_gets_only_this_sweeps_legs(self):
        leg_log = [{"endpoint": "GET /old", "runs": []}]

        async def precondition(node, exchange):
            return []
        precondition.leg_log = leg_log

        async def fake_investigate(*a, **k):
            leg_log.append({"endpoint": EP, "runs": []})
            return []
        disc = SimpleNamespace(_investigation_deadline=None, _max_precondition_legs=24, _worklist_kwargs={},
                               _errors=[])
        legs = SimpleNamespace(_probe=None, _confirm=None, _precondition=precondition)
        wl = SimpleNamespace(worklist_summary={})
        sweep = _WorklistSweep(None, SimpleNamespace(base_url="http://t", max_nodes=5, step_budget=3,
                                                     stop_on_confirm=False), disc, legs, wl)
        out: dict = {}
        with mock.patch.object(worklist_investigator, "investigate_worklist", side_effect=fake_investigate):
            asyncio.run(sweep.investigate(None, [], deadline=None, only={EP}, summary_out=out))
        self.assertEqual([e["endpoint"] for e in out["legs"]], [EP])
        # Control: no summary_out, nothing to fill.
        with mock.patch.object(worklist_investigator, "investigate_worklist", side_effect=fake_investigate):
            asyncio.run(sweep.investigate(None, [], deadline=None))


_GAP_FEEDBACK = {
    "cap": 24,
    "fed": [{"identity": ALICE, "endpoint": EP, "check": SQLI, "status": "skipped", "outcome": "tested",
             "status_after": "not_detected", "worklist": "investigated"},
            {"identity": ALICE, "endpoint": EP, "check": CORS, "status": "skipped",
             "outcome": "still_untested", "status_after": "blocked", "worklist": "investigated",
             "reason": "gap feed: leg send refused: denied"}],
    "not_fed": [{"identity": BOB, "endpoint": "POST /api/orders", "check": SQLI, "status": "skipped",
                 "reason": "passive_mode"}],
    "not_fed_by_reason": {"passive_mode": 1}, "already_fed": 0, "still_untested": 1}
_AT = datetime(2026, 12, 23, tzinfo=timezone.utc)


class GapFeedbackReportTests(unittest.TestCase):
    def test_section_lists_fed_and_not_fed_with_the_cap(self):
        text = "\n".join(report_sections.gap_feedback_lines(_GAP_FEEDBACK))
        self.assertIn("## Coverage Gaps Fed Back", text)
        self.assertIn("cap 24 per run", text)
        self.assertIn(f"| {ALICE} | {EP} | {SQLI} | tested | not_detected | investigated |  |", text)
        self.assertIn("gap feed: leg send refused: denied", text)
        self.assertIn("passive_mode x1", text)
        self.assertIn(f"| {BOB} | POST /api/orders | {SQLI} | skipped | passive_mode |", text)

    def test_no_gaps_prints_nothing(self):
        for empty in (None, {}, {"cap": 24, "fed": [], "not_fed": [], "already_fed": 3}):
            self.assertEqual(report_sections.gap_feedback_lines(empty), [])

    def test_markdown_report_unchanged_without_gaps(self):
        base = report_generator.generate_markdown_report("t", [], generated_at=_AT)
        self.assertEqual(report_generator.generate_markdown_report("t", [], generated_at=_AT,
                                                                   gap_feedback=None), base)
        self.assertNotIn("Coverage Gaps Fed Back", base)
        with_gaps = report_generator.generate_markdown_report("t", [], generated_at=_AT,
                                                              gap_feedback=_GAP_FEEDBACK)
        self.assertTrue(with_gaps.startswith(base))
        self.assertIn("## Coverage Gaps Fed Back", with_gaps)

    def test_host_report_reads_the_newest_handoff(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = {"runs": {"output_dir": tmp}}
            with mock.patch.object(run_handoff, "output_dir_for", return_value=tmp):
                self.assertIsNone(report_generator._gap_feedback_for("t.example", config))
                h = run_handoff.RunHandoff("r1", host="t.example", base_url="http://t.example",
                                           output_dir=tmp)
                h.finish("completed", {"coverage": {"gap_feedback": _GAP_FEEDBACK}})
                self.assertEqual(report_generator._gap_feedback_for("t.example", config), _GAP_FEEDBACK)
                h.finish("completed", {"coverage": {}})     # control: a run with no gap
                self.assertIsNone(report_generator._gap_feedback_for("t.example", config))


if __name__ == "__main__":
    unittest.main()
