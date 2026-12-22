"""The coverage gap feed: an untested gap cell at the end of the coverage pass becomes
one bounded worklist item, through the run's worklist sweep.

Selection (coverage_tracker_gaps.select_gaps), the stage step that feeds the sweep
(ChainCoverageMixin._coverage_step_gap_feed) and the sweep's endpoint filter
(worklist_investigator only_endpoints). Each rule has a negative control."""
from __future__ import annotations

import asyncio
import time
import unittest
from types import SimpleNamespace
from unittest import mock

from harness import coverage_tracker
from harness import coverage_tracker_gaps as gaps
from harness.coverage_model import CellStatus
from harness.coverage_tracker import CoverageTracker
from harness.orchestrator_chain_coverage import ChainCoverageMixin
from harness import worklist_investigator

SQLI, CORS, SSTI = "WSTG-INJT-05", "WSTG-CLNT-07", "WSTG-INJT-18"
EP_A, EP_B, EP_C = "GET /api/items", "GET /api/users", "POST /api/orders"
ALICE = "alice"
_UNREACHED = "endpoint not reached in this run's node budget (leg available, not attempted)"


def _tracker(cells, readiness=None):
    """A tracker whose matrix holds `cells` ((identity, endpoint, check, status, reason)),
    every endpoint captured."""
    t = CoverageTracker()
    for ident, ep, check, status, reason in cells:
        t.matrix.record(ident, ep, check, status=status, reason=reason)
        t.endpoints.setdefault(ep, {"method": ep.split(" ")[0], "path": ep.split(" ", 1)[1]})
    t.readiness.update(readiness or {})
    return t


def _gap(ep=EP_A, check=SQLI, ident=ALICE, reason=_UNREACHED):
    return (ident, ep, check, CellStatus.SKIPPED, reason)


class SelectGapsTests(unittest.TestCase):
    def test_a_gap_becomes_one_fed_item(self):
        picked = gaps.select_gaps(_tracker([_gap()]), active=True)
        self.assertEqual([(g["identity"], g["endpoint"], g["check"]) for g in picked["fed"]],
                         [(ALICE, EP_A, SQLI)])
        self.assertEqual(picked["not_fed"], [])

    def test_no_gaps_control(self):
        t = _tracker([(ALICE, EP_A, SQLI, CellStatus.NOT_DETECTED, ""),
                      (ALICE, EP_B, SQLI, CellStatus.CONFIRMED, ""),
                      (ALICE, EP_C, SQLI, CellStatus.NOT_APPLICABLE, "no parameters")])
        self.assertEqual(gaps.select_gaps(t, active=True),
                         {"fed": [], "not_fed": [], "already_fed": 0})

    def test_refused_cells_are_not_fed_with_their_reason(self):
        t = _tracker(
            [_gap(EP_A), _gap(EP_B), _gap(EP_C),
             (ALICE, EP_A, CORS, CellStatus.BLOCKED, "safety gate denied: policy")],
            readiness={(ALICE, EP_A, SQLI): {"status": "policy_denied", "reason_code": "scope_rejected",
                                             "reason": "capture is outside the owning run scope"},
                       (ALICE, EP_B, SQLI): {"status": "ready", "reason_code": "ready",
                                             "reason": "protected path: never replayed"},
                       (ALICE, EP_C, SQLI): {"status": "ready", "reason_code": "ready",
                                             "reason": "request budget exhausted"}})
        reasons = {(g["endpoint"], g["check"]): g["reason"] for g in gaps.select_gaps(t, active=True)["not_fed"]}
        self.assertEqual(reasons, {(EP_A, SQLI): gaps.NOT_FED_SCOPE, (EP_B, SQLI): gaps.NOT_FED_PROTECTED,
                                   (EP_C, SQLI): gaps.NOT_FED_BUDGET, (EP_A, CORS): gaps.NOT_FED_POLICY})
        self.assertEqual(gaps.select_gaps(t, active=True)["fed"], [])

    def test_spent_run_budget_refuses_every_gap(self):
        picked = gaps.select_gaps(_tracker([_gap()]), active=True, budget_left=0)
        self.assertEqual([g["reason"] for g in picked["not_fed"]], [gaps.NOT_FED_BUDGET])
        self.assertEqual(len(gaps.select_gaps(_tracker([_gap()]), active=True, budget_left=5)["fed"]), 1)

    def test_cap(self):
        t = _tracker([_gap(EP_A), _gap(EP_B), _gap(EP_C)])
        picked = gaps.select_gaps(t, active=True, cap=2)
        self.assertEqual(len(picked["fed"]), 2)
        self.assertEqual([g["reason"] for g in picked["not_fed"]], [gaps.NOT_FED_CAP])
        self.assertEqual(len(gaps.select_gaps(t, active=True)["fed"]), 3)   # control: default cap
        self.assertGreater(gaps.GAP_FEED_CAP, 0)

    def test_passive_mode_feeds_nothing(self):
        t = _tracker([_gap(EP_A), _gap(EP_B)],
                     readiness={(ALICE, EP_B, SQLI): {"status": "disabled", "reason_code": "active_disabled",
                                                      "reason": "active validation is disabled"}})
        self.assertEqual({g["reason"] for g in gaps.select_gaps(t, active=False)["not_fed"]},
                         {gaps.NOT_FED_PASSIVE})
        # The leg held back by the active switch stays passive even when the run reports active.
        picked = gaps.select_gaps(t, active=True)
        self.assertEqual([g["endpoint"] for g in picked["fed"]], [EP_A])
        self.assertEqual([(g["endpoint"], g["reason"]) for g in picked["not_fed"]], [(EP_B, gaps.NOT_FED_PASSIVE)])

    def test_not_a_gap_without_a_capture_or_a_coded_leg(self):
        t = _tracker([_gap(EP_A), _gap(EP_B), _gap(EP_C)],
                     readiness={(ALICE, EP_A, SQLI): {"status": "needs_prerequisite",
                                                      "reason_code": "missing_principal"},
                                (ALICE, EP_B, SQLI): {"status": "disabled",
                                                      "reason_code": "validator_unavailable"}})
        t.endpoints.pop(EP_C)   # the shape was never captured
        self.assertEqual(gaps.select_gaps(t, active=True), {"fed": [], "not_fed": [], "already_fed": 0})

    def test_already_fed_is_not_fed_again(self):
        t = _tracker([_gap(EP_A), _gap(EP_B)])
        picked = gaps.select_gaps(t, active=True, already_fed={(ALICE, EP_A, SQLI)})
        self.assertEqual([g["endpoint"] for g in picked["fed"]], [EP_B])
        self.assertEqual(picked["already_fed"], 1)


class _Sweep:
    """The run's worklist sweep stand-in: counts sweeps (each is a send opportunity)."""

    def __init__(self, outcomes=None, skipped=None):
        self.calls: list[dict] = []
        self.outcomes, self.skipped = outcomes or [], skipped or []

    async def __call__(self, st, rs, deadline=None, only=None, summary_out=None):
        self.calls.append({"only": set(only or ()), "deadline": deadline})
        if summary_out is not None:
            summary_out["skipped"] = list(self.skipped)
        return [dict(o) for o in self.outcomes], []


def _run_step(tracker, *, active=True, sweep=None, budget=None, deadline=None, refresh=None):
    orch = SimpleNamespace(validator_registry=SimpleNamespace(active_enabled=active))
    disc = SimpleNamespace(_run_budget=SimpleNamespace(remaining=budget), _investigation_deadline=deadline,
                           state=SimpleNamespace(endpoints={}), _errors=[])
    wl = SimpleNamespace(_investigate=sweep or _Sweep(), outcomes=[], all_findings=[])
    cov = SimpleNamespace(_coverage_trackers=[tracker], coverage={"legs_driven": 3},
                          investigated_keys=set())
    refresh = refresh or (lambda t, previous, *a, **k: previous)
    with mock.patch.object(coverage_tracker, "refresh_after_retry_rounds", side_effect=refresh):
        asyncio.run(ChainCoverageMixin._coverage_step_gap_feed(orch, SimpleNamespace(roles=[]), disc, wl, cov))
    return cov, wl, disc


class GapFeedStepTests(unittest.TestCase):
    def test_gap_is_fed_through_one_sweep_and_reported(self):
        sweep = _Sweep(outcomes=[{"path": "/api/items", "findings_detail": []}])
        cov, wl, _ = _run_step(_tracker([_gap(EP_A), _gap(EP_A, CORS)]), sweep=sweep)
        self.assertEqual([c["only"] for c in sweep.calls], [{EP_A}])
        report = cov.coverage["gap_feedback"]
        self.assertEqual({(g["check"], g["outcome"], g["worklist"]) for g in report["fed"]},
                         {(SQLI, "still_untested", "investigated"), (CORS, "still_untested", "investigated")})
        self.assertEqual(report["still_untested"], 2)
        self.assertTrue(all(o["gap_feed"] for o in wl.outcomes))

    def test_a_gap_the_sweep_tested_is_reported_tested(self):
        def refresh(t, previous, *a, **k):
            t.matrix.record(ALICE, EP_A, SQLI, status=CellStatus.CONFIRMED, reason="")
            return dict(previous, refreshed_after_retry_rounds=1)
        cov, _, _ = _run_step(_tracker([_gap(EP_A)]), refresh=refresh)
        (fed,) = cov.coverage["gap_feedback"]["fed"]
        self.assertEqual((fed["outcome"], fed["status_after"]), ("tested", "confirmed"))
        self.assertEqual(cov.coverage["refreshed_after_retry_rounds"], 1)

    def test_skipped_node_is_reported_with_the_sweep_reason(self):
        sweep = _Sweep(skipped=[{"method": "GET", "path": "/api/items", "reason": "time_budget"}])
        cov, _, _ = _run_step(_tracker([_gap(EP_A)]), sweep=sweep)
        self.assertEqual(cov.coverage["gap_feedback"]["fed"][0]["worklist"], "time_budget")

    def test_passive_mode_adds_no_sends(self):
        sweep = _Sweep()
        cov, wl, _ = _run_step(_tracker([_gap(EP_A), _gap(EP_B)]), active=False, sweep=sweep)
        self.assertEqual(len(sweep.calls), 0)
        self.assertEqual(wl.outcomes, [])
        self.assertEqual(cov.coverage["gap_feedback"]["not_fed_by_reason"], {gaps.NOT_FED_PASSIVE: 2})
        # control: the same gaps with active validation on are swept once
        active = _Sweep()
        _run_step(_tracker([_gap(EP_A), _gap(EP_B)]), sweep=active)
        self.assertEqual(len(active.calls), 1)

    def test_idempotent_within_a_run(self):
        tracker, sweep = _tracker([_gap(EP_A)]), _Sweep()
        _run_step(tracker, sweep=sweep)
        cov, _, _ = _run_step(tracker, sweep=sweep)
        self.assertEqual(len(sweep.calls), 1)
        self.assertEqual(cov.coverage["gap_feedback"]["fed"], [])
        self.assertEqual(cov.coverage["gap_feedback"]["already_fed"], 1)

    def test_passed_deadline_keeps_gaps_reported(self):
        sweep = _Sweep()
        cov, _, _ = _run_step(_tracker([_gap(EP_A)]), sweep=sweep, deadline=time.monotonic() - 1)
        self.assertEqual(sweep.calls, [])
        self.assertEqual(cov.coverage["gap_feedback"]["not_fed_by_reason"], {gaps.NOT_FED_TIME: 1})

    def test_no_gaps_leaves_the_run_unchanged(self):
        sweep = _Sweep()
        cov, wl, disc = _run_step(_tracker([(ALICE, EP_A, SQLI, CellStatus.NOT_DETECTED, "")]), sweep=sweep)
        self.assertEqual(cov.coverage, {"legs_driven": 3})
        self.assertEqual((sweep.calls, wl.outcomes, disc._errors), ([], [], []))

    def test_sweep_failure_is_recorded_not_raised(self):
        async def boom(*a, **k):
            raise RuntimeError("probe down")
        cov, _, disc = _run_step(_tracker([_gap(EP_A)]), sweep=boom)
        self.assertEqual(disc._errors[0]["phase"], "coverage_gap_feed")
        self.assertEqual(cov.coverage["gap_feedback"]["fed"][0]["worklist"], "not_reached")


class OnlyEndpointsFilterTests(unittest.TestCase):
    def _sweep(self, only):
        nodes = [{"method": "GET", "path": "/api/items"}, {"method": "GET", "path": "/api/users"},
                 {"method": "POST", "path": "/api/items"}]
        state = SimpleNamespace(endpoints={i: n for i, n in enumerate(nodes)},
                                worklist=lambda limit: nodes[:limit])
        return worklist_investigator._WorklistSweep(None, state, "http://t", [], worklist_limit=1,
                                                    only_endpoints=only)

    def test_only_named_endpoints_are_swept_wherever_they_rank(self):
        got = [(n["method"], n["path"]) for n in self._sweep({EP_B, "POST /api/items"}).nodes()]
        self.assertEqual(got, [("GET", "/api/users"), ("POST", "/api/items")])

    def test_control_without_filter_keeps_the_limit(self):
        self.assertEqual([n["path"] for n in self._sweep(None).nodes()], ["/api/items"])


if __name__ == "__main__":
    unittest.main()
