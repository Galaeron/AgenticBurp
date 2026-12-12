"""R13-2: the late hours go where they can still confirm something (harness/late_hours.py).

Two layers, each with a negative control:
- investigate_worklist with a real IterativeGuard and a stubbed probe: a target settled
  unconfirmed is not probed again (new evidence reopens it; a model error does not
  settle it), and an injection probe is not started on a polling-transport request.
- investigate_engagement on a fake clock, through the real scheduling path (discovery
  wiring, the real investigate_worklist, run_retry_rounds and the finish stage's
  hand-off). The worklist is a synthetic engagement state, the probe a stub, and the
  coverage tracker a fake with queued cells. After K unconfirmed probes the time left
  goes to the pending cells; a worklist that keeps confirming keeps its time; nothing
  starts past the retry rounds' stop point; with K = 0 the run is scheduled as before.
"""
from __future__ import annotations

import asyncio
import os
import shutil
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import yaml

from harness import (cache, coverage_tracker, engagement_builder, evidence_ledger, late_hours,
                     retry_rounds, safety_gate, store, worklist_investigator)
from harness.chain_stage_patch import chain_patch
from harness.orchestrator import Orchestrator
from harness.role_crawl import RoleSession
from harness.run_context import RunContext
from harness.test_deterministic_first import BASE, _config
from harness.test_stage_reservations import _build
from harness.test_worklist_investigator import ROLES, _state_with

_REAL_INVESTIGATE = worklist_investigator.investigate_worklist


def _obj(path):
    return {"method": "GET", "path": path, "by_role": {"user": 200, "anonymous": 401},
            "reachable_roles": ["user"], "object_scoped": True}


def _verdict(stop="gave_up", confirmed=None):
    findings = [] if confirmed is None else [{
        "vulnerability_class": "idor", "confidence": 0.8, "severity": "high",
        "confirmed": confirmed, "confirmed_by_leg": "cross_identity" if confirmed else "",
        "summary": "s", "evidence": "e", "suggested_test": "t", "basis": "derived"}]
    return {"iterative_result": {"stop_reason": stop, "findings": findings}, "integration": {}}


def _guard(**cfg):
    return late_hours.IterativeGuard(late_hours.LateHoursConfig(**cfg))


# ------------------------------------------------------------------ config
class ConfigTests(unittest.TestCase):
    def test_shipped_config_suppresses_repeats_and_keeps_the_streak_off(self):
        raw = yaml.safe_load((Path(__file__).parent / "config.yaml").read_text(encoding="utf-8"))
        cfg = late_hours.LateHoursConfig.from_config(raw)
        self.assertEqual((cfg.repeat_suppression, cfg.skip_untestable_shapes, cfg.unconfirmed_streak),
                         (True, True, 0))
        self.assertNotIn("late_hours", raw.get("validators") or {})

    def test_bad_values_fall_back_and_all_off_builds_no_guard(self):
        cfg = late_hours.LateHoursConfig.from_config(
            {"engagement": {"late_hours": {"unconfirmed_streak": "x"}}})
        self.assertEqual(cfg.unconfirmed_streak, 0)
        self.assertEqual(late_hours.LateHoursConfig.from_config({"engagement": {"late_hours": 3}}),
                         late_hours.LateHoursConfig())
        self.assertIsNone(late_hours.IterativeGuard.from_config({"engagement": {"late_hours": {
            "repeat_suppression": False, "skip_untestable_shapes": False}}}))

    def test_the_streak_trips_after_k_and_a_confirmation_resets_it(self):
        g = _guard(unconfirmed_streak=3)
        node = _obj("/a/{id}")
        for _ in range(2):
            g.record(node, "idor", "gave_up", [])
        g.record(node, "idor", "found", [{"vulnerability_class": "idor", "confirmed": True}])
        self.assertFalse(g.tripped)                    # not counting before the finish stage
        g.start_counting()
        for stop in ("gave_up", "gave_up", "found"):
            self.assertFalse(g.tripped)
            g.record(node, "idor", stop, [{"vulnerability_class": "idor", "confirmed": stop == "found"}])
        self.assertFalse(g.tripped)                    # the confirmation reset it at 2
        for _ in range(3):
            g.record(node, "idor", "gave_up", [])
        self.assertEqual((g.tripped, g.tripped_after), (True, 6))
        self.assertEqual(g.block_reason(_obj("/other/{id}"), "idor"), late_hours.SKIP_UNCONFIRMED_STREAK)


# ------------------------------------------------------------------ investigate_worklist
class RepeatSuppressionTests(unittest.IsolatedAsyncioTestCase):
    async def _sweep(self, st, guard, verdict=None, summary=None):
        calls = []

        async def probe(exchange, hypothesis, specialty, step_budget):
            calls.append((exchange.url, specialty))
            return verdict() if verdict else _verdict()

        await _REAL_INVESTIGATE(probe, st, "http://t", ROLES, max_nodes=8, summary_out=summary,
                                iterative_guard=guard)
        return calls

    async def test_a_target_settled_unconfirmed_is_not_probed_again(self):
        st, guard = _state_with([_obj("/api/tickets/{id}")]), _guard()
        self.assertEqual(len(await self._sweep(st, guard)), 1)
        summary = {}
        self.assertEqual(await self._sweep(st, guard, summary=summary), [])
        self.assertEqual(summary["skipped_by_reason"], {late_hours.SKIP_REPEAT_UNCONFIRMED: 1})
        self.assertEqual(guard.suppressed, {late_hours.SKIP_REPEAT_UNCONFIRMED: 1})

    async def test_control_without_a_guard_the_target_is_probed_again(self):
        st = _state_with([_obj("/api/tickets/{id}")])
        self.assertEqual(len(await self._sweep(st, None)), 1)
        self.assertEqual(len(await self._sweep(st, None)), 1)

    async def test_control_new_evidence_on_the_route_allows_a_rerun(self):
        st, guard = _state_with([_obj("/api/tickets/{id}")]), _guard()
        await self._sweep(st, guard)
        # Another phase (a server-error lead, say) adds a finding the probe never saw.
        st.ingest_findings("http://t/api/tickets/1", "GET",
                           [{"vulnerability_class": "sql_injection", "confirmed": False}])
        self.assertEqual(len(await self._sweep(st, guard)), 1)
        self.assertEqual(guard.reopened, 1)
        # Its own unconfirmed verdict is now recorded with that evidence: no third run.
        self.assertEqual(await self._sweep(st, guard), [])

    async def test_control_a_model_error_does_not_settle_the_target(self):
        st, guard = _state_with([_obj("/api/tickets/{id}")]), _guard()
        await self._sweep(st, guard, verdict=lambda: _verdict("error"))
        self.assertEqual(len(await self._sweep(st, guard)), 1)

    async def test_capture_variants_of_one_route_share_the_target(self):
        st = _state_with([_obj("/api/tickets/{id}")])
        for role, token in (("user", "u"), ("admin", "a")):
            st.record_template("http://t/api/tickets/5", "GET", {
                "url": "http://t/api/tickets/5", "method": "GET",
                "request_headers": {"Authorization": f"Bearer {token}"}, "request_body": "",
                "response_status": 200, "response_headers": {}, "response_body": "{}"})
        guard = _guard()
        calls = await self._sweep(st, guard)
        without = await self._sweep(_state_with([_obj("/api/tickets/{id}")]), None)
        self.assertEqual(len(calls), 1)
        self.assertLessEqual(len(without), 1 + guard.suppressed.get(late_hours.SKIP_REPEAT_UNCONFIRMED, 0))

    async def test_no_injection_probe_on_a_polling_transport_request(self):
        poll = {"method": "GET", "path": "/socket.io/", "by_role": {"anonymous": 200},
                "reachable_roles": ["anonymous"], "object_scoped": False}
        search = dict(poll, path="/api/search")
        st = _state_with([poll, search])
        for url in ("http://t/socket.io/?EIO=4&transport=polling&t=abc", "http://t/api/search?q=a"):
            st.record_template(url, "GET", {"url": url, "method": "GET", "request_headers": {},
                                            "request_body": "", "response_status": 200,
                                            "response_headers": {}, "response_body": "ok"})
        calls = await self._sweep(st, _guard())
        self.assertEqual([(u.split("?")[0], s) for u, s in calls], [("http://t/api/search", "injection")])
        # Control: the guard's shape rule off probes both.
        calls = await self._sweep(st, _guard(skip_untestable_shapes=False, repeat_suppression=False))
        self.assertEqual(len(calls), 2)


# ------------------------------------------------------------------ investigate_engagement
class _Clock:
    def __init__(self, now):
        self.now = now

    def __call__(self):
        return self.now


class _Tracker:
    """A coverage tracker with queued cells the drive never attempted."""

    def __init__(self, clock, cells=5, cell_seconds=50.0):
        self.clock, self.cell_seconds = clock, cell_seconds
        self.queued = {("user", f"GET /c{i}", "chk") for i in range(cells)}
        self.attempted: set = set()
        self.calls: list = []

    async def drive_remaining(self, run_leg, *, case_mode, budget, deadline, field_cap):
        self.calls.append({"now": self.clock.now, "deadline": deadline, "budget": budget})
        for key in sorted(self.queued - self.attempted):
            if deadline is not None and self.clock.now >= deadline:
                break
            self.attempted.add(key)
            self.clock.now += self.cell_seconds
        return {"dispatches": len(self.attempted), "stopped_by": None,
                "queued_not_attempted": len(self.queued - self.attempted)}


INVESTIGATION, RESERVE, PROBE_S, START = 10000.0, 300.0, 100.0, 1000.0


class LateHoursCallerTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.mkdtemp(prefix="late_hours_", dir=Path(__file__).parent.parent / ".test-work")
        self._orig = (store._DB_PATH, cache._cache)
        store._DB_PATH = Path(self._tmp) / "state.db"
        cache.init_cache(db_path=os.path.join(self._tmp, "cache.db"))
        safety_gate.reset_default_gate()
        evidence_ledger.reset_default_ledger()

    def tearDown(self):
        safety_gate.reset_default_gate()
        store._DB_PATH, cache._cache = self._orig
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _run(self, late=None, *, confirm_every=0, slow_probe=None, nodes=8):
        cfg = _config()
        cfg["engagement"].update(investigation_seconds=INVESTIGATION, coverage_drive_legs=True,
                                 retry_rounds={"enabled": True, "reserve_seconds": RESERVE,
                                               "max_idle_rounds": 0, "breaker_wait_seconds": 0})
        if late is not None:
            cfg["engagement"]["late_hours"] = late
        orch = Orchestrator(cfg)
        orch.allowed_hosts = ["shop.test"]
        rc = RunContext.create(allowed_hosts=["shop.test"], max_requests=100, config=cfg)
        clock = _Clock(START)
        tracker = _Tracker(clock)
        st = _state_with([_obj(f"/api/r{i}/{{id}}") for i in range(nodes)])
        probes, sweeps = [], []

        async def probe(exchange, hypothesis, specialty, step_budget):
            n = len(probes) + 1
            probes.append({"n": n, "url": exchange.url, "now": clock.now, "sweep": len(sweeps)})
            clock.now = slow_probe(n, clock.now) if slow_probe else clock.now + PROBE_S
            confirmed = bool(confirm_every and n % confirm_every == 0)
            return _verdict("found" if confirmed else "gave_up", True if confirmed else None)

        async def worklist(_probe, _st, _base, _roles, **kwargs):
            sweeps.append({"deadline": kwargs.get("deadline"), "now": clock.now,
                           "guard": kwargs.get("iterative_guard")})
            kwargs.update(confirm_fn=None, precondition_fn=None)
            return await _REAL_INVESTIGATE(probe, st, "http://t", ROLES, **kwargs)

        async def drive(state, roles, run_leg, **kwargs):
            kwargs["tracker_out"].append(tracker)
            return {"legs_driven": 0, "queued_not_attempted": len(tracker.queued)}

        real_rounds = retry_rounds.run_retry_rounds

        async def rounds(*args, **kwargs):   # the real loop, on the fake clock
            async def no_sleep(_s):
                return None
            return await real_rounds(*args, **dict(kwargs, clock=clock, sleep=no_sleep))

        patches = [patch.object(engagement_builder, "build_engagement", new=_build),
                   patch.object(worklist_investigator, "investigate_worklist", new=worklist),
                   patch.object(retry_rounds, "run_retry_rounds", new=rounds),
                   patch.object(worklist_investigator, "time", new=SimpleNamespace(monotonic=clock)),
                   patch.object(coverage_tracker, "build_coverage_driven", new=drive),
                   patch.object(coverage_tracker, "build_coverage_cases_driven", new=drive),
                   patch.object(coverage_tracker, "refresh_after_retry_rounds",
                                new=lambda tracker, coverage, *a, **k: coverage),
                   chain_patch("review_captured_exchanges", new=AsyncMock(return_value=0)),
                   chain_patch("universal_header_audit", new=AsyncMock(return_value=0)),
                   chain_patch("time", new=SimpleNamespace(monotonic=clock, time=time.time)),
                   patch("harness.browser_driver.default_driver", return_value=None),
                   patch.object(retry_rounds, "_breaker_retry_after", return_value=0.0)]

        async def go():
            try:
                async with rc:
                    return await orch.investigate_engagement(
                        BASE, [RoleSession("anonymous", {})], max_nodes=1, step_budget=16,
                        max_chain_rounds=0, discovery_max_probes=1, run_context=rc)
            finally:
                await rc.aclose()

        for p in patches:
            p.start()
        try:
            result = asyncio.run(go())
        finally:
            for p in reversed(patches):
                p.stop()
        return SimpleNamespace(result=result, probes=probes, sweeps=sweeps, tracker=tracker,
                               late=result["crawl_loop"]["late_hours"],
                               retry=result["crawl_loop"]["retry_rounds"])

    STOP_AT = START + INVESTIGATION - RESERVE

    def test_after_k_unconfirmed_probes_the_time_left_goes_to_pending_cells(self):
        run = self._run({"unconfirmed_streak": 3})
        # The first sweep's probe is not counted; three late probes trip the streak.
        late_probes = [p for p in run.probes if p["sweep"] > 1]
        self.assertEqual(len(late_probes), 3)
        self.assertEqual(len(run.probes), 4)
        self.assertEqual(run.retry["stopped_by"], late_hours.SKIP_UNCONFIRMED_STREAK)
        self.assertEqual((run.late["tripped"], run.late["tripped_after"]), (True, 3))
        self.assertEqual(run.late["handoff"]["stopped_by"], "done")
        self.assertEqual(len(run.tracker.calls), 1)
        call = run.tracker.calls[0]
        self.assertEqual(call["deadline"], self.STOP_AT)
        self.assertLess(call["now"], call["deadline"])
        self.assertEqual(run.tracker.queued, run.tracker.attempted)   # every pending cell ran
        self.assertGreater(run.late["suppressed"].get(late_hours.SKIP_UNCONFIRMED_STREAK, 0), 0)
        phases = [r["phase"] for r in run.result["instrumentation"]["phase_timings"]]
        self.assertLess(phases.index("retry_rounds"), phases.index("late_hours_cells"))
        # One guard, on every sweep of the run.
        self.assertEqual(len({id(s["guard"]) for s in run.sweeps}), 1)
        self.assertIsNotNone(run.sweeps[0]["guard"])

    def test_control_a_worklist_that_keeps_confirming_keeps_its_time(self):
        run = self._run({"unconfirmed_streak": 3}, confirm_every=2)
        self.assertFalse(run.late["tripped"])
        self.assertEqual(run.late["longest_streak"], 1)
        self.assertEqual(len(run.probes), 8)                 # every node was probed
        self.assertNotEqual(run.retry["stopped_by"], late_hours.SKIP_UNCONFIRMED_STREAK)
        self.assertEqual(run.tracker.calls, [])
        self.assertIsNone(run.late["handoff"])

    def test_control_nothing_starts_after_the_retry_rounds_stop_point(self):
        # The probe that trips the streak runs past the stop point.
        run = self._run({"unconfirmed_streak": 3},
                        slow_probe=lambda n, now: self.STOP_AT + 50 if n == 4 else now + PROBE_S)
        self.assertTrue(run.late["tripped"])
        self.assertEqual(run.tracker.calls, [])
        self.assertEqual(run.late["handoff"]["stopped_by"], "deadline")
        for p in run.probes:
            deadline = run.sweeps[p["sweep"] - 1]["deadline"]
            self.assertTrue(deadline is None or p["now"] < deadline, p)
        phases = [r["phase"] for r in run.result["instrumentation"]["phase_timings"]]
        self.assertNotIn("late_hours_cells", phases)

    def test_control_with_the_key_off_the_scheduling_is_as_before(self):
        off = self._run({"repeat_suppression": False, "skip_untestable_shapes": False,
                         "unconfirmed_streak": 0})
        default = self._run()                                  # shipped: K = 0
        self.assertIsNone(off.sweeps[0]["guard"])
        self.assertEqual(off.late, {"enabled": False})
        for run in (off, default):
            self.assertEqual(run.tracker.calls, [])
            self.assertNotEqual(run.retry["stopped_by"], late_hours.SKIP_UNCONFIRMED_STREAK)
        self.assertFalse(default.late["tripped"])
        self.assertEqual([(p["url"], p["now"], p["sweep"]) for p in off.probes],
                         [(p["url"], p["now"], p["sweep"]) for p in default.probes])
        self.assertEqual([(s["deadline"], s["now"]) for s in off.sweeps],
                         [(s["deadline"], s["now"]) for s in default.sweeps])
        self.assertEqual(off.retry["stopped_by"], default.retry["stopped_by"])


if __name__ == "__main__":
    unittest.main()
