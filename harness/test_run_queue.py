"""The run queue (harness/run_queue.py, review item 6).

One deterministic test per row of the scheduling inventory (batch D HANDOFF): each
replays the failed run's shape on a fake clock and request budget and shows the queue
prevents it, with a negative control that shows the failure without the queue rule.
Then ordering, retry, budget and deadline semantics.
"""
from __future__ import annotations

import asyncio
import unittest

from harness.run_queue import (FinalPass, FinalPassConfig, QueueItem, RetryLedger,
                               RetryRoundsConfig, RunQueue, drain_job, run_retry_rounds)


class _Clock:
    def __init__(self, now=0.0):
        self.now = now

    def __call__(self):
        return self.now


def _drain(queue, clock, *, spend=1.0, requests=0, phases=None, log=None, cancelled=lambda: False):
    """Drain `queue`; every item costs `spend` seconds and `requests` requests."""
    log = [] if log is None else log

    async def run(item, waited):
        log.append((item.phase, item.key, clock.now))
        clock.now += spend
        queue.charge(item, seconds=spend, requests=requests)

    kinds = {i.kind for i in queue.queued()}
    return asyncio.run(queue.drain({k: run for k in kinds}, phases=phases, cancelled=cancelled)), log


def _pop_all(queue, clock, *, spend=0.0):
    taken = []
    while (item := queue.pop()) is not None:
        taken.append(item)
        clock.now += spend
        queue.charge(item, seconds=spend, requests=item.requests)
    return taken


class InventoryTests(unittest.TestCase):
    """One test per inventory row: the failure each mechanism was added for."""

    def test_diag3_request_reserve_keeps_the_drive_share_from_earlier_phases(self):
        # diag 3: earlier phases spent the ceiling; the drive sent 0 of 32 legs.
        clock = _Clock()
        q = RunQueue(clock=clock, request_budget=100, request_reserves={"coverage": 32})
        for i in range(200):
            q.push(QueueItem("worklist", "probe", f"n{i}", priority=10, requests=1))
        for i in range(32):
            q.push(QueueItem("coverage", "leg", f"l{i}", priority=1, requests=1))
        taken = _pop_all(q, clock)
        self.assertEqual(sum(1 for i in taken if i.phase == "worklist"), 68)
        self.assertEqual(sum(1 for i in taken if i.phase == "coverage"), 32)
        # control: no reserve -> the worklist takes the whole ceiling, the drive nothing
        q = RunQueue(clock=clock, request_budget=100)
        for i in range(200):
            q.push(QueueItem("worklist", "probe", f"n{i}", priority=10, requests=1))
        for i in range(32):
            q.push(QueueItem("coverage", "leg", f"l{i}", priority=1, requests=1))
        self.assertEqual({i.phase for i in _pop_all(q, clock)}, {"worklist"})

    def test_investigation_deadline_no_item_starts_at_or_after_it(self):
        # bc878046: the run outlasted its deadline and was cancelled with no ledger.
        clock = _Clock()
        q = RunQueue(100.0, clock=clock)
        for i in range(50):
            q.push(QueueItem("worklist", "probe", f"n{i}"))
        stopped, log = _drain(q, clock, spend=30.0)
        self.assertEqual(stopped, {"worklist": "deadline"})
        self.assertEqual([t for _, _, t in log], [0.0, 30.0, 60.0, 90.0])
        self.assertEqual(len(q.queued("worklist")), 46)   # the ledger of what is left
        # control: no deadline -> every item runs
        q = RunQueue(None, clock=_Clock())
        for i in range(5):
            q.push(QueueItem("worklist", "probe", f"n{i}"))
        self.assertEqual(_drain(q, _Clock(), spend=30.0)[0], {"worklist": "done"})

    def test_coverage_drive_stops_before_the_reserve_it_leaves_for_finalise(self):
        # bc878046: the drive had no stop, so finalise never wrote the ledger.
        clock = _Clock()
        q = RunQueue(1000.0, clock=clock, reserves={"coverage": 200.0})
        for i in range(100):
            q.push(QueueItem("coverage", "leg", f"l{i}"))
        stopped, log = _drain(q, clock, spend=100.0)
        self.assertEqual(stopped["coverage"], "deadline")
        self.assertLessEqual(clock.now, 800.0)            # 200 s left for finalise
        self.assertEqual(len(log), 8)
        # control: without a reserve the drive runs to the deadline itself
        clock = _Clock()
        q = RunQueue(1000.0, clock=clock)
        for i in range(100):
            q.push(QueueItem("coverage", "leg", f"l{i}"))
        _drain(q, clock, spend=100.0)
        self.assertEqual(clock.now, 1000.0)

    def test_capture_review_slice_bounds_a_serial_review(self):
        # b116c42e: ~65 s per capture x 200 serial reviews outlasted the run.
        clock = _Clock()
        q = RunQueue(3600.0, clock=clock, phase_shares={"capture_review": 1, "chain_rounds": 1})
        q.reserves["capture_review"] = 3600.0 - q.deadline_for("capture_review")
        for i in range(200):
            q.push(QueueItem("capture_review", "review", f"c{i}"))
        _drain(q, clock, spend=65.0)
        self.assertLessEqual(clock.now, 1800.0 + 65.0)
        self.assertGreater(q.deadline_for("chain_rounds"), clock.now)   # chain rounds get time
        # control: unsliced, the review alone takes past the hour
        clock = _Clock()
        q = RunQueue(None, clock=clock)
        for i in range(200):
            q.push(QueueItem("capture_review", "review", f"c{i}"))
        _drain(q, clock, spend=65.0)
        self.assertGreater(clock.now, 3600.0)

    def test_final_passes_share_keeps_time_after_the_chain_rounds(self):
        # 7c215310 / e76c658f (8 h JS run, r6): chain rounds ran to the deadline and the
        # later passes got nothing.
        clock = _Clock(1000.0)
        q = RunQueue(2000.0, clock=clock, phase_shares={"chain_rounds": 1, "final_passes": 1})
        self.assertEqual(q.deadline_for("chain_rounds"), 1500.0)
        # control: without a final_passes share the chain rounds are granted it all
        q = RunQueue(2000.0, clock=clock, phase_shares={"chain_rounds": 1})
        self.assertEqual(q.deadline_for("chain_rounds"), 2000.0)

    def test_r3_retry_item_goes_round_again_with_grown_budgets_until_the_reserve(self):
        # f13b8a28 (r3): stopped at T+5h52 of 9h35 with 262 budget-skipped nodes.
        clock = _Clock()
        sweeps = []

        async def sweep(budgets, stop_at):
            sweeps.append(budgets["max_nodes"])
            clock.now += 1000.0
            return [{"specialty": "idor", "stop_reason": "error"}], {
                "skipped_by_reason": {"budget_exhausted": 262}}

        async def review(budgets, stop_at):
            return 0, 0

        report = asyncio.run(run_retry_rounds(
            RetryRoundsConfig(enabled=True, reserve_seconds=300.0, max_idle_rounds=0), RetryLedger(),
            deadline=34500.0, base_budgets={"max_nodes": 10, "step_budget": 8,
                                            "max_precondition_legs": 24, "max_reviews": 5},
            sweep=sweep, review=review, reviewed=set(), retry_after=lambda: 0.0, clock=clock))
        self.assertEqual(report["stopped_by"], "deadline")
        self.assertGreater(clock.now, 34200.0 - 1000.0)   # the time was used, not given back
        self.assertEqual(sweeps[:3], [20, 40, 80])

    def test_r9_endpoint_share_cap_stops_one_route_holding_the_queue(self):
        # 6ac263ea (r9): ~2 h replaying one long-poll route.
        clock = _Clock()
        q = RunQueue(clock=clock, share_cap_seconds=120.0)
        for i in range(20):
            q.push(QueueItem("coverage", "replay", f"poll{i}", priority=10, share_key="GET /poll"))
        for i in range(5):
            q.push(QueueItem("coverage", "replay", f"other{i}", priority=1, share_key=f"GET /o{i}"))
        taken = _pop_all(q, clock, spend=60.0)
        self.assertEqual(sum(1 for i in taken if i.share_key == "GET /poll"), 2)
        self.assertEqual(sum(1 for i in taken if i.share_key != "GET /poll"), 5)
        self.assertEqual(len(q.queued()), 18)              # held, still queued
        q.share_spent["GET /poll"] = 0.0                   # a later pass gives the share again
        self.assertEqual(q.pop().share_key, "GET /poll")
        # control: no cap -> the poll route takes all 20 turns before anyone else
        q = RunQueue(clock=_Clock())
        for i in range(20):
            q.push(QueueItem("coverage", "replay", f"poll{i}", priority=10, share_key="GET /poll"))
        q.push(QueueItem("coverage", "replay", "other", priority=1, share_key="GET /o"))
        self.assertEqual([i.share_key for i in _pop_all(q, _Clock())][:20], ["GET /poll"] * 20)

    def test_r11_left_work_stays_queued_and_the_final_pass_reaches_it(self):
        # 7a3da733 (r11): done 51 min early, 283 unattempted legs, 47 held replays.
        clock = _Clock()
        q = RunQueue(3600.0, clock=clock, reserves={"coverage": 1800.0, "final_pass": 60.0})
        for i in range(30):
            q.push(QueueItem("coverage", "leg", f"l{i}"))
        stopped, log = _drain(q, clock, spend=100.0, phases={"coverage"})
        self.assertEqual(stopped, {"coverage": "deadline"})
        left = len(q.queued("coverage"))
        self.assertEqual(left, 12)
        self.assertEqual(q.carry_over("coverage", "final_pass"), left)
        stopped, log = _drain(q, clock, spend=100.0, phases={"final_pass"})
        self.assertEqual(stopped, {"final_pass": "done"})
        self.assertLessEqual(clock.now, 3600.0 - 60.0 + 100.0)
        # control: without the carry the legs stay unattempted
        q = RunQueue(3600.0, clock=_Clock(1800.0), reserves={"coverage": 1800.0})
        q.push(QueueItem("coverage", "leg", "l"))
        self.assertEqual(_drain(q, _Clock(1800.0), phases={"final_pass"})[1], [])

    def test_review_overlap_model_bound_item_waits_without_holding_request_work(self):
        # 8727c42d: the review slice cut model-bound work short; with the queue a review
        # waiting for the model does not block request-bound work, and is not dropped.
        clock = _Clock()
        q = RunQueue(1000.0, clock=clock)
        q.push(QueueItem("capture_review", "review", "c1", priority=10, not_before=50.0))
        for i in range(3):
            q.push(QueueItem("chain_rounds", "chain", f"k{i}", priority=1))
        first = [i.key for i in _pop_all(q, clock, spend=10.0)]
        self.assertEqual(first, ["k0", "k1", "k2"])
        clock.now = 50.0
        self.assertEqual(q.pop().key, "c1")
        # control: strict head-of-line drain waits for the review first
        q = RunQueue(1000.0, clock=_Clock())
        q.push(QueueItem("capture_review", "review", "c1", priority=10, not_before=0.0))
        q.push(QueueItem("chain_rounds", "chain", "k0", priority=1))
        self.assertEqual(q.head().key, "c1")


class ReservedBudgetTests(unittest.TestCase):
    """coverage_request_reserve at the send: the transport reads run_context.budget."""

    def _run(self, reserve):
        from types import SimpleNamespace
        from harness.run_context import RequestBudget
        from harness.run_queue import reserve_requests
        run = SimpleNamespace(budget=RequestBudget(100))
        q = RunQueue()
        held, budget = reserve_requests(q, run, "coverage", reserve)
        earlier = 0
        while run.budget.reserve(1, label="worklist"):
            earlier += 1
        state = run.budget.state()
        q.release_requests("coverage")
        drive = 0
        while run.budget.reserve(1, label="coverage"):
            drive += 1
        return held, earlier, drive, state

    def test_the_reserve_is_withheld_from_earlier_sends_and_released_for_the_drive(self):
        held, earlier, drive, state = self._run(30)
        self.assertEqual((held, earlier, drive), (30, 70, 30))
        self.assertEqual((state["remaining"], state["denied"] > 0), (0, True))

    def test_control_no_reserve_lets_earlier_sends_take_the_ceiling(self):
        held, earlier, drive, _ = self._run(0)
        self.assertEqual((held, earlier, drive), (0, 100, 0))

    def test_unbounded_budget_reserves_nothing(self):
        from types import SimpleNamespace
        from harness.run_context import RequestBudget
        from harness.run_queue import reserve_requests
        run = SimpleNamespace(budget=RequestBudget(None))
        self.assertEqual(reserve_requests(RunQueue(), run, "coverage", 30)[0], 0)


class OrderingTests(unittest.TestCase):
    def test_priority_then_fifo(self):
        q = RunQueue(clock=_Clock())
        for key, prio in (("a", 1), ("b", 5), ("c", 5), ("d", 3)):
            q.push(QueueItem("p", "k", key, priority=prio))
        self.assertEqual([i.key for i in _pop_all(q, _Clock())], ["b", "c", "d", "a"])

    def test_requeue_grows_attempt_backs_off_and_caps(self):
        clock = _Clock(100.0)
        q = RunQueue(clock=clock, growth=2.0, backoff_seconds=10.0)
        item = q.push(QueueItem("p", "k", "x", max_attempts=3))
        self.assertIs(q.pop(), item)
        self.assertTrue(q.requeue(item, "error"))
        self.assertEqual((item.attempt, item.not_before, q.factor(item.attempt)), (1, 110.0, 2.0))
        self.assertIsNone(q.pop())                       # backing off
        clock.now = 110.0
        self.assertIs(q.pop(), item)
        self.assertTrue(q.requeue(item, "error"))
        self.assertEqual(item.not_before, 130.0)
        clock.now = 130.0
        q.pop()
        self.assertFalse(q.requeue(item, "error"))       # third attempt was the last
        self.assertEqual(q.outcomes["k/x"]["reason"], "max_attempts")
        self.assertEqual(len(q), 0)

    def test_budget_is_charged_and_a_handler_error_is_recorded(self):
        clock = _Clock()
        q = RunQueue(clock=clock, request_budget=3)
        for i in range(5):
            q.push(QueueItem("p", "k", f"i{i}", requests=1))
        self.assertEqual(len(_pop_all(q, clock)), 3)

        async def boom(item, waited):
            raise RuntimeError("x")
        q2 = RunQueue(clock=clock)
        q2.push(QueueItem("p", "k", "a"))
        q2.push(QueueItem("p", "k", "b"))
        stopped = asyncio.run(q2.drain({"k": boom}))
        self.assertEqual(stopped, {"p": "error"})
        self.assertEqual(q2.outcomes["k/a"]["error"], "RuntimeError: x")

    def test_cancellation_leaves_items_queued(self):
        clock = _Clock()
        q = RunQueue(100.0, clock=clock)
        q.push(QueueItem("p", "k", "a"))
        stopped, log = _drain(q, clock, cancelled=lambda: True)
        self.assertEqual((stopped, log, len(q)), ({"p": "cancelled"}, [], 1))

    def test_final_pass_job_runs_its_steps_on_the_run_queue(self):
        clock = _Clock()
        q = RunQueue(1000.0, clock=clock)
        calls = []

        def step(name):
            async def fn(stop_at):
                calls.append((name, stop_at))
                return {"ok": name}
            return fn
        job = FinalPass(FinalPassConfig(enabled=True, reserve_seconds=60.0),
                        {"held_replays": step("held_replays"), "worklist_nodes": step("worklist_nodes")})
        report = asyncio.run(drain_job(q, job))
        self.assertEqual(calls, [("worklist_nodes", 940.0), ("held_replays", 940.0)])
        self.assertEqual((report["stopped_by"], report["skipped"]), ("done", []))


class D3QueueItemTests(unittest.TestCase):
    """D3: held replays, the drive's stop time and the review jobs are queue state."""

    def test_held_replay_items_carry_into_the_final_pass_and_a_reheld_cell_is_not_rerun(self):
        # The final pass drains the held cells it carried; a cell held again goes back
        # to the coverage phase, so the same drain does not replay it until the deadline.
        clock = _Clock()
        q = RunQueue(1000.0, clock=clock, reserves={"final_pass": 60.0})
        for cell in ("a", "b"):
            q.push(QueueItem("coverage", "held_replay", cell, payload={"replays": 2}))
        ran = []

        async def replay(item, waited):
            ran.append(item.key)
            clock.now += 1.0
            if item.key == "a":   # still held: back on the coverage phase
                q.push(QueueItem("coverage", "held_replay", "a", payload={"replays": 1}))
        self.assertEqual(q.carry_over("coverage", "final_pass"), 2)
        stopped = asyncio.run(q.drain({"held_replay": replay}, phases={"final_pass"}))
        q.carry_over("final_pass", "coverage")
        self.assertEqual((ran, stopped), (["a", "b"], {"final_pass": "done"}))
        self.assertEqual([i.key for i in q.of_kind("held_replay")], ["a"])
        self.assertEqual(q.find("held_replay", "a").payload, {"replays": 1})
        q.discard("held_replay", "a")
        self.assertIsNone(q.find("held_replay", "a"))
        # control: re-held into the drained phase, the cell replays until the deadline
        clock = _Clock()
        q = RunQueue(1000.0, clock=clock, reserves={"final_pass": 60.0})
        q.push(QueueItem("final_pass", "held_replay", "a"))
        count = []

        async def loop(item, waited):
            count.append(1)
            clock.now += 100.0
            q.push(QueueItem("final_pass", "held_replay", "a"))
        self.assertEqual(asyncio.run(q.drain({"held_replay": loop}))["final_pass"], "deadline")
        self.assertGreater(len(count), 1)

    def test_the_drive_stop_time_is_the_coverage_phase_stop(self):
        clock = _Clock(100.0)
        q = RunQueue(1000.0, clock=clock)
        # The rollover case: clamped to the investigation deadline.
        self.assertEqual(q.stop_phase_at("coverage", 1500.0), 1000.0)
        self.assertEqual((q.stop_at("coverage"), q.reserves["coverage"]), (1000.0, 0.0))
        self.assertEqual(q.stop_phase_at("coverage", 700.0), 700.0)
        self.assertEqual(q.stop_at("coverage"), 700.0)
        q.push(QueueItem("coverage", "leg", "l"))
        clock.now = 700.0
        self.assertIsNone(q.pop())
        # control: no rollover keeps the drive's own end, past the deadline if it is.
        self.assertEqual(q.stop_phase_at("coverage", 1500.0, clamp=False), 1500.0)
        self.assertEqual(RunQueue(None).stop_phase_at("coverage", 5.0), 5.0)

    def test_review_batches_are_queue_items_beside_other_phases(self):
        from harness.run_queue import ReviewOverlap
        q = RunQueue(1000.0)
        q.push(QueueItem("coverage", "held_replay", "x"))
        seen = []

        async def review(captured, *, deadline, should_stop, outcome_out):
            seen.append(list(captured))
            outcome_out.update(reviewed=len(captured), produced=0)
            await asyncio.sleep(0)

        async def go():
            job = ReviewOverlap(review, deadline=None, queue=q).start(["c1"])
            self.assertEqual([i.kind for i in q.queued("capture_review")], ["review_batch"])
            await job.hold(None)
            job.extend(["c2"])
            await asyncio.sleep(0.05)
            await job.drain()
            return job
        job = asyncio.run(go())
        self.assertEqual((seen, job.batches, job.reviewed), ([["c1"], ["c2"]], 2, 2))
        self.assertEqual(q.queued("capture_review"), [])
        self.assertEqual([i.key for i in q.queued()], ["x"])   # other phases' items untouched
        self.assertEqual(q.outcomes["review_batch/1"]["reason"], "reviewed")


if __name__ == "__main__":
    unittest.main()
