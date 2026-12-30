"""Several iterative agents at once (iterative_workers.py): one worker is the run it always
was, and more of them keep the budgets, the proofs and each other's failures apart."""
import asyncio
import unittest
from types import SimpleNamespace
from unittest import mock

from harness import iterative_workers, origin_quiet
from harness.config_model import build_config
from harness.effort import BudgetMode, CallKind, EffortBudget
from harness.late_hours import IterativeGuard, LateHoursConfig
from harness.testing_fixtures import worker_world as world

# What one agent after another sent before there were workers.
TODAY = [f"/api/{name}/{i}" for name in ("tickets", "orders", "notes", "files") for i in (41, 42)]


class _Case(unittest.IsolatedAsyncioTestCase):
    def target(self, on_request=None):
        target = world.Target(on_request)
        self.addCleanup(target.close)
        return target


class _Together:
    """A model that answers a first turn only once `n` probes are asking: no clock."""

    def __init__(self, n):
        self.n, self.waiting, self.all_here, self.most, self.now = n, set(), asyncio.Event(), 0, 0

    async def __call__(self, name, turn):
        self.now += 1
        self.most = max(self.most, self.now)
        try:
            if turn == 1 and not self.all_here.is_set():
                self.waiting.add(name)
                if len(self.waiting) >= self.n:
                    self.all_here.set()
                await asyncio.wait_for(self.all_here.wait(), 20)
        finally:
            self.now -= 1


class OneWorkerTests(_Case):
    async def test_one_worker_is_todays_run(self):
        runs = []
        for kwargs in ({}, {"workers": 1}):
            target, model = self.target(), world.ScriptedModel()
            with mock.patch.object(iterative_workers, "WorkerPool", side_effect=AssertionError("a pool")):
                outcomes, summary, _ = await world.run(target, model, **kwargs)
            self.assertEqual(target.seen, TODAY)
            runs.append((world.readable(model.prompts, target.base_url), [o["path"] for o in outcomes],
                         summary["investigated"]))
        self.assertEqual(runs[0], runs[1])
        self.assertEqual(runs[0][2], 4)

    def test_the_shipped_configuration_asks_for_one(self):
        self.assertEqual(build_config({}).typed.concurrency.max_parallel_iterative, 1)

    async def test_without_a_pool_the_turns_are_nothing(self):
        budget = EffortBudget(BudgetMode.HARD, total_tokens=0)
        async with iterative_workers.proof(), iterative_workers.agent_send():
            async with iterative_workers.model_call(budget) as (allowed, reason):
                self.assertEqual((allowed, reason), budget.allow())


class SeveralWorkersTests(_Case):
    async def test_the_same_requests_and_prompts_as_with_one(self):
        alone_target, alone = self.target(), world.ScriptedModel()
        await world.run(alone_target, alone)
        gate = _Together(3)
        target, model = self.target(), world.ScriptedModel(gate)
        outcomes, summary, _ = await world.run(target, model, workers=3)
        self.assertEqual(gate.most, 3)      # three at once, and never a fourth
        self.assertEqual(sorted(target.seen), sorted(TODAY))
        self.assertEqual(sorted(world.readable(model.prompts, target.base_url)),
                         sorted(world.readable(alone.prompts, alone_target.base_url)))
        self.assertEqual({o["path"] for o in outcomes}, set(world.PATHS))
        self.assertEqual(summary["investigated"], 4)

    async def test_max_nodes_holds(self):
        target, model = self.target(), world.ScriptedModel()
        _, summary, _ = await world.run(target, model, workers=4, max_nodes=2)
        self.assertEqual(summary["investigated"], 2)
        self.assertEqual(summary["skipped_by_reason"], {"budget_exhausted": 2})
        self.assertEqual(len(target.seen), 4)

    async def test_the_last_request_goes_to_one_worker(self):
        for left in (1, 3):
            target, model = self.target(), world.ScriptedModel(_Together(4))
            _, _, ctx = await world.run(target, model, workers=4, max_requests=left)
            self.assertEqual(len(target.seen), left)
            self.assertEqual(ctx.budget.used, left)
            self.assertGreater(ctx.budget.state()["denied"], 0)

    async def test_the_last_tokens_go_to_one_call(self):
        for workers in (1, 4):
            budget = EffortBudget(BudgetMode.HARD, total_tokens=1000)
            budget.record(CallKind.ESCALATION, "m", 900, 0)     # 100 left, a call costs 900
            running = most = 0

            async def probe(exchange, hypothesis, specialty, steps, budget=budget):
                nonlocal running, most
                async with iterative_workers.model_call(budget) as (allowed, _):
                    if allowed:
                        running += 1
                        most = max(most, running)
                        await asyncio.sleep(0)
                        budget.record(CallKind.ESCALATION, "m", 900, 0)
                        running -= 1
                return {"iterative_result": {"stop_reason": "gave_up" if allowed else "budget", "findings": []}}
            outcomes, _, _ = await world.run(self.target(), None, probe_fn=probe, workers=workers)
            self.assertEqual(sorted(o["stop_reason"] for o in outcomes), ["budget"] * 3 + ["gave_up"])
            self.assertEqual((most, budget.spent), (1, 1800))

    async def test_one_failure_ends_its_endpoint_only(self):
        async def fail(name, turn):
            if name == "/api/orders":
                raise KeyError("broken")
        target = self.target()
        outcomes, _, _ = await world.run(target, world.ScriptedModel(fail), workers=4)
        self.assertEqual(sorted(target.seen), sorted(p for p in TODAY if "orders" not in p))
        self.assertEqual({o["path"]: o["stop_reason"] for o in outcomes}["/api/orders/{id}"], "error")

        async def probe(exchange, *_):
            if "orders" in exchange.url:
                raise RuntimeError("worker down")
            return {"iterative_result": {"stop_reason": "gave_up", "findings": []}}
        outcomes, _, _ = await world.run(target, None, probe_fn=probe, workers=4)
        self.assertEqual([o["path"] for o in outcomes if "error" in o], ["/api/orders/{id}"])
        self.assertEqual(len(outcomes), 4)

    async def test_a_cancelled_sweep_leaves_no_worker(self):
        started = asyncio.Event()
        ended = []

        async def probe(exchange, *_):
            started.set()
            try:
                await asyncio.Event().wait()
            finally:
                ended.append(exchange.url)
        job = asyncio.ensure_future(world.run(self.target(), None, probe_fn=probe, workers=2))
        await started.wait()
        job.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await job
        self.assertEqual(len(ended), 2)
        self.assertIsNone(iterative_workers.current())

    async def test_an_endpoint_has_one_worker(self):
        # Two captures of one route: the second waits, and is then a repeat settled unconfirmed.
        twice = [dict(method="GET", path="/api/tickets/{id}", probe=n) for n in (1, 2)]
        working, most, guard = 0, 0, IterativeGuard(LateHoursConfig())

        class Sweep:
            iterative_guard = guard
            later: list = []

            def nodes(self):
                return iter(twice)

            def plan(self, node):
                return None if guard.block_reason(node, "idor") else SimpleNamespace(node=node)

            async def begin(self, plan):
                return SimpleNamespace(plan=plan, specialty="idor", runs_agent=True, precondition_findings=0)

            async def finish(self, started):
                nonlocal working, most
                working += 1
                most = max(most, working)
                await asyncio.sleep(0)
                guard.record(started.plan.node, "idor", "gave_up", [])
                working -= 1
                ran.append(started.plan.node["probe"])
                return False
        ran: list = []
        await iterative_workers.sweep(Sweep(), 4)
        self.assertEqual((ran, most), ([1], 1))

    async def test_the_unconfirmed_streak_starts_no_probe_too_many(self):
        guard = IterativeGuard(LateHoursConfig(unconfirmed_streak=2))
        guard.start_counting()
        target = self.target()
        await world.run(target, world.ScriptedModel(), workers=4, iterative_guard=guard)
        self.assertTrue(guard.tripped)
        self.assertEqual((guard.counted, len(target.seen)), (2, 4))


class ProofTurnTests(_Case):
    async def test_a_proof_is_alone_at_the_target(self):
        """While one finding is confirmed, no agent sends; the confirmation gets the origin at once."""
        proving, overlap, held = False, [], []

        def on_request(path):
            if proving:
                overlap.append(path)
        target = self.target(on_request)

        async def confirm(finding, exchange):
            nonlocal proving
            async with origin_quiet.quiet(target.base_url, wait_seconds=0) as mine:
                held.append(mine)
                proving = True
                for _ in range(50):
                    await asyncio.sleep(0)
                proving = False
        real = world.ScriptedModel()

        class Finds:
            prompts = real.prompts

            async def chat_json(self, *a, **k):
                answer = await real.chat_json(*a, **k)
                if answer["action"] == "stop":
                    answer = {"action": "stop", "verdict": "found", "finding": {
                        "vulnerability_class": "idor", "confidence": 0.5, "severity": "low", "summary": "s",
                        "evidence": "e", "suggested_test": "t", "basis": "derived"}}
                return answer
        await world.run(target, Finds(), workers=4, confirm_fn=confirm)
        self.assertEqual((held, overlap), ([True] * 4, []))
        self.assertEqual(sorted(target.seen), sorted(TODAY))

    async def test_proofs_follow_one_another_and_nest(self):
        pool = iterative_workers.WorkerPool(3)
        token = iterative_workers._POOL.set(pool)
        self.addCleanup(iterative_workers._POOL.reset, token)
        inside = most = 0

        async def one():
            nonlocal inside, most
            async with iterative_workers.proof(), iterative_workers.proof():
                async with iterative_workers.agent_send():
                    inside += 1
                    most = max(most, inside)
                    await asyncio.sleep(0)
                    inside -= 1
        await asyncio.wait_for(asyncio.gather(*(one() for _ in range(5))), 20)
        self.assertEqual(most, 1)

    async def test_a_cancelled_wait_frees_the_turn(self):
        pool = iterative_workers.WorkerPool(3)
        token = iterative_workers._POOL.set(pool)
        self.addCleanup(iterative_workers._POOL.reset, token)

        async def proof():
            async with iterative_workers.proof():
                pass
        async with iterative_workers.agent_send():
            waiting = asyncio.ensure_future(proof())
            while not pool._proofs_waiting:
                await asyncio.sleep(0)
            waiting.cancel()
            await asyncio.gather(waiting, return_exceptions=True)
        async with asyncio.timeout(20):
            async with iterative_workers.agent_send():
                pass
            await proof()


if __name__ == "__main__":
    unittest.main()
