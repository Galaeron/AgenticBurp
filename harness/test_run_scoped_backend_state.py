"""AR-2 (LOOP half) -- run-scoped model-backend state, named explicitly.

A RunContext entered with `async with` owns an isolated Ollama circuit breaker
and fail-open counters, so concurrent/sequential runs cannot poison each
other's model-backend state. Since refactor item 4 there is no ambient
ContextVar: a model call belongs to a run because its caller names the run --
`staged(client, label, run=run)`, or the run its effort budget meters
(RunEffortBudget.run) -- and `ollama_breaker_for(run)` /
`coordinator.counters_for(run)` resolve to that run's own state.

With no run (or a run never `async with`-entered) every resolver returns the
process-wide singleton/module-global -- identical object identity.

Critical: get_ollama_circuit_breaker("ollama") is a process-wide singleton
shared across the whole test suite (see test_circuit_isolation.py). setUp/
tearDown here reset it so no OPEN state leaks into unrelated tests.

Offline: no live Ollama/network, no answer-key/blind-target content read.
"""
import asyncio
import unittest

from harness.config_model import typed_section
from harness import coordinator
from harness.circuit_breaker import (
    CircuitState,
    get_ollama_circuit_breaker,
    ollama_breaker_for,
)
from harness.coordinator import Coordinator, fail_open_stats
from harness.effort import BudgetMode, EffortBudget
from harness.models import HttpExchange
from harness.ollama_client import OllamaClient, OllamaResult
from harness.passive_inference import metered_passive_call
from harness.run_context import RunContext
from harness.run_inference import RunEffortBudget
from harness.testing_fixtures.ollama_breaker import fresh_ollama_breaker


def _run_budget(run):
    budget = RunEffortBudget(EffortBudget(BudgetMode.SOFT))
    budget.run = run
    return budget


def _recording_client(seen: list) -> OllamaClient:
    """A real OllamaClient whose transport step records the breaker it was handed."""
    client = OllamaClient("http://fake-ollama.invalid:11434")

    async def send(url, payload, model, measurement, validated_system, validated_user,
                   stage="", breaker=None):
        seen.append(breaker)
        measurement.update(prompt_tokens=1, completion_tokens=1, completed=True)
        return {"findings": []}, {"_inference_measurement": measurement}

    client._send_with_retries = send
    return client


class RunScopedBackendStateTests(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        # Its own shared breaker: a bare get_ollama_circuit_breaker("ollama")
        # below would otherwise leave a singleton without the product's
        # excluded errors for every later module in the process.
        fresh_ollama_breaker(self)
        coordinator.reset_fail_open_stats()

    def tearDown(self):
        coordinator.reset_fail_open_stats()

    # -- CALLER: a model call names its run ----------------------------------

    async def test_model_call_uses_the_named_runs_breaker_from_a_task_made_before_entry(self):
        """The call runs in a task created BEFORE the run was entered, so no
        ambient state set by `async with` could reach it: only the budget naming
        the run carries the run's breaker down to the transport."""
        seen: list = []
        client = _recording_client(seen)
        run = RunContext.create(allowed_hosts=["example.test"])
        go = asyncio.Event()

        async def call(budget):
            await go.wait()
            return await metered_passive_call(client, budget, model="m",
                                              system_prompt="s", user_prompt="u")

        named = asyncio.create_task(call(_run_budget(run)))
        unnamed = asyncio.create_task(call(_run_budget(None)))   # negative control
        async with run:
            go.set()
            await asyncio.gather(named, unnamed)
            self.assertIs(seen[0], run._ollama_breaker)
            # Control: a budget that names no run keeps the shared breaker.
            self.assertIsNone(seen[1])

    async def test_staged_with_run_hands_down_the_runs_breaker(self):
        seen: list = []
        client = _recording_client(seen)
        from harness.ollama_client import staged
        run = RunContext.create(allowed_hosts=["example.test"])
        async with run:
            await staged(client, "iterative", run=run).chat_json("m", "s", "u")
            await staged(client, "iterative").chat_json("m", "s", "u")   # control: no run
        self.assertEqual(seen, [run._ollama_breaker, None])

    async def test_open_run_breaker_refuses_only_that_runs_calls(self):
        run = RunContext.create(allowed_hosts=["example.test"])
        async with run:
            await run._ollama_breaker._force_open_async()
            self.assertTrue(ollama_breaker_for(run).is_open)
            self.assertFalse(ollama_breaker_for(None).is_open)

    async def test_routing_counts_fail_opens_on_the_run_its_budget_names(self):
        class _Empty:
            async def chat_json_metered(self, *args, **kwargs):
                return OllamaResult(data={"dispatch": [], "reason": "r"},
                                    prompt_tokens=1, completion_tokens=1)

        exchange = HttpExchange(method="GET", url="http://example.test/a", request_headers={},
                                request_body="", response_status=200, response_headers={},
                                response_body="a")
        run = RunContext.create(allowed_hosts=["example.test"])
        async with run:
            await Coordinator(_Empty(), typed_section("coordinator", {"model": "m"})).choose_agents(
                exchange, ["sqli", "xss"], effort_budget=_run_budget(run))
            self.assertEqual(fail_open_stats(run)["count"], 1)
            self.assertEqual(fail_open_stats()["count"], 0)
            # Control: the same routing with a budget naming no run counts process-wide.
            await Coordinator(_Empty(), typed_section("coordinator", {"model": "m"})).choose_agents(
                exchange, ["sqli", "xss"], effort_budget=_run_budget(None))
            self.assertEqual(fail_open_stats(run)["count"], 1)
            self.assertEqual(fail_open_stats()["count"], 1)

    # -- POSITIVE: two sequential runs in one process ------------------------

    async def test_sequential_runs_do_not_poison_each_other(self):
        run1 = RunContext.create(allowed_hosts=["example.test"])
        async with run1:
            breaker1 = ollama_breaker_for(run1)
            await breaker1._force_open_async()
            self.assertTrue(breaker1.is_open)

        run2 = RunContext.create(allowed_hosts=["example.test"])
        async with run2:
            breaker2 = ollama_breaker_for(run2)
            self.assertFalse(
                breaker2.is_open,
                "run 2's breaker inherited run 1's OPEN trip -- "
                "agent calls would be silently zeroed for run 2.",
            )
            self.assertEqual(fail_open_stats(run2)["count"], 0,
                             "run 2's fail-open count did not start at 0.")

    # -- POSITIVE: two concurrent runs ---------------------------------------

    async def test_concurrent_runs_are_isolated(self):
        started = asyncio.Event()
        other_seen_open = {"value": None}

        async def run_a():
            ctx = RunContext.create(allowed_hosts=["a.test"])
            async with ctx:
                await ollama_breaker_for(ctx)._force_open_async()
                started.set()
                await asyncio.sleep(0.05)

        async def run_b():
            await started.wait()
            ctx = RunContext.create(allowed_hosts=["b.test"])
            async with ctx:
                other_seen_open["value"] = ollama_breaker_for(ctx).is_open

        await asyncio.gather(run_a(), run_b())
        self.assertFalse(other_seen_open["value"],
                         "run_b's breaker observed run_a's OPEN trip.")

    # -- NEGATIVE: within one run, an OPEN breaker still short-circuits -----

    async def test_within_run_open_breaker_still_short_circuits(self):
        run1 = RunContext.create(allowed_hosts=["example.test"])
        async with run1:
            await ollama_breaker_for(run1)._force_open_async()
            self.assertIs(ollama_breaker_for(run1).state, CircuitState.OPEN)
            self.assertTrue(ollama_breaker_for(run1).is_open)

    # -- NEGATIVE: no run -> today's singleton -------------------------------

    async def test_no_run_returns_identical_singleton(self):
        singleton = get_ollama_circuit_breaker("ollama")
        self.assertIs(ollama_breaker_for(None), singleton)
        coordinator._record_fail_open("local", "unit-test-reason", 3)
        self.assertEqual(fail_open_stats()["count"], 1)
        self.assertEqual(coordinator._FAIL_OPEN["count"], 1)

    async def test_run_context_never_entered_keeps_the_shared_state(self):
        run = RunContext.create(allowed_hosts=["example.test"])  # never entered
        self.assertIs(ollama_breaker_for(run), get_ollama_circuit_breaker("ollama"))
        self.assertIs(coordinator.counters_for(run), coordinator._FAIL_OPEN)


if __name__ == "__main__":
    unittest.main()
