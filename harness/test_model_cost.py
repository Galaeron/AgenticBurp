"""The money limit on a run's model calls (harness/model_cost.py), against a loopback stand-in
for the service (testing_fixtures/model_service.py) that bills what the script says."""
from __future__ import annotations

import ast
import asyncio
import contextlib
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from harness import circuit_breaker, model_cost, rate_limiter
from harness.config_model import build_config
from harness.models import HttpExchange
from harness.ollama_client import (ModelCostLimitError, ModelServiceRefusedError, OllamaClient,
                                   OllamaError, backend_options, staged)
from harness.run_context import RunContext
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.model_service import completion, standing_in

setUpModule, tearDownModule = module_temp_store()

HOSTED, OTHER = "https://openrouter.ai/api/v1", "https://models.example/v1"
MODEL = "vendor/model"
PRICE = {"input": 1.0, "output": 100.0}     # with a 1000-token cap a call costs at most ~$0.10


def settings(**ollama) -> dict:
    return {"base_url": HOSTED, "api": "openai", "allow_cloud_models": True, "num_ctx": 32768,
            "transient_retries": 0, "rate_limit": {"enabled": False}, **ollama}


def client(**ollama) -> OllamaClient:
    timeout = ollama.pop("timeout", 30)
    typed = build_config({"ollama": settings(**ollama)}).typed.ollama
    return OllamaClient(typed.base_url, timeout_seconds=timeout, num_ctx=typed.num_ctx,
                        transient_retries=typed.transient_retries, **backend_options(typed))


def run() -> SimpleNamespace:
    return SimpleNamespace(run_id="r1")


class _Base(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        for module in (circuit_breaker, rate_limiter):
            previous, module._registry = module._registry, None
            self.addCleanup(setattr, module, "_registry", previous)
        outside = patch.object(model_cost, "_OUTSIDE_RUNS", model_cost.RunSpend(of_run=False))
        outside.start()
        self.addCleanup(outside.stop)
        self.service = standing_in(self)
        self.billed = 0.0

    def bill(self, cost, *, state=True, delay=0.0, **kwargs):
        """The service answers every call at `cost` dollars, told in the reply or not."""
        def script(seen):
            self.billed += cost
            return completion(cost=cost if state else None, **kwargs)
        self.service.script, self.service.delay = script, delay

    async def burst(self, c, r, calls=20, stage="agent"):
        """`calls` calls at once; returns the errors."""
        got = await asyncio.gather(*(staged(c, f"{stage}{i}", run=r).chat_json(MODEL, "s", "u")
                                     for i in range(calls)), return_exceptions=True)
        errors = [g for g in got if isinstance(g, BaseException)]
        self.assertTrue(all(isinstance(e, ModelCostLimitError) for e in errors), errors)
        return errors

    def spent(self, r) -> dict:
        return model_cost.result_of(r)["model_cost"]


class LimitTests(_Base):
    async def test_with_prices_and_a_cap_the_limit_is_never_passed(self):
        # The dearest the service can bill: the whole cap, every time, slowly.
        self.bill(0.1, state=False, delay=0.03, prompt_tokens=0, completion_tokens=1000)
        r = run()
        c = client(max_cost_usd=0.55, price_per_million=PRICE, max_output_tokens=2000)
        errors = await self.burst(c, r)
        self.assertLessEqual(self.billed, 0.55)
        self.assertGreaterEqual(self.billed, 0.3)
        self.assertGreater(self.service.most_in_flight, 1)
        self.assertEqual(len(errors) + len(self.service.chats), 20)
        self.assertAlmostEqual(self.spent(r)["spent_usd"], self.billed)
        self.assertIn("model cost limit reached", self.spent(r)["stopped"])

    async def test_without_a_price_calls_run_alone_and_only_the_last_may_pass_it(self):
        self.bill(0.2, delay=0.02)
        r = run()
        await self.burst(client(max_cost_usd=0.5), r)
        self.assertEqual(self.service.most_in_flight, 1)
        self.assertAlmostEqual(self.billed, 0.6)            # one call past 0.5
        self.assertEqual(self.spent(r)["spent_usd"], 0.6)
        # The calls refused while they waited are no outage.
        self.assertFalse(circuit_breaker.ollama_breaker_for(None).is_open)

    async def test_control_without_a_limit_nothing_waits_or_stops(self):
        self.bill(5.0, delay=0.1)
        r = run()
        self.assertEqual(await self.burst(client(), r, calls=6), [])
        self.assertGreater(self.service.most_in_flight, 1)
        self.assertEqual((self.spent(r)["spent_usd"], self.spent(r)["limit_usd"]), (30.0, None))

    async def test_after_the_limit_nothing_is_sent_and_nothing_else_is_tried(self):
        self.bill(1.0)
        r = run()
        c = client(max_cost_usd=0.5, transient_retries=3)
        await self.burst(c, r, calls=1)
        for _ in range(3):
            with self.assertRaises(ModelCostLimitError) as caught:
                await staged(c, "x", run=r).chat_json(MODEL, "s", "u")
        self.assertIs(caught.exception.inference_usage["attempted"], False)
        self.assertEqual(len(self.service.seen), 1)
        self.assertFalse(circuit_breaker.ollama_breaker_for(None).is_open)
        # The next run starts with the whole limit again.
        await self.burst(c, run(), calls=1)
        self.assertEqual(len(self.service.seen), 2)

    async def test_a_stated_cost_wins_over_the_price(self):
        self.bill(0.01, completion_tokens=1000)
        r = run()
        await self.burst(client(price_per_million=PRICE), r, calls=1)
        self.assertEqual(self.spent(r)["spent_usd"], 0.01)

    async def test_retries_are_paid_too(self):
        answers = iter([(503, {}), completion(cost=0.2, finish_reason="length", completion_tokens=50),
                        completion(cost=0.3)])
        self.service.script = lambda seen: next(answers)
        r = run()
        c = client(max_cost_usd=9, max_output_tokens=50, transient_retries=1)
        with patch("harness.ollama_client._backoff_sleep"):
            await self.burst(c, r, calls=1)
        self.assertEqual((self.spent(r)["spent_usd"], self.spent(r)["calls"]), (0.5, 2))

    async def test_a_call_that_may_have_been_billed_is_charged(self):
        self.service.delay = 0.4
        for ollama, spent in (({"price_per_million": PRICE, "max_output_tokens": 1000}, 0.1), ({}, 0.0)):
            r, circuit_breaker._registry = run(), None
            c = client(max_cost_usd=5, timeout=0.1, **ollama)
            with self.assertRaises(OllamaError):
                await staged(c, "x", run=r).chat_json(MODEL, "s", "u")
            self.assertAlmostEqual(self.spent(r)["spent_usd"], spent, places=2)
        for _ in range(2):      # nothing ever told what a call costs
            circuit_breaker._registry = None    # timeouts also open the breaker
            with self.assertRaises(OllamaError):
                await staged(c, "x", run=r).chat_json(MODEL, "s", "u")
        self.assertIn("price_per_million", self.spent(r)["stopped"])

    async def test_a_cancelled_call_gives_its_place_back(self):
        self.service.delay = 0.3
        r = run()
        c = client(max_cost_usd=5, price_per_million=PRICE, max_output_tokens=1000)
        task = asyncio.create_task(staged(c, "x", run=r).chat_json(MODEL, "s", "u"))
        await asyncio.sleep(0.1)
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        spend = r._model_spend
        self.assertEqual((spend.in_flight, spend.set_aside), (0, 0.0))
        self.assertAlmostEqual(spend.spent, 0.1, places=2)

    async def test_a_reply_that_does_not_tell_stops_the_run(self):
        self.bill(1.0, state=False)
        r = run()
        self.assertEqual(len(await self.burst(client(max_cost_usd=5), r, calls=4)), 3)
        self.assertIn("price_per_million", self.spent(r)["stopped"])

    async def test_a_refused_request_costs_nothing(self):
        self.service.script = lambda seen: (400, {"error": {"message": "no"}})
        r = run()
        with self.assertRaises(OllamaError):
            await staged(client(max_cost_usd=5, price_per_million=PRICE, max_output_tokens=9),
                         "x", run=r).chat_json(MODEL, "s", "u")
        self.assertEqual((self.spent(r)["spent_usd"], self.spent(r)["calls"]), (0.0, 0))

    async def test_a_refused_key_or_account_ends_the_runs_calls(self):
        self.service.script = lambda seen: (402, {})
        r, c = run(), client()
        for _ in range(3):
            with self.assertRaises(ModelServiceRefusedError):
                await staged(c, "x", run=r).chat_json(MODEL, "s", "u")
        self.assertEqual(len(self.service.seen), 1)
        self.assertEqual([e["phase"] for e in model_cost.errors_of(r)], ["model_access"])

    async def test_a_refused_key_leaves_another_roles_key_alone(self):
        from harness.llm_provider import build_provider
        self.service.script = lambda seen: ((401, {}) if seen.headers.get("authorization") == "Bearer bad"
                                            else completion(cost=0.1))
        with patch.dict("os.environ", {"OPENAI_API_KEY": "bad", "P02_COST_KEY": "good"}):
            c, r = client(api_key_env="P02_COST_KEY", max_cost_usd=5), run()
            remote = staged(build_provider({"provider": "openai", "base_url": HOSTED}, ollama_client=c),
                            "routing", run=r)
        for _ in range(2):
            with self.assertRaises(RuntimeError):
                await remote.chat_json_metered(MODEL, "s", "u")
            await staged(c, "agent", run=r).chat_json(MODEL, "s", "u")
        self.assertEqual([s.headers["authorization"] for s in self.service.seen],
                         ["Bearer bad", "Bearer good", "Bearer good"])

    async def test_calls_outside_a_run_share_one_ledger(self):
        self.bill(0.3)
        c = client(max_cost_usd=0.5)
        await c.chat_json(MODEL, "s", "u")
        await client(max_cost_usd=0.5).chat_json(MODEL, "s", "u")
        with self.assertRaises(ModelCostLimitError):
            await c.chat_json(MODEL, "s", "u")

    async def test_the_coordinators_provider_shares_the_runs_limit(self):
        from harness.llm_provider import build_provider
        self.bill(0.3)
        c, r = client(max_cost_usd=0.5), run()
        with patch.dict("os.environ", {"OPENAI_API_KEY": "k"}):
            remote = build_provider({"provider": "openai", "base_url": HOSTED}, ollama_client=c)
        same = build_provider({}, ollama_client=c)
        await staged(remote, "routing", run=r).chat_json_metered(MODEL, "s", "u")
        await staged(c, "agent", run=r).chat_json(MODEL, "s", "u")
        for provider in (remote, same):
            with self.assertRaises(ModelCostLimitError):
                await staged(provider, "routing", run=r).chat_json_metered(MODEL, "s", "u")
        self.assertEqual(len(self.service.seen), 2)


class SettingsTests(unittest.TestCase):
    def test_a_limit_without_a_price_source_is_an_error(self):
        for base_url in (OTHER, "http://localhost:8080"):
            with self.assertRaises(ValueError) as caught:
                client(base_url=base_url, max_cost_usd=5)
            self.assertIn("ollama.price_per_million", str(caught.exception))
        client(base_url=OTHER, max_cost_usd=5, price_per_million=PRICE)     # controls
        client(max_cost_usd=5)

    def test_the_coordinators_service_needs_a_price_source_too(self):
        from harness.llm_provider import ProviderConfigError, build_provider
        with patch.dict("os.environ", {"OPENAI_API_KEY": "k"}):
            with self.assertRaises(ProviderConfigError):
                build_provider({"provider": "openai"}, ollama_client=client(max_cost_usd=5))
            build_provider({"provider": "openai"},
                           ollama_client=client(max_cost_usd=5, price_per_million=PRICE))

    def test_bad_values_are_refused(self):
        for ollama in ({"max_cost_usd": 0}, {"max_cost_usd": -1}, {"max_cost_usd": "5"},
                       {"max_cost_usd": True}, {"max_cost_usd": float("nan")},
                       {"price_per_million": {"input": 1}}, {"price_per_million": {"input": 1, "output": -1}},
                       {"price_per_million": {"input": 1, "output": 1, "cache": 1}},
                       {"price_per_million": 3}):
            with self.subTest(ollama=ollama), self.assertRaises(ValueError):
                client(**ollama)

    def test_a_local_server_is_not_tracked(self):
        local = OllamaClient("http://localhost:11434", **backend_options(build_config({}).typed.ollama))
        self.assertFalse(local.cost.tracked)
        r = run()
        self.assertIs(model_cost.with_run(local, r), local)
        self.assertEqual(model_cost.result_of(r), {})

    def test_stated_cost(self):
        for usage, expected in (({"cost": 0.5}, 0.5), ({"cost": 0}, 0.0), ({"cost": "1"}, None),
                                ({"cost": -1}, None), ({"cost": True}, None), ({}, None), (None, None),
                                ({"cost": 0.1, "is_byok": True,
                                  "cost_details": {"upstream_inference_cost": 0.4}}, 0.5),
                                ({"cost": 0.0, "is_byok": True}, None),
                                ({"cost": 0.1, "cost_details": {"upstream_inference_cost": 9}}, 0.1)):
            with self.subTest(usage=usage):
                self.assertEqual(model_cost.stated_cost(usage), expected)

    def test_the_most_a_call_can_cost_counts_bytes_not_characters(self):
        policy = model_cost.CostPolicy(limit=1.0, price=(1.0, 0.0), tracked=True)
        most = policy.most({"max_tokens": 1, "messages": [{"content": "\u00e9" * 1_000_000}]})
        self.assertGreaterEqual(most, 2.0)


class EveryRunCallNamesItsRunTests(unittest.TestCase):
    """A model call made for a run must carry it, or it is charged to the process instead."""
    # Module -> why its staged() calls name no run: made outside a run, or bound to it by
    # passive_inference.metered_passive_call through the run's budget.
    WITHOUT_RUN = {"allocation_prioritizer.py", "surface_prioritizer.py", "active_verification.py",
                   "llm_provider.py", "coordinator.py", "agents/base_agent.py", "agent_families.py"}

    def test_every_other_staged_call_does(self):
        root = Path(__file__).resolve().parent
        found = set()
        for path in root.rglob("*.py"):
            if path.name.startswith("test_") or "testing_fixtures" in path.parts:
                continue
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8-sig"))):
                if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "staged" \
                        and not any(k.arg == "run" for k in node.keywords):
                    found.add(path.relative_to(root).as_posix())
        self.assertLessEqual(found, self.WITHOUT_RUN)


class RunTests(_Base):
    def orchestrator(self, **ollama):
        from harness.orchestrator import Orchestrator
        return Orchestrator(build_config({
            "ollama": settings(**ollama), "agent_defaults": {"model": MODEL},
            "coordinator": {"model": MODEL}, "privacy": {"external_lookups": False},
            "server": {"allowed_hosts": ["127.0.0.1"]}}))

    async def test_an_analysis_finishes_with_what_it_has_and_says_why(self):
        self.bill(0.4, delay=0.01)
        orch = self.orchestrator(max_cost_usd=0.5)
        response = await orch.analyze(HttpExchange(
            method="GET", url="http://127.0.0.1:9/items?id=1&q=a", request_headers={}, request_body="",
            response_status=200, response_headers={"Content-Type": "text/html"},
            response_body="<p>a</p>"), force_agents=list(orch.agent_manager.get_enabled_agents())[:5],
            bypass_cache=True)
        self.assertLessEqual(len(self.service.chats), 2)
        self.assertGreaterEqual(len(self.service.chats), 1)
        self.assertAlmostEqual(response.model_cost["spent_usd"], self.billed)
        self.assertTrue(response.degraded)
        self.assertTrue(any(e.startswith("model_cost: model cost limit reached")
                            for e in response.agent_errors))
        self.assertEqual({s.body["model"] for s in self.service.chats}, {MODEL})

    async def test_an_engagement_records_its_cost_and_the_manifest_keeps_it(self):
        from harness.run_manifest import RunManifest
        r = RunContext.create(allowed_hosts=["127.0.0.1"], config=build_config({}).data)
        self.bill(1.0)
        await self.burst(client(max_cost_usd=0.5), r, calls=2)
        from harness.orchestrator_chain_finish import ChainFinishMixin as finish
        disc = SimpleNamespace(_errors=[], _truncated_before=0)
        finish._finish_model_errors(SimpleNamespace(ollama=None), disc, r)
        self.assertEqual([e["phase"] for e in disc._errors], ["model_cost"])
        with tempfile.TemporaryDirectory() as tmp:
            manifest = RunManifest.start(run_id="r", target_identifier="t", config={}, output_dir=tmp)
            manifest.finish("done", result={"errors": disc._errors, **model_cost.result_of(r)})
            saved = json.loads((Path(tmp) / "r.json").read_text(encoding="utf-8"))
        self.assertEqual(saved["model_cost"]["spent_usd"], 1.0)
        self.assertTrue(saved["degraded"])
        await r.aclose()


class UnsafeAgentTests(_Base):
    async def test_its_loop_ends_at_the_limit_and_a_pause_keeps_what_was_spent(self):
        from harness.unsafe_agent.loop import LocalModel
        self.bill(0.3)
        model, r = LocalModel(client(max_cost_usd=0.5), MODEL), run()
        model.bind_run(r, spent_usd=0.25)
        await model.complete("s", "u")
        with self.assertRaises(ModelCostLimitError):
            await model.complete("s", "u")
        self.assertAlmostEqual(self.spent(r)["spent_usd"], 0.55)


if __name__ == "__main__":
    unittest.main()
