"""What a hosted model service receives of secrets nothing labels, for every model role
(ollama.mask_unlabelled_secrets).

A loopback stand-in answers for the service (testing_fixtures/model_service.py). Controls: the same
exchange with the switch off, and to a server on this machine, arrives with the secrets in it.
"""
from __future__ import annotations

import json
import os
import unittest
from unittest.mock import patch
from urllib.parse import quote

from harness import circuit_breaker, config_model, rate_limiter, surface_prioritizer, writeups
from harness.config_model import build_config
from harness.llm_provider import build_provider
from harness.models import HttpExchange, PrioritizeRequestItem
from harness.ollama_client import OllamaClient, backend_options
from harness.orchestrator import Orchestrator
from harness.testing_fixtures import secret_sample as sample
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.model_service import completion, standing_in
from harness.unsafe_agent.loop import LocalModel
from harness.unsafe_agent.traffic import TrafficLog, stored_doc

setUpModule, tearDownModule = module_temp_store()

HOSTED, LOCAL, OWN = "https://openrouter.ai/api/v1", "http://127.0.0.1:8080", "http://models.lan:8080"
MODEL = "vendor/model"
VALUES = {place: sample.secrets_of(kind, 1, held=False, low=size, high=size)[0] for place, kind, size in (
    ("json value", "letters and digits", 32), ("header", "hex", 40), ("path", "base64url", 43),
    ("prose", "letters and digits", 24), ("attribute", "lower case and digits", 28),
    ("script", "base32", 32), ("encoded", "base64", 44), ("split", "letters and digits", 30))}
ORDER = "3f2504e0-4f89-41d3-9a0c-0305e82c3301"
KEPT = (ORDER, "main.9f86d081884c7d659a2f.js", "css-1q2w3e4", "checkoutContainer")
HEAD, TAIL = VALUES["split"][:15], VALUES["split"][15:]
JSON_BODY = json.dumps({"id": ORDER, "note": VALUES["json value"], "text": f"use {VALUES['prose']} once"})
PAGE = (f"<p>Your voucher is {VALUES['prose']} for today, the long one is {HEAD}\n{TAIL}</p>"
        f"<input name=ref value='{VALUES['attribute']}'><div class='css-1q2w3e4 checkoutContainer'>"
        f"<script src='/js/main.9f86d081884c7d659a2f.js'></script><script>init({{k: '{VALUES['script']}'}})</script>"
        f"<a href='/r?x={quote(VALUES['encoded'], safe='')}'>go</a><pre>{JSON_BODY}</pre>")


def exchange() -> HttpExchange:
    return HttpExchange(
        method="GET", url=f"http://127.0.0.1:9/orders/{ORDER}/{VALUES['path']}/items?id=1", request_body="",
        request_headers={"X-Build-Info": VALUES["header"]}, response_status=200,
        response_headers={"Content-Type": "text/html"}, response_body=PAGE)


def leaks(text: str) -> list[str]:
    values = {**VALUES, "split": HEAD, "split, second line": TAIL}
    return [place for place, value in values.items() if sample.leaked(value, text)]


class _Wire(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        for module in (circuit_breaker, rate_limiter):
            previous, module._registry = module._registry, None
            self.addCleanup(setattr, module, "_registry", previous)
        self.service = standing_in(self, lambda seen: completion() if seen.method == "POST" else None)

    @property
    def sent(self) -> str:
        """Every message sent, decoded, so that a value escaped for JSON is found too."""
        return "\n".join(m["content"] for s in self.service.chats for m in s.body["messages"])

    @staticmethod
    def config(base_url: str, **ollama):
        return build_config({
            "ollama": {"base_url": base_url, "api": "openai", "num_ctx": 32768, "transient_retries": 0,
                       "rate_limit": {"enabled": False}, **ollama},
            "agent_defaults": {"model": MODEL}, "coordinator": {"model": MODEL},
            "privacy": {"external_lookups": False}, "server": {"allowed_hosts": ["127.0.0.1"]}})


class EveryRoleTests(_Wire):
    async def roles(self, base_url: str, **ollama) -> dict[str, str]:
        """role -> what it sent: the agents with the coordinator, surface prioritisation, the
        write-ups and the unsafe agent."""
        config = self.config(base_url, **ollama)
        orch, out = Orchestrator(config), {}

        async def analysis():
            await orch.analyze(exchange(), bypass_cache=True)

        async def prioritise():
            await surface_prioritizer.prioritize(
                [PrioritizeRequestItem(method="GET", url=exchange().url)], orch.ollama, MODEL)

        async def write_up():
            facts = dict.fromkeys(("vulnerability_class", "method", "endpoint_family", "object", "actor", "owner",
                                   "principals", "fields", "sensitive_fields", "parameter", "attack_status"), "")
            writeups._model_rephrase({**facts, "object": PAGE}, "impact", "remediation", config)

        async def unsafe():
            await LocalModel(orch.ollama, MODEL).complete("explore", json.dumps({"last": json.dumps(
                {"url": exchange().url, "headers": exchange().request_headers, "body": PAGE})}))

        for role in (analysis, prioritise, write_up, unsafe):
            self.service.seen.clear()
            await role()
            self.assertTrue(self.service.chats, role.__name__)
            out[role.__name__] = self.sent
        self.metrics = orch.ollama.metrics_snapshot()["client"]
        return out

    async def test_a_hosted_service_gets_none_and_what_the_agents_need(self):
        sent = await self.roles(HOSTED, allow_cloud_models=True)
        for role, text in sent.items():
            with self.subTest(role=role):
                self.assertEqual(leaks(text), [])
                self.assertIn("[REDACTED-RANDOM-1]", text)
                self.assertIn(ORDER, text)
        for value in KEPT:
            self.assertIn(value, sent["analysis"])
            self.assertIn(value, sent["unsafe"])
        kinds = self.metrics["cloud_redacted_by_kind"]
        self.assertGreater(kinds["RANDOM"], 0)
        self.assertEqual(sum(kinds.values()), self.metrics["cloud_redacted"])
        self.assertEqual(leaks(json.dumps(self.metrics)), [])

    async def test_control_with_the_switch_off_they_arrive(self):
        sent = await self.roles(HOSTED, allow_cloud_models=True, mask_unlabelled_secrets=False)
        self.assertGreaterEqual(len(leaks(sent["unsafe"])), 8)
        self.assertIn("path", leaks(sent["prioritise"]))
        self.assertGreaterEqual(len(leaks(sent["analysis"])), 6)
        self.assertNotIn("RANDOM", self.metrics["cloud_redacted_by_kind"])

    async def test_the_prompt_to_a_local_or_own_server_is_byte_for_byte_the_same(self):
        for base_url, access in ((LOCAL, {}), (OWN, {"own_hosts": ["models.lan"]})):
            bodies = []
            for on in (True, False):
                self.service.seen.clear()
                client = OllamaClient(base_url, **backend_options(
                    self.config(base_url, mask_unlabelled_secrets=on, **access).typed.ollama))
                await client.chat_json(MODEL, "system", PAGE)
                bodies.append(json.dumps(self.service.chats[0].body))
            with self.subTest(base_url=base_url):
                self.assertEqual(bodies[0], bodies[1])
                self.assertEqual(json.loads(bodies[0])["messages"][1]["content"], PAGE)

    async def test_a_coordinator_on_its_own_provider(self):
        for provider, variable in (("openai", "OPENAI_API_KEY"), ("anthropic", "ANTHROPIC_API_KEY")):
            for on in (True, False):
                self.service.seen.clear()
                client = OllamaClient(LOCAL, **backend_options(
                    self.config(LOCAL, mask_unlabelled_secrets=on).typed.ollama))
                with patch.dict(os.environ, {variable: "not-a-key-1"}):
                    remote = build_provider({"provider": provider}, ollama_client=client)
                try:
                    await remote.chat_json(MODEL, "system", PAGE)
                except RuntimeError:        # the stand-in answers in one service's form only
                    pass
                body = self.service.seen[0].body
                with self.subTest(provider=provider, on=on):
                    self.assertEqual(bool(leaks(body["messages"][-1]["content"])), not on)

    async def test_the_unsafe_agent_can_still_name_its_exchanges(self):
        log = TrafficLog()
        ref = log.add(stored_doc(method="GET", url=exchange().url, response_body=PAGE))
        client = OllamaClient(HOSTED, **backend_options(
            self.config(HOSTED, allow_cloud_models=True).typed.ollama))
        await LocalModel(client, MODEL).complete("explore", json.dumps({"ref": ref, "body": PAGE}))
        self.assertIn(ref, self.sent)
        self.assertEqual(leaks(self.sent), [])


class SettingTests(unittest.TestCase):
    def test_on_by_default_and_strict(self):
        self.assertIs(build_config({}).typed.ollama.mask_unlabelled_secrets, True)
        with self.assertRaises((ValueError, config_model.ConfigError)):
            build_config({"ollama": {"mask_unlabelled_secrets": "no"}})


if __name__ == "__main__":
    unittest.main()
