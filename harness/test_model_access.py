"""Where a model server is decides what may be sent to it (harness/model_access.py).

A loopback stand-in answers for every host (testing_fixtures/model_service.py). Controls:
the same prompt to a server on this machine, and to a listed own host, is sent unchanged.
"""
from __future__ import annotations

import asyncio
import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from harness import circuit_breaker, model_access, model_egress, rate_limiter
from harness.config_model import build_config
from harness.ollama_client import OllamaClient, OllamaCloudModelRefusedError, backend_options, staged
from harness.security import sanitize_for_inference
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.model_service import standing_in

setUpModule, tearDownModule = module_temp_store()

HOSTED = "https://openrouter.ai/api/v1"
MODEL = "vendor/model"      # no -cloud suffix: only the address says it is off this machine
COOKIE, BEARER, JWT = "c00kie-value-123456", "bearertoken1234567890", "eyJhbGciOi.eyJzdWIiOi.c2lnbmF0dXJl"
SECRETS = (COOKIE, BEARER, JWT)
PROMPT = (f"GET /account\nCookie: sid={COOKIE}\nAuthorization: Bearer {BEARER}\n\n"
          f'{{"token_seen": "{JWT}"}}')
# What every model is sent, one on this machine included: header lines masked by name
# (security.sanitize_for_inference), the token in the body still in clear.
LOCAL_PROMPT = sanitize_for_inference("s", PROMPT)[1]
assert JWT in LOCAL_PROMPT


def client(base_url, **kwargs) -> OllamaClient:
    kwargs.setdefault("api", "openai")
    return OllamaClient(base_url, transient_retries=0, rate_limit={"enabled": False}, **kwargs)


class _Base(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        for module in (circuit_breaker, rate_limiter):
            previous, module._registry = module._registry, None
            self.addCleanup(setattr, module, "_registry", previous)
        self.service = standing_in(self)


class DestinationTests(unittest.TestCase):
    def test_the_address_and_the_two_settings_decide(self):
        for url, settings, expected in (
                ("http://localhost:11434", {}, "this_machine"),
                ("http://[::1]:8080", {}, "this_machine"),
                ("http://192.168.1.5:11434", {}, "off_machine"),
                ("http://models.lan", {}, "off_machine"),
                (HOSTED, {}, "off_machine"),
                ("", {}, "off_machine"),
                ("http://192.168.1.5:11434", {"own_hosts": ["192.168.1.5"]}, "own_host"),
                ("http://MODELS.lan.:1", {"own_hosts": ["models.LAN"]}, "own_host"),
                ("http://[fd00::5]:1", {"own_hosts": ["fd00::5"]}, "own_host"),
                ("http://evil.models.lan", {"own_hosts": ["models.lan"]}, "off_machine"),
                ("http://localhost:11434", {"forwards_remote": True}, "off_machine"),
                ("http://models.lan", {"own_hosts": ["models.lan"], "forwards_remote": True},
                 "off_machine")):
            with self.subTest(url=url, settings=settings):
                self.assertEqual(model_access.access_for(url, settings).destination, expected)

    def test_bad_settings_are_refused(self):
        for settings in ({"own_hosts": ["http://models.lan"]}, {"own_hosts": ["models.lan:8080"]},
                         {"own_hosts": ["*.lan"]}, {"own_hosts": [""]}, {"own_hosts": "models.lan"},
                         {"own_hosts": ["a/b"]}, {"own_hosts": ["openrouter.ai"]},
                         {"forwards_remote": "false"}, {"unknown": 1}):
            with self.subTest(settings=settings), self.assertRaises(ValueError):
                model_access.access_for("http://localhost", settings)


class SendTests(_Base):
    async def test_off_machine_without_the_opt_in_sends_nothing(self):
        for url, access in ((HOSTED, {}), ("http://192.168.1.5:11434", {}),
                            ("http://localhost:8080", {"forwards_remote": True})):
            for api in ("ollama", "openai"):
                with self.subTest(url=url, api=api):
                    c = client(url, access=access, api=api)
                    with self.assertRaises(OllamaCloudModelRefusedError) as caught:
                        await c.chat_json(MODEL, "s", PROMPT)
                    self.assertIn("forwards_remote" if access else "ollama.own_hosts",
                                  str(caught.exception))
                    self.assertIs(caught.exception.inference_usage["attempted"], False)
                    self.assertEqual(await c.list_models(), [])
                    self.assertFalse((await c.health_check())["reachable"])
                    await c.discovered_context_window(MODEL)
                    await c.context_preflight([MODEL])
        self.assertEqual(self.service.seen, [])

    async def test_off_machine_prompts_are_masked_whatever_the_model_is_called(self):
        c = client(HOSTED, allow_cloud_models=True)
        await c.chat_json(MODEL, f"system {JWT}", PROMPT)
        sent = self.service.chats[0].text
        for secret in SECRETS:
            self.assertNotIn(secret, sent)
        self.assertEqual(sent.count("[REDACTED-JWT-1]"), 2)
        self.assertEqual(c.metrics_snapshot()["client"]["cloud_calls"], 1)

    async def test_a_relay_on_this_machine_gets_masked_prompts_too(self):
        c = client("http://127.0.0.1:8080", allow_cloud_models=True, access={"forwards_remote": True})
        await c.chat_json(MODEL, "s", PROMPT)
        for secret in SECRETS:
            self.assertNotIn(secret, self.service.chats[0].text)

    async def test_control_local_and_own_servers_get_the_prompt_unchanged(self):
        for url, access in (("http://127.0.0.1:8080", None),
                            ("http://models.lan:8080", {"own_hosts": ["models.lan"]})):
            with self.subTest(url=url):
                self.service.seen.clear()
                await client(url, access=access).chat_json(MODEL, "s", PROMPT)
                self.assertEqual(self.service.chats[0].body["messages"],
                                 [{"role": "system", "content": "s"},
                                  {"role": "user", "content": LOCAL_PROMPT}])

    async def test_an_off_machine_server_is_paced(self):
        waits = []
        with patch.object(rate_limiter, "model_call_gate", side_effect=lambda pacer, local:
                          waits.append(local) or rate_limiter.contextlib.nullcontext()):
            await client("http://127.0.0.1:1").chat_json(MODEL, "s", "u")
            await client("http://127.0.0.1:1", allow_cloud_models=True,
                         access={"forwards_remote": True}).chat_json(MODEL, "s", "u")
        self.assertEqual(waits, [True, False])

    async def test_a_local_ollama_request_is_the_one_it_always_was(self):
        c = OllamaClient("http://localhost:11434", **backend_options(build_config({}).typed.ollama))
        self.service.script = lambda seen: {"message": {"content": "{}"}, "done": True}
        await staged(c, "routing").chat_json("qwen3:8b", "sys", PROMPT)
        seen = self.service.chats[0]
        self.assertEqual((seen.origin, seen.path), ("http://localhost:11434", "/api/chat"))
        self.assertEqual(json.dumps(seen.body), json.dumps({
            "model": "qwen3:8b",
            "messages": [{"role": "system", "content": "sys"}, {"role": "user", "content": LOCAL_PROMPT}],
            "format": "json", "stream": False, "options": {"temperature": 0.1}, "think": False}))
        self.assertEqual(set(seen.headers), {"accept", "accept-encoding", "connection", "content-length",
                                             "content-type", "user-agent", "host"})


class EgressTests(unittest.TestCase):
    def _config(self, **ollama):
        return build_config({"ollama": {"base_url": HOSTED, **ollama}})

    def test_run_start_refuses_and_names_the_way_out(self):
        with self.assertRaises(OllamaCloudModelRefusedError) as caught:
            model_egress.refuse_cloud_models(self._config(), resolver=lambda h: [])
        self.assertIn("ollama.own_hosts", str(caught.exception))
        self.assertIn("agent_defaults.model", str(caught.exception))

    def test_egress_record_names_the_destination(self):
        for config, expected in (
                (self._config(allow_cloud_models=True), ("off_machine", True, False)),
                (self._config(), ("off_machine", False, True)),
                (self._config(base_url="http://models.lan", own_hosts=["models.lan"]),
                 ("own_host", False, False)),
                (build_config({}), ("this_machine", False, False))):
            state = model_egress.egress_state(config)
            self.assertEqual((state["destination"], state["egress"], state["refused"]), expected)
        self.assertTrue(state["cloud_redaction"])

    def test_the_unsafe_agent_is_refused_and_admitted_by_the_same_rule(self):
        from harness.unsafe_agent.loop import LocalModel
        from harness.unsafe_agent.precondition import UnsafeAgentRefused
        with self.assertRaises(UnsafeAgentRefused):
            LocalModel(client(HOSTED), MODEL)
        self.assertEqual(LocalModel(client(HOSTED, allow_cloud_models=True), MODEL).name, MODEL)


class HealthTests(_Base):
    def _details(self, **ollama) -> dict:
        from harness.testing_fixtures.server_app import auth_client, make_app
        app = make_app({"ollama": {"base_url": HOSTED, "api": "openai", **ollama}})
        return auth_client(app).get("/health/details").json()

    def test_health_details_follow_the_address(self):
        refused = self._details()
        self.assertEqual(self.service.seen, [])
        self.assertEqual((refused["status"], refused["model_egress"]["refused"]), ("degraded", True))
        self.assertIn("ollama.own_hosts", refused["ollama"]["error"])
        allowed = self._details(allow_cloud_models=True)
        self.assertEqual((allowed["status"], allowed["model_egress"]["destination"],
                          allowed["ollama"]["missing_models"]), ("ok", "off_machine", []))
        # Control: a local server's missing models are still reported.
        self.assertTrue(self._details(base_url="http://127.0.0.1:9")["ollama"]["missing_models"])


class UnsafeAgentSendTests(_Base):
    async def test_the_unsafe_agents_prompt_is_masked(self):
        from harness.unsafe_agent.loop import LocalModel
        await LocalModel(client(HOSTED, allow_cloud_models=True), MODEL).complete("s", PROMPT)
        for secret in SECRETS:
            self.assertNotIn(secret, self.service.chats[0].text)


class EveryRoleTests(_Base):
    """Seeded secrets in the exchange and a live session, against what the service received."""
    SESSION = "opaque-session-value-42"

    async def _roles(self, base_url, **ollama):
        from harness import cloud_redaction, surface_prioritizer
        from harness.models import HttpExchange, PrioritizeRequestItem
        from harness.orchestrator import Orchestrator
        from harness.unsafe_agent.loop import LocalModel
        session = SimpleNamespace(headers={"X-Auth-Token": self.SESSION})
        manager = _Manager([session])
        cloud_redaction.track(manager)
        orch = Orchestrator(build_config({
            "ollama": {"base_url": base_url, "api": "openai", "num_ctx": 32768, "transient_retries": 0,
                       "rate_limit": {"enabled": False}, **ollama},
            "agent_defaults": {"model": MODEL}, "coordinator": {"model": MODEL},
            "privacy": {"external_lookups": False}, "server": {"allowed_hosts": ["127.0.0.1"]}}))
        body = f"<p>state {JWT} seen {self.SESSION}</p>"
        await orch.analyze(HttpExchange(
            method="GET", url="http://127.0.0.1:9/items?id=1", request_body="",
            request_headers={"Cookie": f"sid={COOKIE}", "Authorization": f"Bearer {BEARER}"},
            response_status=200, response_headers={"Content-Type": "text/html"}, response_body=body),
            bypass_cache=True)
        await surface_prioritizer.prioritize(
            [PrioritizeRequestItem(method="GET", url=f"http://127.0.0.1/{JWT}")], orch.ollama, MODEL)
        await LocalModel(orch.ollama, MODEL).complete("unsafe agent", body)
        return "\n".join(s.text for s in self.service.chats)

    async def test_none_of_them_leaves_the_machine(self):
        sent = await self._roles(HOSTED, allow_cloud_models=True)
        self.assertGreaterEqual(len(self.service.chats), 4)
        for secret in (*SECRETS, self.SESSION):
            self.assertNotIn(secret, sent)

    async def test_control_a_local_server_gets_what_the_page_held(self):
        sent = await self._roles("http://127.0.0.1:8080")
        self.assertIn(self.SESSION, sent)
        self.assertIn(JWT, sent)


class _Manager:
    """A SessionManager's face to cloud_redaction."""

    def __init__(self, sessions):
        self._sessions = sessions

    def all(self):
        return self._sessions


class WriteupTests(_Base):
    def _ask(self, **ollama):
        from harness import writeups
        config = build_config({"ollama": {"base_url": HOSTED, "api": "openai", **ollama},
                               "writeups": {"model": MODEL}})
        facts = dict.fromkeys(("vulnerability_class", "method", "endpoint_family", "object", "actor",
                               "owner", "principals", "fields", "sensitive_fields", "parameter",
                               "attack_status"), JWT)
        return writeups._model_rephrase(facts, "i", "r", config)

    async def test_a_writeup_goes_off_the_machine_only_with_the_opt_in_and_masked(self):
        self.assertIsNone(await asyncio.to_thread(self._ask))
        self.assertEqual(self.service.seen, [])
        await asyncio.to_thread(self._ask, allow_cloud_models=True)
        self.assertEqual(len(self.service.chats), 1)
        self.assertNotIn(JWT, self.service.chats[0].text)


if __name__ == "__main__":
    unittest.main()
