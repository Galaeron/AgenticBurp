"""The login of a hosted model service: where the key goes, and that it goes nowhere else.

The stand-in (testing_fixtures/model_service.py) answers for every host, so a request that
followed a redirect or reached a second origin would be recorded with its headers.
"""
from __future__ import annotations

import io
import json
import logging
import os
import pickle
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from harness import circuit_breaker, llm_recorder, model_key_env, rate_limiter, tool_runner_tags
from harness.config_model import build_config
from harness.ollama_client import (ModelServiceRefusedError, OllamaClient, OllamaError,
                                   OllamaModelNotFoundError, backend_options)
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.model_service import completion, standing_in

setUpModule, tearDownModule = module_temp_store()

HOSTED = "https://openrouter.ai/api/v1"
ENV = "P02_TEST_MODEL_KEY"
KEY = "test-key-7f3a9c51e2b84d06"
MODEL = "vendor/model"


def hosted(**ollama) -> dict:
    return {"base_url": HOSTED, "api": "openai", "api_key_env": ENV, "allow_cloud_models": True,
            "num_ctx": 32768, "transient_retries": 2,
            "rate_limit": {"enabled": False}, **ollama}


def client(**ollama) -> OllamaClient:
    settings = build_config({"ollama": hosted(**ollama)}).typed.ollama
    return OllamaClient(settings.base_url, num_ctx=settings.num_ctx,
                        transient_retries=settings.transient_retries, **backend_options(settings))


class _Base(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        for module in (circuit_breaker, rate_limiter):
            previous, module._registry = module._registry, None
            self.addCleanup(setattr, module, "_registry", previous)
        env = patch.dict(os.environ, {ENV: KEY})
        env.start()
        self.addCleanup(env.stop)
        self.service = standing_in(self)


class WhereTheKeyGoesTests(_Base):
    async def test_chat_list_and_health_carry_it_to_the_right_addresses(self):
        for base_url in (HOSTED, "https://openrouter.ai/api", HOSTED + "/"):
            with self.subTest(base_url=base_url):
                self.service.seen.clear()
                c = client(base_url=base_url)
                await c.chat_json(MODEL, "s", "u")
                self.assertEqual(await c.list_models(), ["vendor/model"])
                self.assertTrue((await c.health_check())["reachable"])
                self.assertEqual([s.path for s in self.service.seen],
                                 ["/api/v1/chat/completions", "/api/v1/models", "/api/v1/models"])
                self.assertEqual({s.headers.get("authorization") for s in self.service.seen},
                                 {f"Bearer {KEY}"})
                self.assertEqual(self.service.origins, {"https://openrouter.ai"})

    async def test_a_redirect_is_not_followed(self):
        for target in ("https://other.example/x", "http://openrouter.ai/x", "/elsewhere"):
            with self.subTest(target=target):
                self.service.seen.clear()
                self.service.script = lambda seen, t=target: (307, {}, {"Location": t})
                c = client()
                with self.assertRaises(OllamaError):
                    await c.chat_json(MODEL, "s", "u")
                self.assertEqual(await c.list_models(), [])
                self.assertFalse((await c.health_check())["reachable"])
                self.assertEqual(len(self.service.seen), 3)
                self.assertEqual(self.service.origins, {"https://openrouter.ai"})

    def test_the_header_is_bound_to_the_origin(self):
        access = client().access
        self.assertEqual(access.headers_for(HOSTED + "/models"), {"Authorization": f"Bearer {KEY}"})
        for other in ("http://openrouter.ai/api/v1", "https://openrouter.ai:8443/api/v1",
                      "https://openrouter.ai.evil.example/", "https://other.example/", ""):
            self.assertEqual(access.headers_for(other), {}, other)

    async def test_control_no_setting_sends_no_login(self):
        c = client(api_key_env=None)
        await c.chat_json(MODEL, "s", "u")
        self.assertNotIn("authorization", self.service.seen[0].headers)

    async def test_a_local_server_may_take_it_over_plain_http(self):
        await client(base_url="http://127.0.0.1:8080").chat_json(MODEL, "s", "u")
        self.assertEqual(self.service.seen[0].headers["authorization"], f"Bearer {KEY}")


class SettingsTests(_Base):
    def refused(self, **ollama) -> str:
        with self.assertRaises(ValueError) as caught:
            client(**ollama)
        self.assertEqual(self.service.seen, [])
        self.assertNotIn(KEY, str(caught.exception))
        return str(caught.exception)

    def test_plain_http_off_this_machine(self):
        self.assertIn("https://", self.refused(base_url="http://openrouter.ai/api/v1"))
        self.assertIn("https://", self.refused(base_url="http://models.lan", own_hosts=["models.lan"]))

    def test_a_missing_variable_is_named(self):
        for value in (None, "", "  "):
            with self.subTest(value=value), patch.dict(os.environ):
                os.environ.pop(ENV)
                if value is not None:
                    os.environ[ENV] = value
                self.assertIn(f"${ENV}, which is not set", self.refused())

    def test_the_key_itself_in_the_setting_is_not_repeated(self):
        self.assertIn("NAME", self.refused(api_key_env=KEY))

    def test_a_key_no_header_can_carry_is_not_repeated(self):
        with patch.dict(os.environ, {ENV: KEY + "\nX: 1"}):
            self.assertIn(ENV, self.refused())

    def test_the_server_does_not_start_without_the_variable(self):
        from harness.testing_fixtures.server_app import make_app
        with patch.dict(os.environ):
            os.environ.pop(ENV)
            with self.assertRaises(ValueError) as caught:
                make_app({"ollama": hosted()})
        self.assertIn(ENV, str(caught.exception))


class NowhereElseTests(_Base):
    def test_the_key_object_has_no_readable_form(self):
        access = client().access
        self.assertNotIn(KEY, f"{access!r} {access} {access.key!r} {access.key}")
        with self.assertRaises(TypeError):
            pickle.dumps(access.key)

    def test_tool_processes_do_not_inherit_the_variable(self):
        client()
        self.assertIn(ENV, model_key_env.key_variables())
        self.assertNotIn(ENV, tool_runner_tags.child_env())
        self.assertNotIn(ENV, tool_runner_tags.child_env(os.environ.copy()))
        self.assertIn("PATH", tool_runner_tags.child_env())     # control

    async def test_no_log_record_or_manifest_holds_it(self):
        from harness.run_manifest import RunManifest
        captured = io.StringIO()
        handler = logging.StreamHandler(captured)
        root = logging.getLogger()
        level = root.level
        root.addHandler(handler)
        root.setLevel(logging.DEBUG)
        self.addCleanup(root.setLevel, level)
        self.addCleanup(root.removeHandler, handler)
        with tempfile.TemporaryDirectory() as tmp:
            record = {"enabled": True, "directory": tmp + "/rec", "bodies": True,
                      "max_call_bytes": 262144, "max_run_bytes": 67108864}
            c = client(record=record, transient_retries=0)
            errors = []
            # The service repeats the key wherever it can.
            for answer in (completion(json.dumps({"echo": KEY})), (401, {"error": {"message": KEY}}),
                           (500, {"error": {"message": f"Bearer {KEY}"}}),
                           (404, {"error": {"message": KEY}}), (302, {}, {"Location": "https://x/"})):
                self.service.script = lambda seen, a=answer: a
                try:
                    await c.chat_json(MODEL, "s", "u")
                except OllamaError as e:
                    errors.append(f"{e!r} {e} {e.__cause__!r}")
            errors.append(json.dumps(await c.health_check()))
            self.assertTrue(c.recorder.flush())
            loaded = build_config({"ollama": hosted(record=record)})
            RunManifest.start(run_id="r", target_identifier="t", config=loaded.data,
                              output_dir=Path(tmp) / "out")
            files = [p for p in Path(tmp).rglob("*") if p.is_file()]
            self.assertGreaterEqual(len(files), 2)
            written = "\n".join(p.read_text(encoding="utf-8") for p in files)
            for handle in c.recorder._files.values():
                handle.close()      # Windows does not delete an open file
            c.recorder._files.clear()
            for name, text in (("files", written), ("log", captured.getvalue()),
                               ("errors", "\n".join(errors)), ("metrics", json.dumps(c.metrics_snapshot())),
                               ("settings", json.dumps(loaded.data, default=str))):
                with self.subTest(name):
                    self.assertTrue(text)
                    self.assertNotIn(KEY, text)
        for recorder in list(llm_recorder._RECORDERS.values()):
            recorder.flush()


class PrivateRoutingTests(_Base):
    async def test_the_fields_go_to_openrouter_only_and_can_be_turned_off(self):
        wanted = {"data_collection": "deny", "zdr": True}
        for ollama, expected in (({}, wanted), ({"private_routing": False}, None),
                                 ({"base_url": "https://models.example/v1"}, None),
                                 ({"base_url": "http://127.0.0.1:8080"}, None)):
            with self.subTest(ollama=ollama):
                self.service.seen.clear()
                await client(**ollama).chat_json(MODEL, "s", "u")
                self.assertEqual(self.service.seen[0].body.get("provider"), expected)

    async def test_no_such_provider_is_said_as_that_and_not_retried(self):
        self.service.script = lambda seen: (404, {"error": {"code": 404, "message":
            "No endpoints found matching your data policy (Zero data retention)"}})
        with self.assertRaises(ModelServiceRefusedError) as caught:
            await client().chat_json(MODEL, "s", "u")
        self.assertIn("no private provider", str(caught.exception))
        self.assertIn("ollama.private_routing", str(caught.exception))
        self.assertEqual(len(self.service.chats), 1)
        self.assertEqual({s.body["model"] for s in self.service.chats}, {MODEL})

    async def test_control_an_unknown_model_is_not_called_that(self):
        self.service.script = lambda seen: (404, {"error": {"message": "No endpoints found for x"}})
        with self.assertRaises(OllamaModelNotFoundError):
            await client().chat_json(MODEL, "s", "u")


class ServiceAnswerTests(_Base):
    async def test_401_and_402_are_named_and_not_retried(self):
        for status, words in ((401, "key refused"), (402, "out of credit")):
            for inside_200 in (False, True):
                with self.subTest(status=status, inside_200=inside_200):
                    self.service.seen.clear()
                    body = {"error": {"code": status, "message": "no"}}
                    self.service.script = lambda seen, s=status, b=body, i=inside_200: (
                        200 if i else s, b)
                    with self.assertRaises(ModelServiceRefusedError) as caught:
                        await client().chat_json(MODEL, "s", "u")
                    self.assertIn(words, str(caught.exception))
                    self.assertEqual(len(self.service.chats), 1)

    async def test_response_format_is_dropped_once_and_remembered(self):
        def script(seen):
            if "response_format" in seen.body:
                return 400, {"error": {"message": "response_format json_object is not supported"}}
            return completion('```json\n{"a": 1}\n```')
        self.service.script = script
        c = client()
        self.assertEqual(await c.chat_json(MODEL, "s", "u"), {"a": 1})
        self.assertEqual(await c.chat_json(MODEL, "s", "u"), {"a": 1})
        self.assertEqual(["response_format" in s.body for s in self.service.chats],
                         [True, False, False])
        await c.chat_json("vendor/other", "s", "u")     # another model is asked with it first
        self.assertIn("response_format", self.service.chats[3].body)

    async def test_control_another_400_is_not_asked_again(self):
        self.service.script = lambda seen: (400, {"error": {"message": "bad temperature"}})
        with self.assertRaises(OllamaError):
            await client().chat_json(MODEL, "s", "u")
        self.assertEqual(len(self.service.chats), 1)

    async def test_reasoning_text_is_dropped(self):
        self.service.script = lambda seen: completion(
            '{"a": 1}', message={"reasoning": "SECRET TRACE", "reasoning_details": [{"text": "SECRET TRACE"}]})
        parsed, raw = await client()._chat(MODEL, "s", "u")
        self.assertEqual(parsed, {"a": 1})
        self.assertNotIn("SECRET TRACE", json.dumps(raw, default=str))


class CoordinatorProviderTests(_Base):
    def provider(self, **ollama):
        from harness.llm_provider import build_provider
        return build_provider({"provider": "openai", "base_url": ollama.pop("at", HOSTED)},
                              ollama_client=client(**ollama))

    def setUp(self):
        super().setUp()
        env = patch.dict(os.environ, {"OPENAI_API_KEY": "coordinator-key-1"})
        env.start()
        self.addCleanup(env.stop)

    async def test_its_own_key_routing_and_masking(self):
        jwt = "eyJhbGciOi.eyJzdWIiOi.c2lnbmF0dXJl"
        await self.provider().chat_json(MODEL, "s", f"seen {jwt}")
        seen = self.service.seen[0]
        self.assertEqual(seen.headers["authorization"], "Bearer coordinator-key-1")
        self.assertEqual(seen.body["provider"], {"data_collection": "deny", "zdr": True})
        self.assertNotIn(jwt, seen.text)
        self.assertNotIn("provider", (await self._sent(private_routing=False)).body)

    async def _sent(self, **ollama):
        self.service.seen.clear()
        await self.provider(**ollama).chat_json(MODEL, "s", "u")
        return self.service.seen[0]

    async def test_its_key_is_not_sent_over_plain_http(self):
        from harness.llm_provider import ProviderConfigError
        with self.assertRaises(ProviderConfigError):
            self.provider(at="http://models.example/v1")
        self.provider(at="http://127.0.0.1:8000/v1")    # control

    async def test_401_and_402_are_named(self):
        for status, words in ((401, "key refused"), (402, "out of credit")):
            for answer in ((status, {}), (200, {"error": {"code": status, "message": "no"}})):
                self.service.script = lambda seen, a=answer: a
                with self.assertRaises(RuntimeError) as caught:
                    await self.provider().chat_json(MODEL, "s", "u")
                self.assertIn(words, str(caught.exception))


if __name__ == "__main__":
    unittest.main()
