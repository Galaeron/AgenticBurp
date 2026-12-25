"""A model address is requested, logged and shown without a `user:password@` written in it
(model_access.shown_url); the login still reaches the server, as a header."""
from __future__ import annotations

import base64
import io
import json
import logging
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from harness import circuit_breaker, model_egress
from harness.anthropic_provider import AnthropicProvider
from harness.config_model import build_config
from harness.model_access import UNREADABLE, basic_login, model_endpoint_refusal, shown_url
from harness.ollama_client import ModelEndpointRefusedError, OllamaClient, OllamaError
from harness.openai_provider import OpenAiProvider
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.model_service import standing_in

setUpModule, tearDownModule = module_temp_store()

PASSWORD = "Address-Pass-91c4"
WITH_LOGIN = f"http://operator:{PASSWORD}@127.0.0.1:11434"
BARE = "http://127.0.0.1:11434"
BASIC = "Basic " + base64.b64encode(f"operator:{PASSWORD}".encode()).decode()


class HelperTests(unittest.TestCase):
    def test_shown_url(self):
        for url, expected in (
                (WITH_LOGIN + "/v1?a=b@c", BARE + "/v1?a=b@c"), (f"operator:{PASSWORD}@host:1", "host:1"),
                (f"https://{PASSWORD}@[::1]:8443/x", "https://[::1]:8443/x"),
                (f"http://operator:{PASSWORD}/x@host:1/", UNREADABLE),
                # Controls: nothing to take out, nothing changed.
                (BARE + "/", BARE + "/"), ("http://h/a@b", "http://h/a@b"), ("", ""), (None, "")):
            with self.subTest(url=url):
                self.assertEqual(shown_url(url), expected)

    def test_basic_login(self):
        self.assertEqual(basic_login(WITH_LOGIN), BASIC)
        self.assertEqual(basic_login("http://a%40b:c%3Ad@h"),
                         "Basic " + base64.b64encode(b"a@b:c:d").decode())
        self.assertEqual(basic_login(BARE), "")


class ClientTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        previous, circuit_breaker._registry = circuit_breaker._registry, None
        self.addCleanup(setattr, circuit_breaker, "_registry", previous)
        self.service = standing_in(self)
        self.log = io.StringIO()
        handler, root = logging.StreamHandler(self.log), logging.getLogger()
        level, httpx_level = root.level, logging.getLogger("httpx").level
        root.addHandler(handler)
        root.setLevel(logging.DEBUG)
        logging.getLogger("httpx").setLevel(logging.INFO)
        self.addCleanup(logging.getLogger("httpx").setLevel, httpx_level)
        self.addCleanup(root.setLevel, level)
        self.addCleanup(root.removeHandler, handler)

    def hidden(self, *texts):
        for text in (self.log.getvalue(), *texts):
            self.assertNotIn(PASSWORD, text)
            self.assertNotIn(BASIC.split()[1], text)

    async def test_the_server_gets_the_login_and_no_log_or_error_does(self):
        self.service.script = lambda seen: (500, {}) if seen.method == "GET" else (
            {"message": {"content": "{}"}, "done": True})
        client = OllamaClient(WITH_LOGIN, transient_retries=0)
        await client.chat_json("m", "s", "u")
        await client.list_models()
        health = await client.health_check()
        await client._probe_context_windows()
        self.assertEqual({s.headers["authorization"] for s in self.service.seen}, {BASIC})
        self.assertIn(BARE, self.log.getvalue())        # the log does name the address
        self.assertIn("500", health["error"])
        self.hidden(json.dumps(health), repr(client.access), client.base_url)

    async def test_control_an_address_without_a_login_sends_none(self):
        self.service.script = lambda seen: {"message": {"content": "{}"}, "done": True}
        await OllamaClient(BARE).chat_json("m", "s", "u")
        self.assertNotIn("authorization", self.service.seen[0].headers)

    async def test_the_remote_providers(self):
        for kind in (OpenAiProvider, AnthropicProvider):
            self.service.seen.clear()
            self.service.script = lambda seen: (503, {})
            with self.assertRaises(RuntimeError) as caught:
                await kind(api_key="k", base_url=WITH_LOGIN).chat_json("m", "s", "u")
            self.assertEqual(self.service.seen[0].headers["authorization"], BASIC)
            self.hidden(str(caught.exception))
        self.service.seen.clear()       # control: without a login, the provider's own key
        with self.assertRaises(RuntimeError):
            await OpenAiProvider(api_key="k", base_url=BARE).chat_json("m", "s", "u")
        self.assertEqual(self.service.seen[0].headers["authorization"], "Bearer k")

    async def test_refusals(self):
        metadata = f"http://operator:{PASSWORD}@169.254.169.254/"
        self.assertIn("http://169.254.169.254/", model_endpoint_refusal(metadata))
        with self.assertRaises(ModelEndpointRefusedError) as caught:
            model_egress.refuse_cloud_models(build_config({"ollama": {"base_url": metadata}}))
        self.hidden(str(caught.exception), json.dumps(caught.exception.slots))
        with self.assertRaises(OllamaError) as caught:
            await OllamaClient(metadata).chat_json("m", "s", "u")
        self.hidden(str(caught.exception))
        with patch.dict(os.environ, {"P02_ADDRESS_KEY": "k"}), self.assertRaises(ValueError) as both:
            OllamaClient(WITH_LOGIN, access={"api_key_env": "P02_ADDRESS_KEY"})
        self.hidden(str(both.exception))

    def test_health_details_and_the_manifest(self):
        from harness.run_manifest import RunManifest
        from harness.testing_fixtures.server_app import auth_client, make_app
        settings = {"ollama": {"base_url": WITH_LOGIN},
                    "coordinator": {"base_url": f"https://operator:{PASSWORD}@models.example/v1"}}
        details = auth_client(make_app(settings)).get("/health/details").json()
        self.assertEqual(details["ollama"]["base_url"], BARE)
        with tempfile.TemporaryDirectory() as tmp:
            RunManifest.start(run_id="r", target_identifier="t", config=build_config(settings).data,
                              output_dir=tmp)
            saved = (Path(tmp) / "r.json").read_text(encoding="utf-8")
        self.assertIn(BARE, saved)
        self.hidden(json.dumps(details), saved)


if __name__ == "__main__":
    unittest.main()
