"""Cloud models in safe and unsafe mode: one switch, and credentials stripped.

`ollama.allow_cloud_models` gates a cloud model in both modes (off: refused with
model_egress's wording; on: the unsafe agent starts with one). Every prompt to a
cloud model or remote provider passes `cloud_redaction.redact_pair` on the send
path: each secret kind is replaced (positive), ordinary text is untouched
(negative control), one value keeps one placeholder across the pair, and a
local model's prompt goes out unchanged. The manifest's egress record names the
cloud model and that redaction is on.
"""
from __future__ import annotations

import asyncio
import unittest
from unittest.mock import AsyncMock, patch

import httpx

from harness import cloud_redaction, identity_headers, model_egress
from harness.ollama_client import OllamaClient, OllamaCloudModelRefusedError
from harness.run_context_sessions import SessionManager
from harness.unsafe_agent import precondition
from harness.unsafe_agent.loop import LocalModel
from harness.unsafe_agent.precondition import UnsafeAgentRefused

JWT = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
       "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")
CLOUD = "gpt-oss:120b-cloud"
LOCAL = "gpt-oss:20b"


def _redact(system: str, user: str = "", known=()):
    return cloud_redaction.redact_pair(system, user, known=list(known))


class SecretKindsTests(unittest.TestCase):
    def test_cookie_line_values_replaced_names_kept(self):
        out, _, counts = _redact("GET / HTTP/1.1\nCookie: sid=abc123secret; theme=dark\n")
        self.assertNotIn("abc123secret", out)
        self.assertNotIn("=dark", out)
        self.assertIn("Cookie: sid=[REDACTED-COOKIE-1]; theme=[REDACTED-COOKIE-2]", out)
        self.assertEqual(counts, {"COOKIE": 2})

    def test_set_cookie_value_replaced_attributes_kept(self):
        out, _, _ = _redact("Set-Cookie: session=s3cr3tvalue; Path=/; HttpOnly")
        self.assertEqual(out, "Set-Cookie: session=[REDACTED-COOKIE-1]; Path=/; HttpOnly")

    def test_credential_header_lines_and_json_keys(self):
        text = ("Authorization: Basic dXNlcjpwYXNzd29yZA==\nX-Api-Key: k-1234567890\n"
                '{"Authorization": "Bearer abcdefgh12345678", "X-Auth-Token": "tok-98765432"}')
        out, _, _ = _redact(text)
        for secret in ("dXNlcjpwYXNzd29yZA==", "k-1234567890", "abcdefgh12345678",
                       "tok-98765432"):
            self.assertNotIn(secret, out)
        self.assertIn('"Authorization": "Bearer [REDACTED-BEARER-1]"', out)

    def test_bearer_jwt_and_api_key_shapes_in_prose(self):
        text = (f"the page leaked bearer Zm9vYmFyYmF6cXV4MTIz and {JWT} plus "
                "sk-proj-AbCdEfGhIjKlMnOpQrStUv and AKIAABCDEFGHIJKLMNOP and "
                "ghp_abcdefghijklmnopqrstuvwxyz0123456789 and AIzaSyA1234567890abcdefghijklmnopqrstuv")
        out, _, counts = _redact(text)
        for secret in ("Zm9vYmFyYmF6cXV4MTIz", JWT, "sk-proj-AbCdEfGhIjKlMnOpQrStUv",
                       "AKIAABCDEFGHIJKLMNOP", "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
                       "AIzaSyA1234567890abcdefghijklmnopqrstuv"):
            self.assertNotIn(secret, out)
        self.assertEqual(counts["JWT"], 1)
        self.assertEqual(counts["APIKEY"], 4)

    def test_run_session_and_identity_secrets_known_wherever_they_appear(self):
        manager = SessionManager()
        manager.register("s1", "alice", headers={"X-Custom-Session": "opaque-alice-77Q"},
                         allowed_origins=["http://shop.test"])
        identity_headers.set_identity("shop.test", "bob", {"Cookie": "jar=opaque-bob-99Z"})
        self.addCleanup(identity_headers.clear, "shop.test")
        known = cloud_redaction.known_secrets()
        self.assertIn("opaque-alice-77Q", known)
        self.assertIn("opaque-bob-99Z", known)
        out, _, _ = cloud_redaction.redact_pair(
            "body echoed opaque-alice-77Q and ?t=opaque-bob-99Z", "")
        self.assertNotIn("opaque-alice-77Q", out)
        self.assertNotIn("opaque-bob-99Z", out)
        self.assertIn("[REDACTED-SESSION-", out)

    def test_ordinary_text_untouched(self):
        text = ("Our cookie policy explains tracking. Token count: 512 tokens used.\n"
                "Content-Type: application/json\nHost: shop.test\n"
                '{"status": 200, "prompt_tokens": 10, "name": "alice", "path": "/api/items?id=3"}\n'
                "GET https://shop.test/products?page=2 returned 3 items; eyJ alone is not a JWT. "
                "The key idea: bearer of bad news.")
        out, _, counts = _redact(text)
        self.assertEqual(out, text)
        self.assertEqual(counts, {})

    def test_short_known_values_are_not_replaced(self):
        out, _, _ = _redact("yes the answer is 1", known=["yes", "1"])
        self.assertEqual(out, "yes the answer is 1")


class PlaceholderTests(unittest.TestCase):
    def test_one_value_one_placeholder_across_the_pair(self):
        system, user, _ = _redact(f"seen {JWT}", f"again {JWT}; other eyJaaaaa.eyJbbbbb.ccc")
        self.assertIn("[REDACTED-JWT-1]", system)
        self.assertIn("again [REDACTED-JWT-1]", user)
        self.assertIn("[REDACTED-JWT-2]", user)

    def test_redaction_is_idempotent(self):
        once, _, _ = _redact("Cookie: sid=abc123secret")
        twice, _, counts = _redact(once)
        self.assertEqual(once, twice)
        self.assertEqual(counts, {})


def _client(allow: bool) -> tuple[OllamaClient, list]:
    client = OllamaClient("http://127.0.0.1:11434", transient_retries=0, allow_cloud_models=allow)
    seen: list = []

    async def fake_impl(model, system_prompt, user_prompt, temperature, measurement, **_kw):
        seen.append((model, system_prompt, user_prompt))
        measurement.update(prompt_tokens=1, completion_tokens=1)
        return {}, {"_inference_measurement": measurement}

    client._chat_impl = fake_impl  # type: ignore[method-assign]
    return client, seen


class SendPathTests(unittest.TestCase):
    PROMPT = "Cookie: sid=abc123secret\nAuthorization: Bearer abcdefgh12345678"

    def test_cloud_model_prompt_redacted_on_the_send_path(self):
        client, seen = _client(allow=True)
        asyncio.run(client.chat_json_metered(CLOUD, self.PROMPT, self.PROMPT))
        _, system, user = seen[0]
        self.assertNotIn("abc123secret", system + user)
        self.assertNotIn("abcdefgh12345678", system + user)
        metrics = client.metrics_snapshot()
        self.assertEqual(metrics["client"]["cloud_calls"], 1)
        self.assertEqual(metrics["client"]["cloud_redacted"], 2)
        self.assertTrue(metrics["backend"]["cloud_redaction"])

    def test_local_model_prompt_unchanged(self):
        client, seen = _client(allow=True)
        asyncio.run(client.chat_json_metered(LOCAL, self.PROMPT, self.PROMPT))
        self.assertEqual(seen[0], (LOCAL, self.PROMPT, self.PROMPT))
        self.assertEqual(client.metrics_snapshot()["client"]["cloud_calls"], 0)

    def test_remote_provider_prompt_redacted(self):
        from harness.openai_provider import OpenAiProvider
        provider = OpenAiProvider(api_key="sk-test", timeout=1.0)
        response = httpx.Response(
            200, json={"choices": [{"message": {"content": "{}"}}], "usage": {}},
            request=httpx.Request("POST", "https://api.openai.com/v1/chat/completions"))
        post = AsyncMock(return_value=response)
        with patch("httpx.AsyncClient.post", new=post):
            asyncio.run(provider.chat_json("gpt-x", "sys", f"token {JWT}"))
        sent = str(post.call_args)
        self.assertNotIn(JWT, sent)
        self.assertIn("[REDACTED-JWT-1]", sent)


def _settings(allow: bool):
    from harness import config_model
    return config_model.build_config({"ollama": {"allow_cloud_models": allow}})


class SwitchTests(unittest.TestCase):
    def test_switch_off_refuses_cloud_in_both_modes(self):
        reason = precondition.model_refusal(CLOUD, precondition.cloud_allowed(_settings(False)))
        self.assertIn("ollama.allow_cloud_models: true", reason)
        with self.assertRaises(UnsafeAgentRefused):
            LocalModel(OllamaClient("http://127.0.0.1:11434", allow_cloud_models=False), CLOUD)
        client, seen = _client(allow=False)
        with self.assertRaises(OllamaCloudModelRefusedError):
            asyncio.run(client.chat_json_metered(CLOUD, "s", "u"))
        self.assertEqual(seen, [])

    def test_switch_on_admits_cloud_model_for_the_unsafe_agent(self):
        self.assertEqual(precondition.model_refusal(
            CLOUD, precondition.cloud_allowed(_settings(True))), "")
        model = LocalModel(OllamaClient("http://127.0.0.1:11434", allow_cloud_models=True), CLOUD)
        self.assertEqual(model.name, CLOUD)

    def test_local_model_needs_no_switch(self):
        self.assertEqual(precondition.model_refusal(LOCAL, False), "")


class RecordTests(unittest.TestCase):
    def test_egress_state_names_cloud_model_and_redaction(self):
        state = model_egress.egress_state(_settings(True), {"unsafe_agent": CLOUD})
        self.assertEqual(state["cloud_models"], [CLOUD])
        self.assertTrue(state["cloud_redaction"])
        self.assertTrue(state["egress"])
        self.assertFalse(state["refused"])

    def test_manifest_records_model_egress(self):
        import tempfile
        from pathlib import Path
        from harness.run_manifest import RunManifest
        with tempfile.TemporaryDirectory() as tmp:
            manifest = RunManifest.start(
                run_id="r-cloud", target_identifier="shop.test", config={"ollama": {"allow_cloud_models": True}},
                output_dir=Path(tmp), model_versions={"agents": [CLOUD]})
            egress = manifest.data["model_egress"]
        self.assertEqual(egress["cloud_models"], [CLOUD])
        self.assertTrue(egress["cloud_redaction"])


if __name__ == "__main__":
    unittest.main()
