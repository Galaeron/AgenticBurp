"""ollama.record (harness/llm_recorder.py): opt-in recording of model calls.

Caller-level: calls go through the real OllamaClient (fake /api/chat over
httpx.MockTransport) and the real llm_provider.build_provider for a remote role
(fake HTTP post). Every test has a negative control: recording off writes
nothing; a planted secret is shown to reach the file when the redaction is
disabled; an uncapped record is not marked; a working directory writes.
"""
import asyncio
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import yaml

from harness import llm_provider, llm_recorder, security
from harness.models import HttpExchange
from harness.ollama_client import (OllamaClient, OllamaInvalidJSONError, backend_options,
                                   staged)
from harness.run_context import RunContext
from harness.test_ollama_context_window import FakeOllama, _FreshBreaker, _install

_HARNESS = Path(__file__).resolve().parent
_PLANTED = ("PLANTEDcookie7f3a", "PLANTEDbearer91c2", "PLANTEDpass55e0", "PLANTEDqtok08aa",
            "PLANTEDapikey4d1b")


def _default_ollama() -> dict:
    with open(_HARNESS / "config.yaml") as f:
        return (yaml.safe_load(f) or {})["ollama"]


class _RecorderCase(_FreshBreaker, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.tmp = Path(tempfile.mkdtemp(prefix="llmrec-"))
        self.dir = self.tmp / "rec"
        self.addCleanup(llm_recorder._RECORDERS.clear)
        llm_recorder._RECORDERS.clear()

    def client(self, fake=None, **record):
        fake = fake or FakeOllama(prompt_eval_count=120, eval_count=30,
                                  content=json.dumps({"verdict": "none", "note": "reply-text"}))
        _install(self, fake)
        ollama = {**_default_ollama(), "base_url": "http://fake-ollama.localhost:11434"}
        if record is not None:
            ollama["record"] = {**ollama["record"], "directory": str(self.dir), **record}
        return OllamaClient(base_url=ollama["base_url"], transient_retries=0,
                            **backend_options(ollama)), fake

    def call(self, client, user="analyse this exchange", system="you are a reviewer",
             run_id="job-abc123", stage="routing"):
        async def go():
            async with RunContext.create(run_id=run_id, allowed_hosts=["example.test"]) as run:
                return await staged(client, stage, run=run).chat_json_metered(
                    "qwen3:8b", system, user)
        return asyncio.run(go())

    def records(self, run_id="job-abc123"):
        for recorder in list(llm_recorder._RECORDERS.values()):
            self.assertTrue(recorder.flush(5.0))
        path = self.dir / f"{run_id}.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


class RecordingOnOffTests(_RecorderCase):
    def test_one_call_one_record_with_every_field(self):
        client, fake = self.client(enabled=True)
        result = self.call(client)
        self.assertEqual(result.data["verdict"], "none")
        rows = self.records()
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual((row["type"], row["run_id"], row["stage"], row["provider"], row["api"],
                          row["model"]), ("model_call", "job-abc123", "routing", "local",
                                          "ollama", "qwen3:8b"))
        # The messages exactly as the fake server received them.
        self.assertEqual(row["messages"], fake.chat_bodies[0]["messages"])
        self.assertIn("reply-text", row["reply"])
        self.assertEqual((row["prompt_tokens"], row["completion_tokens"]), (120, 30))
        self.assertEqual((row["outcome"], row["error_class"], row["truncated"]), ("ok", None, False))
        self.assertIsInstance(row["latency_ms"], float)
        self.assertIn("context_truncated", row)
        self.assertEqual(row["done_reason"], "stop")
        if os.name == "posix":
            self.assertEqual((self.dir / "job-abc123.jsonl").stat().st_mode & 0o777, 0o600)

    def test_default_config_records_nothing(self):
        # NEGATIVE CONTROL: the shipped config (enabled: false) builds no recorder,
        # and a call writes no file.
        self.assertIsNone(llm_recorder.from_config(_default_ollama()["record"]))
        client, _ = self.client()
        self.assertIsNone(client.recorder)
        self.call(client)
        self.assertFalse(self.dir.exists())
        # No `record` key at all (an older config.local.yaml): also off.
        self.assertIsNone(OllamaClient(base_url="http://x").recorder)

    def test_a_failed_call_is_recorded_with_its_error_class_and_reply(self):
        fake = FakeOllama(prompt_eval_count=50, eval_count=5, content="not json at all")
        client, _ = self.client(fake, enabled=True)
        with self.assertRaises(OllamaInvalidJSONError):
            self.call(client)
        row, = self.records()
        self.assertEqual((row["outcome"], row["error_class"]), ("error", "OllamaInvalidJSONError"))
        self.assertEqual(row["reply"], "not json at all")

    def test_a_call_outside_a_run_goes_to_the_process_file(self):
        client, _ = self.client(enabled=True)
        asyncio.run(client.chat_json("qwen3:8b", "s", "u"))
        for recorder in llm_recorder._RECORDERS.values():
            recorder.flush()
        names = [p.name for p in self.dir.iterdir()]
        self.assertEqual(names, [f"{llm_recorder._PROCESS_RUN_ID}.jsonl"])

    def test_bodies_false_keeps_sizes_not_texts(self):
        client, _ = self.client(enabled=True, bodies=False)
        self.call(client, user="x" * 500)
        row, = self.records()
        self.assertEqual([m["content"] for m in row["messages"]], ["", ""])
        self.assertEqual(row["reply"], "")
        self.assertGreaterEqual(row["message_bytes"][1], 500)


class SettingsTests(unittest.TestCase):
    def test_strict_parsing(self):
        for bad in ({"enabled": "true"}, {"enabled": True, "bogus": 1},
                    {"enabled": True, "max_call_bytes": 10},
                    {"enabled": True, "max_call_bytes": 8192, "max_run_bytes": 4096},
                    {"enabled": True, "directory": ""}, ["enabled"]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                llm_recorder.parse_record_settings(bad)
        self.assertIsNone(llm_recorder.parse_record_settings({"enabled": False, "bodies": True}))
        self.assertEqual(llm_recorder.parse_record_settings({"enabled": True})["max_call_bytes"],
                         262144)

    def test_default_directory_is_git_ignored(self):
        default = llm_recorder.DEFAULTS["directory"]
        self.assertEqual(_default_ollama()["record"]["directory"], default)
        ignore = (_HARNESS.parent / ".gitignore").read_text(encoding="utf-8").splitlines()
        self.assertIn(default.rstrip("/") + "/", ignore)
        self.assertEqual(llm_recorder.resolve_directory(default), _HARNESS / "llm-recordings")


class PlantedSecretTests(_RecorderCase):
    def _prompt(self):
        exchange = HttpExchange(
            url=f"https://example.test/api/items?token={_PLANTED[3]}&q=shoes", method="POST",
            request_headers={"Cookie": f"sid={_PLANTED[0]}",
                             "Authorization": f"Bearer {_PLANTED[1]}",
                             "X-Api-Key": _PLANTED[4], "Accept": "application/json"},
            request_body=json.dumps({"username": "alice", "password": _PLANTED[2]}),
            response_status=200, response_body='{"items": ["visible-marker"]}')
        clean = security.sanitized_exchange(exchange)
        # The prompt as an agent builds it from the sanitised view, plus the raw
        # header lines a careless caller might paste in: the boundary catches those.
        return (f"URL: {clean.url}\nHeaders: {json.dumps(clean.request_headers)}\n"
                f"Body: {clean.request_body}\nResponse: {clean.response_body}\n"
                f"Cookie: sid={_PLANTED[0]}\nAuthorization: Bearer {_PLANTED[1]}\n"
                f"X-Api-Key: {_PLANTED[4]}\npassword={_PLANTED[2]}\n"
                f"see https://example.test/x?token={_PLANTED[3]}")

    def _file_text(self):
        self.records()
        return "".join(p.read_text(encoding="utf-8") for p in self.dir.iterdir())

    def test_planted_secrets_never_reach_the_record(self):
        fake = FakeOllama(prompt_eval_count=10, eval_count=5, content=json.dumps(
            {"echo": f"Cookie: sid={_PLANTED[0]}", "password": _PLANTED[2]}))
        client, _ = self.client(fake, enabled=True)
        self.call(client, user=self._prompt())
        text = self._file_text()
        self.assertIn("visible-marker", text)       # the record is not empty
        self.assertIn("shoes", text)
        for secret in _PLANTED:
            self.assertNotIn(secret, text)

    def test_negative_control_the_test_sees_a_leak_without_redaction(self):
        # With the sanitiser disabled (boundary and recorder both), the planted
        # values do reach the file: the assertion above can fail.
        fake = FakeOllama(prompt_eval_count=10, eval_count=5, content=json.dumps({"ok": 1}))
        client, _ = self.client(fake, enabled=True)
        with patch.object(security, "sanitize_text", side_effect=lambda t, **kw: t), \
             patch.object(security, "sanitize_data", side_effect=lambda v, **kw: v):
            self.call(client, user=f"Cookie: sid={_PLANTED[0]}")
            text = self._file_text()
        self.assertIn(_PLANTED[0], text)

    def test_the_recorder_redacts_even_when_the_boundary_was_bypassed(self):
        recorder = llm_recorder.Recorder(directory=self.dir)
        with llm_recorder.call_slot(recorder, provider="openai", model="m",
                                    known_values=(_PLANTED[4],)):
            llm_recorder.note(messages=[{"role": "user", "content":
                                         f"Authorization: Bearer {_PLANTED[1]}\n"
                                         f'{{"password": "{_PLANTED[2]}"}}'}],
                              reply=f"the key is {_PLANTED[4]}")
        recorder.flush()
        text = self._file_text()
        self.assertIn("the key is", text)
        for secret in (_PLANTED[1], _PLANTED[2], _PLANTED[4]):
            self.assertNotIn(secret, text)


class RemoteProviderTests(_RecorderCase):
    def _response(self, body):
        response = MagicMock()
        response.json.return_value = body
        response.raise_for_status.return_value = None
        return response

    def _client_with(self, enabled):
        return OllamaClient(base_url="http://x", record={"enabled": enabled,
                                                         "directory": str(self.dir)})

    def test_a_remote_role_is_recorded_and_its_api_key_never_is(self):
        key = _PLANTED[4]
        body = {"choices": [{"message": {"content": json.dumps({"route": ["xss"]})}}],
                "usage": {"prompt_tokens": 11, "completion_tokens": 4}}
        with patch.dict(os.environ, {"OPENAI_API_KEY": key}):
            provider = llm_provider.build_provider({"provider": "openai"},
                                                   ollama_client=self._client_with(True))
        self.assertIsInstance(provider, llm_recorder.RecordingProvider)
        post = AsyncMock(return_value=self._response(body))

        async def go():
            async with RunContext.create(run_id="job-remote", allowed_hosts=["example.test"]) as run:
                return await staged(provider, "routing", run=run).chat_json_metered(
                    "gpt-x", "sys", "user prompt")
        with patch("httpx.AsyncClient.post", new=post):
            result = asyncio.run(go())
        self.assertEqual(result.data, {"route": ["xss"]})
        self.assertIn(key, str(post.call_args))            # the key was really sent
        row, = self.records("job-remote")
        self.assertEqual((row["provider"], row["stage"], row["model"], row["prompt_tokens"]),
                         ("openai", "routing", "gpt-x", 11))
        self.assertEqual([m["content"] for m in row["messages"]], ["sys", "user prompt"])
        self.assertIn("xss", row["reply"])
        self.assertNotIn(key, (self.dir / "job-remote.jsonl").read_text(encoding="utf-8"))

    def test_anthropic_role_is_recorded(self):
        body = {"content": [{"type": "text", "text": '{"ok": true}'}],
                "usage": {"input_tokens": 7, "output_tokens": 2}}
        with patch.dict(os.environ, {"ANTHROPIC_API_KEY": "k-anthropic-planted"}):
            provider = llm_provider.build_provider({"provider": "anthropic"},
                                                   ollama_client=self._client_with(True))

        async def go():
            async with RunContext.create(run_id="job-anth", allowed_hosts=["example.test"]) as run:
                return await staged(provider, "agent", run=run).chat_json("claude-x", "sys", "usr")
        with patch("httpx.AsyncClient.post", new=AsyncMock(return_value=self._response(body))):
            asyncio.run(go())
        row, = self.records("job-anth")
        self.assertEqual(([m["role"] for m in row["messages"]], row["completion_tokens"]),
                         (["system", "user"], 2))

    def test_negative_control_recording_off_leaves_the_provider_bare(self):
        from harness.openai_provider import OpenAiProvider
        with patch.dict(os.environ, {"OPENAI_API_KEY": "k"}):
            provider = llm_provider.build_provider({"provider": "openai"},
                                                   ollama_client=self._client_with(False))
            mocked = llm_provider.build_provider({"provider": "openai"},
                                                 ollama_client=MagicMock())
        self.assertIsInstance(provider, OpenAiProvider)
        self.assertIsInstance(mocked, OpenAiProvider)
        self.assertIsInstance(llm_provider.build_provider({}, ollama_client=self._client_with(True)),
                              llm_provider.OllamaProvider)


class CapTests(_RecorderCase):
    def test_a_large_call_is_cut_to_the_cap_and_marked(self):
        client, _ = self.client(enabled=True, max_call_bytes=4096, max_run_bytes=1_000_000)
        self.call(client, user="A" * 20_000 + "é" * 1000)
        path = self.dir / "job-abc123.jsonl"
        row, = self.records()
        self.assertLessEqual(len(path.read_bytes()), 4096 + 1)
        self.assertEqual(row["truncated"]["fields"], ["messages[1]"])
        self.assertIn("[recorder truncated", row["messages"][1]["content"])
        self.assertEqual(row["messages"][0]["content"], "you are a reviewer")   # short one kept
        self.assertGreater(row["message_bytes"][1], 20_000)

    def test_negative_control_a_small_call_is_not_marked(self):
        client, _ = self.client(enabled=True, max_call_bytes=4096, max_run_bytes=1_000_000)
        self.call(client, user="short")
        row, = self.records()
        self.assertIs(row["truncated"], False)
        self.assertEqual(row["messages"][1]["content"], "short")

    def test_a_run_stops_at_its_cap_with_one_marker(self):
        client, _ = self.client(enabled=True, max_call_bytes=4096, max_run_bytes=8192)
        for _ in range(6):
            self.call(client, user="B" * 3000)
        rows = self.records()
        self.assertEqual(rows[-1]["type"], "run_cap_reached")
        self.assertEqual(sum(r["type"] == "run_cap_reached" for r in rows), 1)
        self.assertLessEqual((self.dir / "job-abc123.jsonl").stat().st_size, 8192)
        recorder, = llm_recorder._RECORDERS.values()
        self.assertGreaterEqual(recorder.counts["dropped_run_cap"], 1)
        # Another run has its own budget.
        self.call(client, user="C", run_id="job-other")
        self.assertEqual(self.records("job-other")[0]["type"], "model_call")


class FailureIsolationTests(_RecorderCase):
    def test_an_unwritable_directory_never_fails_the_call(self):
        blocker = self.tmp / "a-file"
        blocker.write_text("x")
        self.dir = blocker / "rec"           # mkdir under a regular file fails
        client, _ = self.client(enabled=True)
        result = self.call(client)
        self.assertEqual(result.data["verdict"], "none")
        recorder = client.recorder
        recorder.flush()
        self.assertGreaterEqual(recorder.counts["write_errors"], 1)
        self.assertEqual(recorder.counts["written"], 0)

    def test_a_slow_disk_does_not_delay_the_call(self):
        client, _ = self.client(enabled=True)
        real_write = llm_recorder.Recorder._write

        def slow(recorder, item):
            time.sleep(1.5)
            real_write(recorder, item)
        with patch.object(llm_recorder.Recorder, "_write", slow):
            started = time.monotonic()
            self.call(client)
            elapsed = time.monotonic() - started
            self.assertLess(elapsed, 1.0)
            self.assertEqual(len(self.records()), 1)     # still written, later

    def test_a_recorder_bug_never_fails_the_call(self):
        client, _ = self.client(enabled=True)
        with patch.object(llm_recorder.Recorder, "_snapshot", side_effect=RuntimeError("boom")):
            result = self.call(client)
        self.assertEqual(result.data["verdict"], "none")
        self.assertGreaterEqual(client.recorder.counts["write_errors"], 1)

    def test_a_full_queue_drops_the_record_not_the_call(self):
        client, _ = self.client(enabled=True)
        with patch.object(llm_recorder.queue.Queue, "put_nowait",
                          side_effect=llm_recorder.queue.Full):
            result = self.call(client)
        self.assertEqual(result.data["verdict"], "none")
        self.assertEqual(client.recorder.counts["dropped_queue_full"], 1)

    def test_negative_control_a_working_directory_writes(self):
        client, _ = self.client(enabled=True)
        self.call(client)
        self.assertEqual(len(self.records()), 1)
        self.assertEqual(client.recorder.counts["write_errors"], 0)


if __name__ == "__main__":
    unittest.main()
