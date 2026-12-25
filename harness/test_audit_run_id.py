"""A run's model calls write audit events that name the run.

The model client's `audit.*` events (llm.prompt, llm.response, llm.error,
security.warning) carry the run id of the breaker governing the call: a run's own
(staged(client, label, run=run)) names the run, the shared one names none. This
drives the real OllamaClient against a fake model server and taps the one event
stream; a per-run event view keeps exactly the events that name the run.
"""
from __future__ import annotations

import unittest

from harness import events
from harness.ollama_client import (OllamaClient, OllamaCloudModelRefusedError,
                                   OllamaContextTruncatedError, staged)
from harness.run_context import RunContext
from harness.test_ollama_context_window import LONG_PROMPT, FakeOllama, _FreshBreaker, _install


class AuditEventsNameTheRunTests(_FreshBreaker, unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        super().setUp()
        self.seen: list[events.Event] = []
        self.addCleanup(events.tap(self.seen.append))

    def audit(self) -> list[tuple[str, str]]:
        return [(e.kind, e.run_id) for e in self.seen if e.family == "audit"]

    async def test_a_runs_model_calls_audit_under_its_run_id(self):
        _install(self, FakeOllama(prompt_eval_count=20, eval_count=5))
        client = OllamaClient(base_url="http://fake-ollama.localhost:11434")
        async with RunContext.create(allowed_hosts=["a.test"], config={}) as run:
            await staged(client, "critique", run=run).chat_json(
                model="qwen3:8b", system_prompt="s", user_prompt="u")
        self.assertEqual(self.audit(), [("audit.llm.prompt", run.run_id),
                                        ("audit.llm.response", run.run_id)])

    async def test_the_guards_error_event_names_the_run(self):
        # The truncation error is audited by the window guard (ollama_client_window_guard).
        _install(self, FakeOllama(prompt_eval_count=2051, eval_count=600, loaded={"qwen3:8b": 4096}))
        client = OllamaClient(base_url="http://fake-ollama.localhost:11434")
        async with RunContext.create(allowed_hosts=["a.test"], config={}) as run:
            with self.assertRaises(OllamaContextTruncatedError):
                await staged(client, "critique", run=run).chat_json(
                    model="qwen3:8b", system_prompt="s", user_prompt=LONG_PROMPT)
        self.assertEqual(self.audit(), [("audit.llm.prompt", run.run_id),
                                        ("audit.llm.error", run.run_id)])

    async def test_a_refused_cloud_model_is_audited_under_the_run(self):
        client = OllamaClient(base_url="http://fake-ollama.localhost:11434")
        async with RunContext.create(allowed_hosts=["a.test"], config={}) as run:
            with self.assertRaises(OllamaCloudModelRefusedError):
                await staged(client, "critique", run=run).chat_json(
                    model="glm-4.6:cloud", system_prompt="s", user_prompt="u")
        self.assertEqual(self.audit(), [("audit.security.warning", run.run_id)])

    async def test_control_a_call_outside_any_run_names_no_run(self):
        """The id comes from the call's breaker: the shared one (no run) gives ""."""
        _install(self, FakeOllama(prompt_eval_count=20, eval_count=5))
        client = OllamaClient(base_url="http://fake-ollama.localhost:11434")
        async with RunContext.create(allowed_hosts=["a.test"], config={}):
            await staged(client, "critique").chat_json(
                model="qwen3:8b", system_prompt="s", user_prompt="u")
        self.assertEqual(self.audit(), [("audit.llm.prompt", ""), ("audit.llm.response", "")])


if __name__ == "__main__":
    unittest.main()
