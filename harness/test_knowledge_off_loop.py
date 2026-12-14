"""Methodology notes are read off the event loop (refactor item 13 / E's leftover).

knowledge.retrieve and retrieve_for_family read stored notes from SQLite. Their
prompt builder, BaseAgent._user_prompt, is synchronous and prompt fitting rebuilds it
many times, so the async callers (BaseAgent.run, FamilyRunner.run, pivot_memory's
integrate) fetch the notes once with asyncio.to_thread and pass them in.

Caller-level, with the store's loop guard on (HARNESS_STORE_LOOP_GUARD="raise"):
each async caller runs clean; the negative controls build the same prompt directly
on the loop and must raise.
"""
from __future__ import annotations

import asyncio
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from harness import knowledge, store
from harness.models import HttpExchange
from harness.prompt_budget import PromptBudget


def _exchange() -> HttpExchange:
    return HttpExchange(
        url="https://shop.test/rest/products/search?q=apple", method="GET",
        request_headers={"Host": "shop.test"}, response_status=200,
        response_headers={"Content-Type": "application/json"},
        response_body='{"data": [{"id": 1, "name": "Apple Juice"}]}' + " filler" * 4000)


class _Ollama:
    def __init__(self):
        self.users: list[str] = []

    async def chat_json(self, **kwargs):
        self.users.append(kwargs["user_prompt"])
        return {"findings": [], "components": []}


class KnowledgeOffLoopTests(unittest.TestCase):
    NOTE = "Stored writeup: sqli on search endpoints with the q parameter, check boolean payloads."

    def setUp(self):
        tmp = tempfile.mkdtemp(prefix="i4_knowledge_")
        self.addCleanup(shutil.rmtree, tmp, True)
        patcher = mock.patch.object(store, "_DB_PATH", Path(tmp) / "state.db")
        patcher.start()
        self.addCleanup(patcher.stop)
        store.save_knowledge_note(["sqli", "search", "products"], self.NOTE, source="manual")
        store.drain_deferred_writes()
        guard = mock.patch.object(store, "_LOOP_GUARD", "raise")
        guard.start()
        self.addCleanup(guard.stop)

    def _agent(self, budget=None):
        from harness.agents.sqli_agent import SqliAgent
        agent = SqliAgent(_Ollama(), "m")
        agent.prompt_budget = budget
        return agent

    def _check_agent_run(self, budget):
        agent = self._agent(budget)
        calls = []
        real = knowledge._external_notes

        def counted(*a, **kw):
            calls.append(1)
            return real(*a, **kw)

        with mock.patch.object(knowledge, "_external_notes", counted):
            report = asyncio.run(agent.run(_exchange(), 6000))
        self.assertIsNone(report.raw_error)
        self.assertEqual(len(agent.ollama.users), 1)
        self.assertEqual(len(calls), 1, "the store is read once per call, not once per rebuild")
        return agent.ollama.users[0]

    def test_agent_run_reads_notes_off_the_loop_unfitted(self):
        self.assertIn(self.NOTE, self._check_agent_run(None))

    def test_agent_run_reads_notes_off_the_loop_when_fitting(self):
        # A small window: fitting rebuilds the prompt (and drops the notes first).
        self._check_agent_run(PromptBudget(context_tokens=3000, answer_tokens=512, source="test"))

    def test_family_run_reads_notes_off_the_loop(self):
        from harness.agent_families import FamilyRunner
        from harness.agents.xss_agent import XssAgent
        ollama = _Ollama()
        members = [self._agent(), XssAgent(ollama, "m")]
        members[0].ollama = ollama
        report = asyncio.run(FamilyRunner("injection", members).run(_exchange(), 6000))
        self.assertIsNone(report.raw_error)
        self.assertEqual(len(ollama.users), 1)
        self.assertIn(self.NOTE, ollama.users[0])

    def test_pivot_memory_grounding_reads_notes_off_the_loop(self):
        from harness import pivot_memory
        result = mock.Mock(agent="iterative:sqli", stop_reason="done", findings=[], handoff_note="")
        outcome = asyncio.run(pivot_memory.integrate(result, _exchange(), persist=False))
        self.assertIn(self.NOTE, outcome.grounding)

    # ---- negative controls: the same builders called on the loop ----
    def test_control_user_prompt_built_on_the_loop_raises(self):
        agent = self._agent()

        async def on_loop():
            return agent._user_prompt(_exchange(), 6000)

        with self.assertRaises(store.StoreCallOnEventLoop):
            asyncio.run(on_loop())
        # ... and the prefetched text keeps the same builder off the store.
        async def prefetched():
            return agent._user_prompt(_exchange(), 6000, retrieved=await agent.fetch_knowledge(_exchange()))

        self.assertIn(self.NOTE, asyncio.run(prefetched()))

    def test_control_pivot_grounding_on_the_loop_raises(self):
        from harness import pivot_memory
        result = mock.Mock(agent="iterative:sqli", handoff_note="")

        async def on_loop():
            return pivot_memory._grounding(result, _exchange())

        with self.assertRaises(store.StoreCallOnEventLoop):
            asyncio.run(on_loop())


if __name__ == "__main__":
    unittest.main()
