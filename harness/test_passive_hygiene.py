"""Passive hygiene notes. Each check has a positive capture and its matched negative; the
real Orchestrator.analyze() files them only with reporting.passive_hygiene on, unconfirmed."""
import asyncio
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from harness import cache, passive_hygiene, safety_gate, store
from harness.models import HttpExchange
from harness.ollama_client import OllamaClient
from harness.test_default_history_caller import _config, _RecordingModel

_HELD = {"Content-Type": "text/html", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "same-origin",
         "Permissions-Policy": "camera=()", "Cache-Control": "no-store"}


def _page(url="https://shop.test/a", body="<p>hi</p>", *, drop=(), signed_in=False, status=200, **headers):
    kept = {k: v for k, v in {**_HELD, **{k.replace("_", "-"): v for k, v in headers.items()}}.items() if k not in drop}
    return HttpExchange(url=url, method="GET", request_headers={"Authorization": "Bearer t"} if signed_in else {},
                        response_status=status, response_headers=kept, response_body=body)


class NoteTests(unittest.TestCase):
    def check(self, shown, held, text):
        self.assertIn(text, " ".join(passive_hygiene.notes(shown)))
        self.assertEqual(passive_hygiene.notes(held), [])

    def test_missing_page_headers(self):
        for name in ("X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy"):
            with self.subTest(name):
                self.check(_page(drop=(name,)), _page(), name)

    def test_signed_in_answer_without_no_store(self):
        self.check(_page(signed_in=True, drop=("Cache-Control",)), _page(signed_in=True), "no-store")
        self.assertEqual(passive_hygiene.notes(_page(drop=("Cache-Control",))), [])   # nobody signed in

    def test_token_in_the_url_and_never_its_value(self):
        for url in ("https://shop.test/a?access_token=s3cr3t", "https://shop.test/a;jsessionid=s3cr3t"):
            shown = passive_hygiene.notes(_page(url))
            self.assertIn("carries a token", " ".join(shown))
            self.assertNotIn("s3cr3t", " ".join(shown))
        for url in ("https://shop.test/a?page=2&keyword=x", "https://shop.test/a?access_token="):
            self.assertEqual(passive_hygiene.notes(_page(url)), [])

    def test_cleartext_forms_and_mixed_content(self):
        self.check(_page(body='<form action="http://shop.test/in">'), _page(body='<form action="/in">'), "post to an http")
        self.check(_page(body='<script src="http://cdn.test/a.js"></script>'),
                   _page(body='<script src="https://cdn.test/a.js"></script><a href="http://b.test">b</a>'), "use http://")
        self.assertEqual(passive_hygiene.notes(_page("http://shop.test/a", '<form action="http://shop.test/in">')), [])

    def test_an_error_answer_says_nothing(self):
        self.assertEqual(passive_hygiene.notes(_page(drop=tuple(_HELD)[1:], signed_in=True, status=500)), [])


class AnalyzeCallerTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.mkdtemp(prefix="hygiene_")
        self._saved = (store._DB_PATH, cache._cache)
        store._DB_PATH = Path(self._tmp) / "state.db"
        cache.init_cache(db_path=os.path.join(self._tmp, "cache.db"))
        safety_gate.reset_default_gate()

    def tearDown(self):
        store._DB_PATH, cache._cache = self._saved
        safety_gate.reset_default_gate()
        shutil.rmtree(self._tmp, ignore_errors=True)

    def analyze(self, exchange, **reporting):
        from harness.orchestrator import Orchestrator
        cfg = _config()
        cfg["reporting"].update(reporting)
        orch = Orchestrator(cfg)
        orch.ollama = orch.coordinator.ollama = _RecordingModel()
        for agent in orch.agent_manager.agents.values():
            agent.ollama = orch.ollama
        with patch.object(OllamaClient, "chat_json_metered", side_effect=AssertionError("real model")) as metered, \
                patch.object(OllamaClient, "chat_json", side_effect=AssertionError("real model")) as plain:
            answer = asyncio.run(orch.analyze(exchange))
        self.assertEqual((metered.call_count, plain.call_count), (0, 0), "a real client opens the shared breaker")
        self.assertTrue(orch.ollama.prompts)
        return [f for r in answer.agent_reports if r.agent == "passive_hygiene" for f in r.findings]

    def test_only_on_request_and_never_confirmed(self):
        page = _page(signed_in=True, drop=("Cache-Control", "Referrer-Policy"))
        self.assertEqual(self.analyze(page), [], "the shipped default files nothing")
        found = self.analyze(page, passive_hygiene=True)
        self.assertEqual([(f.vulnerability_class, f.severity, f.confirmed) for f in found],
                         [("passive_hygiene", "info", False)])
        self.assertEqual(self.analyze(_page(signed_in=True), passive_hygiene=True), [])


if __name__ == "__main__":
    unittest.main()
