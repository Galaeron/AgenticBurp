"""Through Orchestrator.analyze and the real model client: no family loses its claims for
its size, and one malformed item of a reply costs only itself."""
from __future__ import annotations

import asyncio
import re
import unittest
from pathlib import Path

import yaml

from harness import cache
from harness.agent_families import DEFAULT_FAMILIES
from harness.models import HttpExchange
from harness.orchestrator import Orchestrator
from harness.testing_fixtures.fake_model import FakeModel
from harness.testing_fixtures.fake_store import temp_store

_ASKED = re.compile(r"^--- Specialty: (\w+) ---$", re.M)
_CONFIG = Path(__file__).resolve().parent / "config.yaml"


def _claim(name, **changes):
    return {"vulnerability_class": name, "confidence": 0.6, "summary": f"{name} at /items", "evidence": "seen",
            "suggested_test": "repeat it", "basis": "derived", **changes}


class _Case(unittest.TestCase):
    def analyze(self, reply, agents, *, body="ok", window=None, batch=100):
        """One capture through the shipped settings (families, passive); `reply(names)` is the
        model's answer for the specialties its prompt asks for."""
        folder = temp_store(self).parent
        saved, cache._cache = cache._cache, cache.ExchangeCache(db_path=folder / "cache.db")
        self.addCleanup(setattr, cache, "_cache", saved)
        config = yaml.safe_load(_CONFIG.read_text(encoding="utf-8"))
        for name in ("autonomous_discovery", "github_advisories", "kev_check", "package_registry_checks"):
            config.setdefault(name, {})["enabled"] = False
        config["concurrency"]["early_termination_batch_size"] = batch    # the whole family in one call
        if window:
            config["prompt_budget"]["unknown_context_tokens"] = window
        self.asked = []

        def answer(_request, sent):
            system = next(m["content"] for m in sent["messages"] if m["role"] == "system")
            self.asked.append(_ASKED.findall(system))
            return reply(self.asked[-1])
        orch = Orchestrator(config)
        FakeModel(default=answer).attach(self, orch.ollama)
        exchange = HttpExchange(
            url="http://127.0.0.1:9/items?id=1&next=/x", method="POST", request_body="name=a&url=http://x/",
            request_headers={"Content-Type": "application/x-www-form-urlencoded", "Cookie": "sid=1"},
            response_status=200, response_headers={"Content-Type": "text/html"}, response_body=body)
        return asyncio.run(orch.analyze(exchange, force_agents=list(agents), bypass_cache=True))

    def kept(self, response):
        return [f.vulnerability_class for r in response.agent_reports if r.agent.startswith("family:")
                for f in r.findings]


class FamilySizeTests(_Case, unittest.TestCase):
    def test_every_family_at_full_size_keeps_every_claim(self):
        # The shipped fallback window, the one the manual asks for, and one that cuts nothing.
        page = "\n".join(f"<li>row {i}</li>" for i in range(3000))
        for window in (None, 16384, 200_000):
            for family, members in DEFAULT_FAMILIES.items():
                with self.subTest(window=window, family=family):
                    response = self.analyze(lambda names: {"findings": [_claim(n) for n in names]}, members,
                                            body=page, window=window)
                    self.assertEqual(response.agent_errors, [])
                    self.assertFalse(response.degraded)
                    self.assertEqual(self.asked, [members])
                    self.assertEqual(sorted(self.kept(response)), sorted(members))

    def test_the_shipped_batches_brief_every_member_too(self):
        # Three agents first, then the rest: a family is asked in two calls.
        for family, members in DEFAULT_FAMILIES.items():
            with self.subTest(family=family):
                response = self.analyze(lambda names: {"findings": [_claim(n) for n in names]}, members,
                                        body="plain", batch=3)
                self.assertEqual([n for call in self.asked for n in call], members)
                self.assertEqual(sorted(self.kept(response)), sorted(members))

    def test_a_shortened_family_prompt_briefs_every_member(self):
        from harness.prompt_budget import _shorten_shares
        heads = ("--- a ---\n", "--- b ---\n", "--- c ---\n")
        text = heads[0] + "x" * 900 + heads[1] + "short" + heads[2] + "z" * 900
        cut = _shorten_shares(text, 615, heads)
        self.assertIn(heads[1] + "short", cut)
        self.assertGreater(cut.count("x"), 250)
        self.assertAlmostEqual(cut.count("x"), cut.count("z"), delta=20)
        self.assertEqual(_shorten_shares(text, len(text), heads), text)


class MalformedItemTests(_Case, unittest.TestCase):
    members = DEFAULT_FAMILIES["injection"]

    def test_one_bad_item_costs_itself_and_is_named(self):
        bad = {"confidence": _claim("nosql", confidence="SECRET-VALUE"), "range": _claim("nosql", confidence=7),
               "missing": {"vulnerability_class": "nosql"}, "text": "just words", "null": None,
               "unknown": {**_claim("nosql", summary=None), "SECRET-VALUE": 1}}
        for name, item in bad.items():
            with self.subTest(name):
                response = self.analyze(lambda _names, item=item: {
                    "findings": [_claim("sqli"), item, _claim("xss")], "components": None}, self.members)
                self.assertEqual(self.kept(response), ["sqli", "xss"])
                self.assertIn("finding 2 of 3", response.summary)
                self.assertIn("malformed", response.summary)
                self.assertNotIn("SECRET-VALUE", response.summary)
                self.assertNotIn("Ollama", response.summary)
                self.assertEqual(response.agent_errors, [])
                self.assertTrue(response.degraded, "an incomplete reply was called complete")

    def test_a_bad_component_does_not_cost_the_findings(self):
        for components in ([{"name": "nginx"}, 5], "nginx 1.2", {"a": 1}):
            with self.subTest(components=components):
                response = self.analyze(lambda _n, c=components: {"findings": [_claim("sqli")], "components": c},
                                        self.members)
                self.assertEqual(self.kept(response), ["sqli"])
                self.assertIn("component", response.summary)

    def test_a_single_agent_keeps_its_valid_items_too(self):
        # An agent outside every family runs alone (BaseAgent.run).
        from harness import agent_families
        from unittest import mock
        with mock.patch.dict(agent_families.DEFAULT_FAMILIES, {"injection": ["nosql"]}):
            response = self.analyze(lambda _names: {"findings": [_claim("sqli"), 5]}, ["sqli"])
        report = next(r for r in response.agent_reports if r.agent == "sqli")
        self.assertEqual(([f.vulnerability_class for f in report.findings], len(report.dropped_items)), (["sqli"], 1))

    def test_a_reply_without_one_valid_finding_is_a_failure_that_does_not_blame_the_server(self):
        response = self.analyze(lambda _names: {"findings": [5, {}]}, self.members)
        self.assertEqual(len(response.agent_errors), 1)
        self.assertTrue(response.degraded)
        self.assertIn("The model answered, but not in the form asked for", response.summary)
        self.assertNotIn("Ollama", response.summary)

    def test_a_clean_reply_says_nothing_of_it(self):
        response = self.analyze(lambda _names: {"findings": [_claim("sqli")], "components": []}, self.members)
        self.assertNotIn("malformed", response.summary)
        self.assertFalse(response.degraded)


if __name__ == "__main__":
    unittest.main()
