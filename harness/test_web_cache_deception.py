"""Cache deception confirmed by a second client, through the orchestrator's validation step.

The loopback site is an account page behind a cache that stores by file extension. Only the
vulnerable pair (the application ignores the extra path, the cache ignores who asked) may
confirm; every twin differs from it in one thing.
"""
import asyncio
import unittest
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from harness import global_throttle
from harness.models import AgentReport, Finding, HttpExchange
from harness.orchestrator import Orchestrator
from harness.run_context import RunContext
from harness.test_engagement_transport_callers import _config
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.loopback_app import LoopbackApp

setUpModule, tearDownModule = module_temp_store()

ALICE = {"Cookie": "sid=alice"}
PAGE = "<html>Welcome alice alice@example.test, balance 4821, card ending 9917</html>"
LOGIN = "<html>Please sign in to continue</html>"


def site(kind, cache):
    """vulnerable | strict (unknown paths are 404) | keyed (the cache honours the cookie) |
    uncached | public (the page is open) | open_suffix (the page is open at any suffix)."""
    def handler(method, raw, headers, body):
        path = urlsplit(raw).path
        cookie = headers.get("cookie", "")
        static = path.endswith((".css", ".js"))
        key = (raw, cookie if kind == "keyed" else "")
        if static and kind != "uncached" and key in cache:
            return 200, {"X-Cache": "HIT"}, cache[key]
        if not path.startswith("/account"):
            return 404, {}, "not found"
        if static and kind == "strict":
            return 404, {}, "not found"
        known = "sid=alice" in cookie or kind == "public" or (kind == "open_suffix" and static)
        answer = PAGE if known else LOGIN
        if static and kind != "uncached":
            cache[key] = answer
        return 200, {"Cache-Control": "public"}, answer
    return handler


class CacheDeceptionTests(unittest.TestCase):
    def setUp(self):
        global_throttle.configure(0)

    def drive(self, kind, *, on=True, path="/account", headers=None, max_requests=100):
        cfg = _config(mutating=False)
        cfg.setdefault("validators", {})["web_cache_deception"] = {"enabled": on}
        orch = Orchestrator(cfg)
        orch.allowed_hosts = ["127.0.0.1"]
        registry = orch.validator_registry
        registry.validators = {k: v for k, v in registry.validators.items()
                               if type(v).__name__ == "WebCachePoisoningValidator"}
        self.assertEqual(len(registry.validators), 1)

        async def go(base):
            async with RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=max_requests,
                                         gate_config={"active_enabled": True}) as run:
                run.sessions.register("alice", "alice", ALICE, allowed_origins=[base])
                finding = Finding(vulnerability_class="web_cache_poisoning", confidence=0.5, severity="medium",
                                  summary="s", evidence="e", suggested_test="t", basis="derived")
                capture = HttpExchange(url=base + path, method="GET", response_status=200, response_body=PAGE,
                                       request_headers=ALICE if headers is None else headers)
                return await orch._validate_findings(
                    capture, [AgentReport(agent="a", model="fake", findings=[finding])], run_context=run)
        self.cache = {}
        with LoopbackApp(site(kind, self.cache)) as target:
            reports, _proofs = asyncio.run(go(target.base))
            self.sent = list(zip([p for _m, p, _b in target.sent], target.headers_sent, strict=True))
        return reports

    def random_urls(self):
        return [p for p, _h in self.sent if "hx" in p]

    def test_a_second_client_reading_the_private_page_confirms(self):
        reports = self.drive("vulnerable")
        self.assertEqual([r.status for r in reports], ["confirmed"], [r.summary for r in reports])
        self.assertIn("no credentials", reports[0].summary)
        self.assertNotIn("alice@example.test", reports[0].summary + (reports[0].evidence or ""))
        urls, cookies = self.random_urls(), [h.get("cookie") for p, h in self.sent if "hx" in p]
        self.assertEqual(len(urls) % 3, 0)      # one proof, and each round that reproduces it
        for i in range(0, len(urls), 3):
            opened, again, control = urls[i:i + 3]
            self.assertEqual(opened, again)
            self.assertEqual(cookies[i:i + 3], ["sid=alice", None, None])
            self.assertEqual(urls.count(control), 1, "the control URL was opened by nobody else")
        self.assertEqual(len(set(urls)), len(urls) * 2 // 3)        # no round reuses a URL

    def test_each_twin_that_differs_in_one_thing_is_not_confirmed(self):
        for kind in ("strict", "keyed", "uncached", "public", "open_suffix"):
            with self.subTest(kind=kind):
                reports = self.drive(kind)
                self.assertTrue(reports, "the validator was not dispatched")
                self.assertNotIn("confirmed", [r.status for r in reports], [r.summary for r in reports])
                self.assertEqual(bool(self.random_urls()), kind != "public")    # public: nothing to prove

    def test_off_by_default_and_never_without_an_identity_or_on_a_state_change(self):
        for case in ({"on": False}, {"headers": {}}, {"path": "/account/delete"}):
            with self.subTest(case=case):
                reports = self.drive("vulnerable", **case)
                self.assertNotIn("confirmed", [r.status for r in reports])
                self.assertEqual(self.random_urls(), [])
        shipped = yaml.safe_load((Path(__file__).parent / "config.yaml").read_text(encoding="utf-8"))
        self.assertIs(shipped["validators"]["web_cache_deception"]["enabled"], False)

    def test_a_spent_budget_is_not_a_negative(self):
        reports = self.drive("vulnerable", max_requests=6)
        self.assertNotIn("confirmed", [r.status for r in reports])
        self.assertIn("not a negative", " ".join(r.summary for r in reports))


if __name__ == "__main__":
    unittest.main()
