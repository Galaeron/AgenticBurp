"""Scope entries that do not cover the target they seem to name are reported.

An entry such as `*.shop.test` or `https://shop.test` authorizes nothing, so every run
against that target is refused. The report names the entry and what to write instead: at
startup (config validation), in GET /health/details, in the web UI's overview and in the
refusal. What each entry matches is unchanged (docs/SCOPE_POLICY.md).
"""
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from harness import store
from harness.config_schema import validate_config
from harness.scope_lock import entry_problem, host_in_scope, scope_problems
from harness.testing_fixtures.server_app import make_app, server_of

# entry -> (a URL it seems to cover, what the report tells the operator to list)
PROBLEMS = {
    "*.shop.test": ("https://api.shop.test/", "list each hostname"),
    "https://api.shop.test": ("https://api.shop.test/", "list 'api.shop.test'"),
    "https://api.shop.test:443/": ("https://api.shop.test/", "list 'api.shop.test'"),
    "http://shop.test:8080/app": ("http://shop.test:8080/app", "list 'shop.test:8080'"),
    "https://[::1]:8443": ("https://[::1]:8443/", "list '[::1]:8443'"),
    "10.0.0.0/24": ("http://10.0.0.7/", "list each address"),
    "example.com:443": ("https://example.com/", "list 'example.com'"),
    "example.com:80": ("http://example.com/", "list 'example.com'"),
    "shop.test/app": ("https://shop.test/app", "not a valid hostname"),
    " shop.test": ("https://shop.test/", "not a valid hostname"),
    "": ("https://shop.test/", "not a valid hostname"),
}
WORKING = {
    "shop.test": "https://shop.test/", "SHOP.test": "http://shop.test:8080/", "localhost:3000": "http://localhost:3000/",
    "127.0.0.1": "http://127.0.0.1:5000/", "::1": "http://[::1]/", "[::1]:8443": "https://[::1]:8443/",
}


class EntryProblemTests(unittest.TestCase):
    def test_every_reported_entry_really_misses_its_target(self):
        for entry, (url, advice) in PROBLEMS.items():
            with self.subTest(entry=entry):
                self.assertFalse(host_in_scope(url, [entry], active_mode=True))
                self.assertIn(advice, entry_problem(entry))

    def test_control_a_working_entry_is_not_reported(self):
        for entry, url in WORKING.items():
            with self.subTest(entry=entry):
                self.assertTrue(host_in_scope(url, [entry], active_mode=True))
                self.assertEqual(entry_problem(entry), "")

    def test_the_advice_itself_works(self):
        import re
        for entry, (url, _advice) in PROBLEMS.items():
            named = re.search(r"list '([^']+)'", entry_problem(entry))
            if named:
                with self.subTest(entry=entry):
                    self.assertEqual(entry_problem(named[1]), "")
                    self.assertTrue(host_in_scope(url, [named[1]], active_mode=True))

    def test_container_shapes(self):
        self.assertEqual(scope_problems(None), [])
        self.assertEqual(scope_problems([]), [])
        self.assertEqual(scope_problems(["shop.test"]), [])
        self.assertIn("must be a list", scope_problems("shop.test")[0])
        self.assertIn("not text", scope_problems([443])[0])
        self.assertEqual(len(scope_problems({"*.a.test", "b.test", "https://c.test"})), 2)


class ReportedToTheOperatorTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(setattr, store, "_DB_PATH", store._DB_PATH)
        store._DB_PATH = Path(tmp.name) / "state.db"
        self.server = server_of(make_app())
        self.server.orchestrator.validator_registry = SimpleNamespace(active_enabled=True)
        probe = patch.object(self.server.orchestrator.ollama, "health_check",
                             new=AsyncMock(return_value={"reachable": False, "error": "stub"}))
        probe.start()
        self.addCleanup(probe.stop)
        from fastapi.testclient import TestClient
        self.client = TestClient(self.server.app, base_url="http://localhost",
                                 headers={"Authorization": f"Bearer {self.server._mutation_token()}"})

    def test_config_validation_warns(self):
        warnings = validate_config({"server": {"allowed_hosts": ["*.shop.test", "ok.test"]}}).warnings
        named = [w for w in warnings if w.startswith("server.allowed_hosts:")]
        self.assertEqual(len(named), 1, warnings)
        self.assertIn("*.shop.test", named[0])
        clean = validate_config({"server": {"allowed_hosts": ["ok.test"]}}).warnings       # CONTROL
        self.assertEqual([w for w in clean if w.startswith("server.allowed_hosts:")], [])

    def test_health_details_the_ui_and_the_refusal_say_so(self):
        for hosts, count in ((["https://shop.test"], 1), (["other.test"], 0)):             # and CONTROL
            with self.subTest(hosts=hosts):
                self.server.orchestrator.allowed_hosts = hosts
                self.assertEqual(len(self.client.get("/health/details").json()["scope_problems"]), count)
                self.assertEqual(len(self.client.get("/ui/api/overview").json()["scope_problems"]), count)
                refused = self.client.post("/engagement/shop.test/investigate", json={"base_url": "https://shop.test/"})
                self.assertEqual(refused.status_code, 403, refused.text)
                self.assertEqual("list 'shop.test'" in refused.json()["detail"], bool(count), refused.text)
                crawl = self.client.post("/crawl", json={"base_url": "https://shop.test/"})
                self.assertEqual(crawl.status_code, 403, crawl.text)
                self.assertEqual("list 'shop.test'" in crawl.json()["detail"], bool(count), crawl.text)


if __name__ == "__main__":
    unittest.main()
