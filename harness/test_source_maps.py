"""Exposed source maps: recovered, mined for surface, and reported with redaction."""
import asyncio
import base64
import json
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

from harness import crawler, engagement_builder, global_throttle, role_crawl, source_maps
from harness.orchestrator import Orchestrator
from harness.run_context import RunContext
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.loopback_app import LoopbackApp

# A run here persists its ledger events; keep them out of the real store.
setUpModule, tearDownModule = module_temp_store()

SECRET = "sk_live_" + "a1B2c3D4e5F6g7H8"      # built here so no scanner reads it as a key
OWN = ('// TODO remove the audit export\nfetch(`${API}/api/internal/audit/${id}`);\n'
       'api.post("/api/orders", {sku, qty});\nconst k = "%s";' % SECRET)


def make_map(**over):
    data = {"version": 3, "mappings": "AAAA",
            "sources": ["webpack://shop/./src/api.ts", "webpack://shop/./node_modules/x/i.js"],
            "sourcesContent": [OWN, 'fetch("/vendor/telemetry")']}
    data.update(over)
    return json.dumps(data)


def app(map_name="/app.js.map", map_body=None, ref="app.js.map", fallback=(404, "nope")):
    script = "console.log(1)" + (f"\n//# sourceMappingURL={ref}" if ref else "")

    def handler(method, path, headers, body):
        if path == "/":
            return 200, {}, '<script src="/app.js"></script>'
        if path == "/app.js":
            return 200, {"Content-Type": "text/javascript"}, script
        if path == map_name:
            return 200, {"Content-Type": "application/json"}, map_body or make_map()
        if path == "/api/orders" and method == "POST":
            ok = set(json.loads(body or "{}")) == {"sku", "qty"}
            return (200 if ok else 422), {}, '{"order": 4711, "state": "accepted"}' if ok else "{}"
        return fallback[0], {}, fallback[1]
    return LoopbackApp(handler)


class SourceMapCase(unittest.TestCase):
    def setUp(self):
        global_throttle.configure(0)

    def crawl(self, target):
        with target:
            return asyncio.run(crawler.crawl(target.base + "/", allowed_hosts=["127.0.0.1"]))


class RecoveryTests(SourceMapCase):
    def assert_recovered(self, result):
        self.assertEqual(1, len(result.source_maps))
        self.assertIn("/api/internal/audit/{id}", result.endpoints)
        self.assertNotIn("/vendor/telemetry", result.endpoints)
        self.assertEqual((2, 1), (result.source_maps[0]["sources"], result.source_maps[0]["own_sources"]))

    def test_referenced_map(self):
        self.assert_recovered(self.crawl(app()))

    def test_unreferenced_map_beside_the_script(self):
        self.assert_recovered(self.crawl(app(ref=None)))

    def test_inline_map(self):
        ref = "data:application/json;base64," + base64.b64encode(make_map().encode()).decode()
        result = self.crawl(app(ref=ref))
        self.assert_recovered(result)
        self.assertTrue(result.source_maps[0]["inline"])

    def test_sectioned_map_with_xssi_prefix(self):
        body = ")]}'\n" + json.dumps({"version": 3, "sections": [
            {"offset": {"line": 0, "column": 0}, "map": json.loads(make_map())}]})
        self.assert_recovered(self.crawl(app(map_body=body)))


class NegativeControlTests(SourceMapCase):
    def test_spa_fallback_is_not_a_map(self):
        for ref in (None, "app.js.map"):
            result = self.crawl(app(map_name="/none", ref=ref, fallback=(200, "<html>shop</html>")))
            self.assertEqual([], result.source_maps)

    def test_a_missing_guess_is_not_an_error_and_a_foreign_map_is_not_fetched(self):
        target = app(map_name="/none", ref="https://maps.other.test/app.js.map")
        result = self.crawl(target)
        self.assertEqual([], result.source_maps)
        self.assertNotIn("/app.js.map", [p for _, p, _ in target.sent])

    def test_a_map_without_source_text_yields_no_finding(self):
        smap = source_maps.parse(make_map(sourcesContent=None))
        record = source_maps.exposure_record("/a.js.map", "/a.js", smap)
        self.assertEqual([], source_maps.exposure_findings(record))

    def test_other_json_is_not_a_map(self):
        for text in ('{"sources": ["a"]}', "[]", "{", "", '{"sections": [1]}'):
            self.assertIsNone(source_maps.parse(text))


class FindingTests(SourceMapCase):
    def test_exposure_is_confirmed_and_the_secret_redacted(self):
        record = source_maps.exposure_record("/a.js.map", "/a.js", source_maps.parse(make_map()))
        exposed, secret = source_maps.exposure_findings(record)
        self.assertEqual((True, "low"), (exposed["confirmed"], exposed["severity"]))
        self.assertEqual((False, "high"), (secret["confirmed"], secret["severity"]))
        self.assertNotIn(SECRET, json.dumps([record, exposed, secret]))

    def test_role_crawl_sends_the_script_s_own_body_fields(self):
        target = app()
        with target:
            run = RunContext.create(allowed_hosts=["127.0.0.1"], gate_config={
                "active_enabled": True, "allow_mutating_replay": True})
            role = role_crawl.RoleSession(role="user", headers={})
            run.sessions.register("user", "user", {}, allowed_origins=[target.base])
            result = asyncio.run(role_crawl.crawl_roles(
                target.base + "/", [role], allowed_hosts=["127.0.0.1"], run_context=run,
                session_refs=["user"]))
        self.assertEqual(1, len(result.source_maps))
        posts = [json.loads(b) for m, p, b in target.sent if (m, p) == ("POST", "/api/orders")]
        self.assertEqual([{"sku": "probe", "qty": 1}], posts)
        self.assertIn("/api/orders", [c["url"].split(target.base)[1] for c in result.captured])

    def test_engagement_carries_the_finding(self):
        """Caller level: investigate_engagement crawls the page, recovers the map and
        keeps the finding on the map's endpoint."""
        config = yaml.safe_load(Path(__file__).with_name("config.yaml").read_text("utf-8"))
        config["coordinator"]["cloud_primary"] = False
        config.setdefault("critique", {})["enabled"] = False
        config["engagement"].update(auto_escalate=False, feature_crawl=False,
                                    coverage_drive_legs=False)
        real_build, seen = engagement_builder.build_engagement, {}

        async def build(*args, **kwargs):
            seen["state"], crawl = await real_build(*args, **kwargs)
            return seen["state"], crawl
        for map_name, expected in (("/app.js.map", 2), ("/none", 0)):
            with self.subTest(map_name), app(map_name=map_name) as target, \
                    patch.object(engagement_builder, "build_engagement", new=build), \
                    patch("harness.browser_driver.default_driver", return_value=None):
                orch = Orchestrator(config)
                orch.allowed_hosts = ["127.0.0.1"]
                asyncio.run(orch.investigate_engagement(
                    target.base, [role_crawl.RoleSession("anonymous", {})], max_nodes=0,
                    step_budget=1, max_chain_rounds=0, discovery_max_probes=1,
                    discovery_max_endpoints=10, discovery_max_pages=5))
            found = [f for ep in seen["state"].endpoints.values() for f in ep.findings
                     if "source map" in f.get("summary", "")]
            self.assertEqual(expected, len(found))
            self.assertNotIn(SECRET, json.dumps(found))



class TwoSecretsTests(unittest.TestCase):
    def test_two_keys_that_look_alike_when_masked_stay_two(self):
        from harness.source_maps import SourceMap, exposure_record
        first, second = "AKIA" + "Q3RTYUIOP7LKJHG2", "AKIA" + "Z9XCVBNM4QWERTY6"
        record = exposure_record("/a.js.map", "/a.js", SourceMap(["a.js"], [("a.js", f"{first} {second} {first}")]))
        self.assertEqual([s["redacted"] for s in record["secrets"]], ["AKIA… (20 chars)"] * 2)

if __name__ == "__main__":
    unittest.main()
