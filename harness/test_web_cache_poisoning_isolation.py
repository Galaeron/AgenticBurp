"""The cache-poisoning check touches only cache entries of its own, through the
orchestrator's validation step.

The loopback site is a page whose script address follows X-Forwarded-Host, behind a
shared cache. A visitor's entry is the one at the plain URL. Where the cache keys on
the query the weakness must still be reported; where it does not, the header must
never be sent.
"""
import asyncio
import collections
import itertools
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qsl, urlsplit

import httpx

from harness import global_throttle
from harness.models import AgentReport, Finding, HttpExchange
from harness.orchestrator import Orchestrator
from harness.run_context import RunContext
from harness.test_engagement_transport_callers import _config
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.loopback_app import LoopbackApp
from harness.validators import web_cache_poisoning_validator as wcp

setUpModule, tearDownModule = module_temp_store()

XFH = "x-forwarded-host"
CLEAN = "<script src=//site.test/a.js></script>"


def _said(style, held, stored_at):
    """How the cache reports an answer, in one vendor's words."""
    return {"x-cache": {"X-Cache": "HIT" if held else "MISS"},
            "age": {"Age": str(int(time.monotonic() - stored_at) if held else 0)},
            "varnish": {"X-Varnish": "32770 5" if held else "32770"},
            "unclear": {"X-Served-By": "cache-lhr-1"}}[style]


def site(cache, *, keyed, style="x-cache", vulnerable=True, redirect=False, nodes=1, min_uses=1,
         silent=""):
    """`nodes` caches behind one address take turns; each stores a page on its
    `min_uses`th request. `silent` replaces the cache's own headers by this
    Cache-Control."""
    turn, uses = itertools.count(), collections.Counter()

    def handler(method, raw, headers, body):
        status, out, text = answer(raw, headers)
        return status, ({"Cache-Control": silent} if silent else out), text

    def answer(raw, headers):
        parts = urlsplit(raw)
        key = (next(turn) % nodes, raw if keyed else parts.path)
        if key in cache:
            stored_at, status, out, text = cache[key]
            return status, {**out, **_said(style, True, stored_at)}, text
        host = headers.get(XFH, "site.test") if vulnerable else "site.test"
        if redirect and parts.path == "/home":
            entry = (time.monotonic(), 302, {"Location": "/landing"}, "")
        else:
            entry = (time.monotonic(), 200, {}, f"<script src=//{host}/a.js></script>")
        uses[key] += 1
        if uses[key] >= min_uses:
            cache[key] = entry
        return entry[1], {**entry[2], **_said(style, False, entry[0])}, entry[3]
    return handler


class CachePoisoningIsolationTests(unittest.TestCase):
    def setUp(self):
        global_throttle.configure(0)

    def drive(self, *, path="/home", max_requests=100, settle=0.0, **kind):
        cfg = _config(mutating=False)
        orch = Orchestrator(cfg)
        orch.allowed_hosts = ["127.0.0.1"]
        registry = orch.validator_registry
        registry.validators = {k: v for k, v in registry.validators.items()
                               if type(v).__name__ == "WebCachePoisoningValidator"}
        self.assertEqual(len(registry.validators), 1)

        async def go(base):
            async with RunContext.create(allowed_hosts=["127.0.0.1"], max_requests=max_requests,
                                         gate_config={"active_enabled": True}) as run:
                finding = Finding(vulnerability_class="web_cache_poisoning", confidence=0.5, severity="medium",
                                  summary="s", evidence="e", suggested_test="t", basis="derived")
                capture = HttpExchange(url=base + path, method="GET", response_status=200, response_body="")
                reports, _proofs = await orch._validate_findings(
                    capture, [AgentReport(agent="a", model="fake", findings=[finding])], run_context=run)
                return reports

        with LoopbackApp(site({}, **kind)) as target, patch.object(wcp, "_SETTLE_S", settle):
            reports = asyncio.run(go(target.base))
            self.sent = list(zip([p for _m, p, _b in target.sent], list(target.headers_sent), strict=True))
            self.visitors = {httpx.get(target.base + path).text for _ in range(6)}
        self.assertEqual(len(reports), 1, "the validator was not dispatched")
        return reports[0]

    def altered(self):
        return [p for p, h in self.sent if XFH in h]

    def test_a_cache_keyed_on_the_query_is_detected_and_the_visitors_page_is_untouched(self):
        report = self.drive(keyed=True)
        self.assertEqual((report.status, report.confidence), ("not_confirmed", 0.4), report.summary)
        self.assertIn("CANDIDATE", report.summary)
        self.assertIn("persisted on a follow-up", report.summary)
        self.assertIn("served from cache", report.summary)
        self.assertEqual(self.visitors, {CLEAN})
        [probe] = self.altered()
        paths = [p for p, _h in self.sent]
        self.assertEqual(paths.count(probe), 2, "the follow-up must read the probe's own entry")
        self.assertNotIn(probe, paths[:paths.index(probe)], "the probe has an address of its own")
        self.assertTrue(all("cachebuster=" in p for p in paths), paths)

    def test_a_cache_that_ignores_the_query_never_gets_the_header(self):
        for style, settle, kind in (("x-cache", 0.0, {}), ("varnish", 0.0, {}), ("age", wcp._SETTLE_S, {}),
                                    ("x-cache", 0.0, {"min_uses": 2}), ("x-cache", 0.0, {"min_uses": 3}),
                                    ("x-cache", 0.0, {"nodes": 2}), ("x-cache", 0.0, {"nodes": 3}),
                                    ("x-cache", 0.0, {"nodes": 2, "min_uses": 2})):
            with self.subTest(style=style, **kind):
                report = self.drive(keyed=False, style=style, settle=settle, **kind)
                self.assertTrue(self.sent)
                self.assertEqual(self.altered(), [])
                self.assertEqual(report.status, "skipped", report.summary)
                self.assertIn("not run", report.summary)
                self.assertRegex(report.summary, "not part of its key|no hit in 4 reads")
                self.assertEqual(self.visitors, {CLEAN})

    def test_a_cache_that_does_not_say_what_it_did_never_gets_the_header(self):
        for keyed in (True, False):
            with self.subTest(keyed=keyed):
                report = self.drive(keyed=keyed, style="unclear")
                self.assertEqual(self.altered(), [])
                self.assertEqual(report.status, "skipped", report.summary)
                report = self.drive(keyed=keyed, silent="public, max-age=60")
                self.assertEqual(self.altered(), [])
                self.assertEqual(report.status, "skipped", report.summary)

    def test_a_page_that_forbids_shared_caching_is_probed(self):
        report = self.drive(keyed=True, min_uses=99, silent="private, no-store")
        self.assertEqual(len(self.altered()), 1)
        self.assertEqual((report.status, report.confidence), ("not_confirmed", 0.4), report.summary)

    def test_a_keyed_cache_pool_is_still_probed(self):
        for kind in ({"nodes": 2}, {"min_uses": 3}):
            with self.subTest(**kind):
                report = self.drive(keyed=True, **kind)
                self.assertEqual(len(self.altered()), 1)
                self.assertIn("CANDIDATE", report.summary)
                self.assertEqual(self.visitors, {CLEAN})

    def test_control_a_page_that_ignores_the_header_is_a_negative(self):
        report = self.drive(keyed=True, vulnerable=False)
        self.assertEqual(len(self.altered()), 1)
        self.assertEqual((report.status, report.confidence), ("not_confirmed", 0.1), report.summary)

    def test_the_header_is_not_carried_to_a_redirect_target(self):
        self.drive(keyed=True, redirect=True)
        self.assertEqual([urlsplit(p).path for p in self.altered()], ["/home"])

    def test_the_captured_query_is_kept(self):
        self.drive(path="/home?q=a%2Fb&lang=en", keyed=True)
        [probe] = self.altered()
        self.assertEqual(parse_qsl(urlsplit(probe).query)[:2], [("q", "a/b"), ("lang", "en")])

    def test_an_unanswered_cache_key_read_sends_no_header_and_is_not_a_negative(self):
        report = self.drive(keyed=True, max_requests=3)
        self.assertEqual(len(self.sent), 3)
        self.assertEqual(self.altered(), [])
        self.assertEqual(report.status, "inconclusive", report.summary)

    def test_what_a_cache_says_it_did(self):
        for headers, held in (({"X-Cache": "Hit from cloudfront"}, True), ({"X-Cache": "MISS, HIT"}, True),
                              ({"X-Cache": "MISS", "Age": "7"}, True), ({"CF-Cache-Status": "EXPIRED"}, True),
                              ({"Cache-Status": "edge; fwd=uri-miss; stored"}, False),
                              ({"X-Cache-Hits": "0, 2"}, True), ({"X-Proxy-Cache": "BYPASS"}, False),
                              ({"X-Cache": "Error from cloudfront"}, None),
                              ({"Cache-Control": "public", "Cache-Tag": "white-shirts"}, None), ({}, None)):
            with self.subTest(headers=headers):
                self.assertIs(wcp.held_in_cache(httpx.Headers(headers)), held)


if __name__ == "__main__":
    unittest.main()
