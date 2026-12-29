"""The port that is the way out of browser_storage's browser: what a service worker, a page or another
program sends there meets the same scope, target policy, gate and budget as everything else, and a
browser with this port has no other way to the target."""
import asyncio
import http.client
import re
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

import httpx

from harness import browser_driver
from harness.browser_driver import PlaywrightDriver
from harness.browser_driver_tunnel import TunnelRouter
from harness.run_context import RequestBudget, RunContext
from harness.test_browser_storage import _CHROMIUM, Target
from harness.testing_fixtures.chromium import NOT_INSTALLED
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.storage_pages import JS, Answer

setUpModule, tearDownModule = module_temp_store()

# A worker that uses every way out it has: a read, a write, another host, an excluded path, an
# imported script, and a request for each one the page makes.
WORKER = """importScripts('/lib.js');
self.addEventListener('install', e => { self.skipWaiting(); e.waitUntil(Promise.allSettled([
  fetch('/worker-read'), fetch('/worker-write', {method: 'POST', body: 'x'}), fetch('/private/worker'),
  fetch('%s/other-host', {mode: 'no-cors'}), fetch('/account/delete')])); });
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('fetch', e => { if (e.request.url.endsWith('/page-read')) e.respondWith(fetch('/worker-for-page')); });"""


class WorkerSite:
    def __init__(self) -> None:
        self.other = ""

    def answer(self, method, target, headers, body=""):
        if target == "/sw.js":
            return Answer(WORKER % self.other, JS)
        if target == "/lib.js":
            return Answer("self.lib = 1;", JS)
        return Answer("<!doctype html><title>x</title><body><p>page<script>navigator.serviceWorker.register('/sw.js')"
                      ".then(() => navigator.serviceWorker.ready).then(() => new Promise(r => setTimeout(r, 200)))"
                      ".then(() => fetch('/page-read'))</script>")


@unittest.skipUnless(_CHROMIUM, NOT_INSTALLED)
class WorkerRequestTests(unittest.TestCase):
    def visit(self, *, budget=1000, gate=None, config=None, path="/"):
        async def go():
            with Target(site) as target, Target(site) as other:
                site.other = other.base.replace("127.0.0.1", "localhost")
                settings = {"active_enabled": True, "allowed_hosts": ["127.0.0.1"]} | (gate or {})
                async with RunContext.create(allowed_hosts=["127.0.0.1"], gate_config=settings, config=config) as run:
                    run.budget = RequestBudget(budget)
                    async with PlaywrightDriver(launch_timeout_ms=60_000).storage_probe(
                            target.base + path, scope=run.scope, gate=run.gate, budget=run.budget, run_context=run,
                            wait_ms=900) as probe:
                        obs = await (await probe.context({"Cookie": "sid=abc"})).visit(target.base + path)
                return obs, [(m, p) for m, p, _ in target.sent], other.sent, target.sent
        site = WorkerSite()
        return asyncio.run(go())

    def test_a_workers_requests_pass_the_same_rules(self):
        obs, sent, other, _ = self.visit()
        self.assertIn(("GET", "/lib.js"), sent)             # the worker ran, and its reads went out
        self.assertIn(("GET", "/worker-read"), sent)
        self.assertIn(("GET", "/worker-for-page"), sent)
        self.assertEqual({m for m, _ in sent}, {"GET"})     # its write was held
        self.assertIn("POST /worker-write", obs.held)
        self.assertNotIn(("GET", "/account/delete"), sent)
        self.assertEqual(other, [])                         # a host out of scope got nothing
        self.assertTrue(any("not in scope" in b for b in obs.blocked_requests), obs.blocked_requests)
        self.assertEqual(obs.requests_sent, len(sent))

    def test_a_workers_requests_spend_the_budget_and_stop_with_it(self):
        obs, sent, _, _ = self.visit(budget=3)
        self.assertEqual(len(sent), 3)
        self.assertTrue(any("budget" in b for b in obs.blocked_requests))

    def test_an_excluded_path_is_refused_to_a_worker(self):
        _, sent, _, _ = self.visit(config={"transport": {"excluded_path_prefixes": ["/private"]}})
        self.assertIn(("GET", "/worker-read"), sent)
        self.assertNotIn(("GET", "/private/worker"), sent)

    def test_the_ports_password_is_never_sent_and_the_browser_keeps_its_name(self):
        obs, sent, _, raw = self.visit()
        self.assertFalse([h for _, _, h in raw if "proxy-authorization" in h or re.search(r"agb[0-9a-f]{8}", str(h))])
        self.assertTrue(all("Chrome" in h["user-agent"] for _, _, h in raw))
        self.assertFalse([p for _, p in sent if "agb" in p], "the address that asks for the password was sent")
        self.assertFalse([b for b in obs.blocked_requests if "not this browser's" in b], "a request came without it")
        self.assertEqual(obs.navigation_status, 200)

    def test_https_with_a_worker_and_the_cache(self):
        """A name that exists nowhere, answered by the test in place of the router's own client."""
        site, sent = WorkerSite(), []
        site.other = "https://elsewhere.example"

        async def answer(router, url, method, headers, body, hop_cookies):
            sent.append((method, url.removeprefix("https://shop.example")))
            found = site.answer(method, urlsplit(url).path, headers)
            return httpx.Response(200, headers={"content-type": found.kind, "cache-control": "max-age=600"}, text=found.body)

        async def go():
            async with RunContext.create(allowed_hosts=["shop.example"], gate_config={"active_enabled": True}) as run:
                async with PlaywrightDriver(launch_timeout_ms=60_000).storage_probe(
                        "https://shop.example/", scope=run.scope, gate=run.gate, budget=run.budget, run_context=run,
                        wait_ms=900) as probe:
                    first = await (await probe.context(None)).visit("https://shop.example/")
                    again = await (await probe.context(None)).look_again("https://shop.example/account")
                    return first, again
        with patch.object(TunnelRouter, "_send", answer):
            first, again = asyncio.run(go())
        self.assertEqual((first.load_error, again.load_error), ("", ""))
        self.assertIn(("GET", "/worker-read"), sent)
        self.assertIn("POST /worker-write", first.held)
        self.assertFalse([p for _, p in sent if "other-host" in p])
        self.assertEqual((again.way, again.asked_again), ("back button", False))

    def test_another_program_cannot_use_the_port(self):
        async def go():
            with Target(WorkerSite()) as target:
                async with RunContext.create(allowed_hosts=["127.0.0.1"], gate_config={
                        "active_enabled": True, "allowed_hosts": ["127.0.0.1"]}) as run:
                    async with PlaywrightDriver(launch_timeout_ms=60_000).storage_probe(
                            target.base + "/", scope=run.scope, gate=run.gate, budget=run.budget, run_context=run) as probe:
                        context = await probe.context({"Cookie": "sid=abc"})
                        port = int(context.tunnel.address.rsplit(":", 1)[1])

                        def ask() -> int:
                            line = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                            line.request("GET", target.base + "/stolen")
                            return line.getresponse().status
                        status = await asyncio.to_thread(ask)
                return status, target.sent
        status, sent = asyncio.run(go())
        self.assertEqual((status, sent), (407, []))

    def test_a_context_without_the_port_reaches_nothing(self):
        async def go():
            with Target(WorkerSite()) as target:
                async with RunContext.create(allowed_hosts=["127.0.0.1"]) as run:
                    async with PlaywrightDriver(launch_timeout_ms=60_000).storage_probe(
                            target.base + "/", scope=run.scope, run_context=run) as probe:
                        page = await (await probe._new_context()).new_page()
                        with self.assertRaisesRegex(Exception, "net::ERR"):
                            await page.goto(target.base + "/")
                return target.sent
        self.assertEqual(asyncio.run(go()), [])

    def test_a_browser_over_cdp_is_not_used(self):
        async def go():
            async with PlaywrightDriver(cdp_endpoint="http://127.0.0.1:1").storage_probe("http://127.0.0.1/", scope=None):
                self.fail("a connected browser was used")
        with self.assertRaises(browser_driver.BrowserNotUsed):
            asyncio.run(go())


if __name__ == "__main__":
    unittest.main()
