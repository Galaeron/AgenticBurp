"""Nothing a page sends while the browser closes it reaches the target: the harness sends every request of a
routed browser, and the browser has no way out of its own (browser_driver_router.routed_context_options)."""
import asyncio
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from harness.browser_driver import PlaywrightDriver
from harness.browser_driver_isolation import IsolationProbe
from harness.browser_driver_probe import PageProbe
from harness.browser_driver_router import routed_context_options
from harness.run_context import RunContext
from harness.run_context_scope import ScopePolicy
from harness.testing_fixtures.loopback_port import bind_browser_safe
from harness.testing_fixtures.chromium import NOT_INSTALLED, chromium_available

LOGIN = {"Cookie": "session=x"}
_PAGE = (b"<p>hello</p><script>let n = 0;"
         b"setInterval(() => fetch('/tick?' + (n++), {method: 'POST'}).catch(() => 0), 4)</script>")


class _Target:
    """Every page writes every few milliseconds, for as long as it is there."""

    def __init__(self):
        self.sent = sent = []

        class Handler(BaseHTTPRequestHandler):
            def _serve(self):
                sent.append((self.command, self.path.partition("?")[0]))
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(_PAGE)))
                self.end_headers()
                self.wfile.write(_PAGE)

            do_GET = do_POST = _serve

            def log_message(self, *args):
                pass
        self.server = bind_browser_safe(lambda: ThreadingHTTPServer(("127.0.0.1", 0), Handler))
        self.server.daemon_threads = True
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class OptionsTests(unittest.TestCase):
    def test_a_routed_context_has_a_way_out_for_sockets_only_when_asked(self):
        plain, sockets = routed_context_options(), routed_context_options(sockets=True)
        self.assertTrue(plain["proxy"]["server"].endswith(".invalid:9"))
        self.assertEqual(plain["proxy"]["bypass"], "<-loopback>")
        self.assertEqual(sockets["proxy"]["bypass"], "<-loopback>,ws://*,wss://*")
        self.assertEqual({plain["service_workers"], sockets["service_workers"]}, {"block"})


@unittest.skipUnless(chromium_available(), NOT_INSTALLED)
class ClosingPageTests(unittest.TestCase):
    async def _visit(self, driver, url, known):
        await driver.visit(url, wait_ms=100, **known)

    async def _capture(self, driver, url, known):
        await driver.capture_requests(url, wait_ms=100, **known)

    async def _views(self, driver, url, known):
        async with driver.spa_views(url, wait_ms=100, **known) as views:
            await views.router.goto(views.page, url, 30_000)
            await asyncio.sleep(0.1)

    async def _probe(self, driver, url, known):
        async with driver.page_probe(url, probe_type=PageProbe, wait_ms=100, **known) as probe:
            await (await probe.context(LOGIN)).load(url)

    async def _isolation(self, driver, url, known):
        async with driver.page_probe(url, probe_type=IsolationProbe, wait_ms=100, **known) as probe:
            await (await probe.own_context(LOGIN)).own(url)

    async def _cross_site(self, driver, url, known):
        seen = await driver.cross_site_submit(
            attacker_url="http://localhost:1/a", victim_url=url, readback_url=url + "/after", victim_method="POST",
            form_fields={"a": "1", "submit": "1"}, cookie_name="session", cookie_value="x", cookie_domain="127.0.0.1")
        self.assertTrue(seen.submitted, seen.load_error)

    def test_no_write_of_a_closing_page_reaches_the_target(self):
        for way in (self._visit, self._capture, self._views, self._probe, self._isolation, self._cross_site):
            with self.subTest(way=way.__name__):
                target = _Target()
                self.addCleanup(target.close)

                async def go(way=way, target=target):
                    async with RunContext.create(allowed_hosts=["127.0.0.1"], gate_config={"active_enabled": True}) as run:
                        known = {"scope": ScopePolicy(allowed_hosts=frozenset({"127.0.0.1"})), "headers": LOGIN,
                                 "gate": run.gate, "run_context": run}
                        await way(PlaywrightDriver(launch_timeout_ms=60_000), target.base + "/page", known)
                    await asyncio.sleep(0.2)
                asyncio.run(go())
                self.assertIn("/page", {path for _, path in target.sent}, "the page was never opened")
                self.assertEqual([one for one in target.sent if one[1] == "/tick"], [])

    def test_the_page_of_the_cross_site_proof_never_runs_its_script(self):
        """That browser has a network, and going from one page to the next can let a held request out:
        the proof opens three pages, so none of them may make one."""
        from harness.browser_driver import _CrossSiteSubmit
        target, asked, handle = _Target(), [], _CrossSiteSubmit.handle_route
        self.addCleanup(target.close)

        async def noted(call, route, request):
            asked.append((request.method, request.url.removeprefix(target.base).partition("?")[0]))
            await handle(call, route, request)
        with mock.patch.object(_CrossSiteSubmit, "handle_route", noted):
            asyncio.run(self._cross_site(PlaywrightDriver(launch_timeout_ms=60_000), target.base + "/page", {}))
        self.assertEqual(asked, [("GET", "http://localhost:1/a"), ("POST", "/page"), ("GET", "/page/after")])
        self.assertEqual(target.sent, asked[1:])


if __name__ == "__main__":
    unittest.main()
