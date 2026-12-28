"""validators.browser_messages on real pages: Chromium, a target on a loopback port, and our own
page at another origin. Each flaw is found, each look-alike is not, nothing leaves the target's
address, and a control or limit that is missing would show.
"""
import asyncio
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import urlsplit

from harness.browser_driver import PlaywrightDriver
from harness.browser_driver_router import _IdentityRouter
from harness.models import Finding, HttpExchange
from harness.run_context import RunContext, ScopePolicy
from harness.testing_fixtures import browser_pages as bp
from harness.testing_fixtures.chromium import NOT_INSTALLED, chromium_available
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.loopback_port import bind_browser_safe
from harness.validators import browser_messages_validator as bm

setUpModule, tearDownModule = module_temp_store()
_CHROMIUM = chromium_available()
LOGIN = {"Cookie": "session=c0ffee11"}
HTML = {"content-type": "text/html; charset=utf-8"}


class Target:
    """The target: `pages` by path. `sent` holds every request that reached it."""

    def __init__(self, pages: dict[str, str], headers: dict[str, str] | None = None):
        self.sent: list[tuple[str, str]] = []
        target, extra = self, headers or {}

        class Handler(BaseHTTPRequestHandler):
            def _serve(self) -> None:
                target.sent.append((self.command, self.path))
                path = urlsplit(self.path).path
                body, kind, status = pages.get(path, ""), "text/html; charset=utf-8", 200
                if path == "/account":
                    signed_in = "c0ffee11" in str(self.headers)
                    body, kind = bp.ACCOUNT if signed_in else "{}", "application/json"
                elif not body:
                    body = next((b for p, b in pages.items() if p.endswith("/*") and path.startswith(p[:-1])), "")
                    status = 200 if body else 404
                data = body.encode()
                self.send_response(status)
                for name, value in {"Content-Type": kind, "Content-Length": str(len(data)), **extra}.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_PUT = do_DELETE = _serve

            def log_message(self, *args) -> None:
                pass
        self.server = bind_browser_safe(lambda: ThreadingHTTPServer(("127.0.0.1", 0), Handler))
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]

    def __enter__(self) -> "Target":
        threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True).start()
        return self

    def __exit__(self, *exc) -> None:
        self.server.shutdown()
        self.server.server_close()


def leg(**kw) -> bm.BrowserMessagesValidator:
    """Generous times: a slow machine must not decide a verdict."""
    kw = {"page_seconds": 60.0, "wait_ms": 300, "driver": PlaywrightDriver(launch_timeout_ms=60_000), **kw}
    return bm.BrowserMessagesValidator(**kw)


async def check(leg, url: str, cls: str, *, headers=LOGIN, writes=False):
    async def go(ctx):
        leg.run_context = ctx
        return await leg.validate(
            Finding(vulnerability_class=cls, confidence=0.9, severity="high", summary="s", evidence="e",
                    suggested_test="t", basis="inferred"),
            HttpExchange(url=url, method="GET", request_headers=headers or {}, response_status=200,
                         response_headers=HTML, response_body="<html></html>"))
    async with RunContext.create(allowed_hosts=["127.0.0.1", "localhost"], gate_config={
            "active_enabled": True, "allow_mutating_replay": writes,
            "max_mutating_requests_per_finding": 20 if writes else 1}) as ctx:
        return await go(ctx)


class BrowserCase(unittest.TestCase):
    def setUp(self):
        self.went: list[str] = []
        real, went = _IdentityRouter._send, self.went

        async def noted(router, url, *args, **kw):
            went.append(url)
            return await real(router, url, *args, **kw)
        patcher = patch.object(_IdentityRouter, "_send", noted)
        patcher.start()
        self.addCleanup(patcher.stop)

    def judge(self, page: str, cls: str, address: str = "/page", *, host: str = "127.0.0.1", headers=LOGIN,
              answer_headers=None, writes=False, **kw):
        self.went.clear()
        path = "/items/*" if address.startswith("/items/") else urlsplit(address).path
        with Target({path: page}, answer_headers) as target:
            result = asyncio.run(check(leg(**kw), f"http://{host}:{target.port}{address}", cls, headers=headers,
                                       writes=writes))
            self.assertEqual({ScopePolicy.origin_of(u) for u in self.went} - {f"http://{host}:{target.port}"}, set(),
                             "a request left the target's address")
            self.assertEqual([m for m, _ in target.sent if m != "GET"], [], "a write reached the target")
            self.sent = list(target.sent)
        return result

    def loads(self, path: str = "/page") -> int:
        return sum(urlsplit(p).path == path for _, p in self.sent)


@unittest.skipUnless(_CHROMIUM, NOT_INSTALLED)
class MessageTests(BrowserCase):
    def assert_ran(self, result):
        self.assertEqual((result.status, result.finding_class), ("confirmed", "web_messaging"),
                         (result.summary, result.evidence))
        self.assertIn("ran script in http://", result.summary)
        self.assertEqual(result.mechanism_classes, ("web_messaging",))
        self.assertLessEqual(self.loads(), bm.LOADS_PER_PART)

    def test_handlers_that_take_any_origin(self):
        for name in ("no_check", "onmessage", "json_typed", "switch_eval", "goes_there", "bound_method"):
            with self.subTest(page=name):
                self.assert_ran(self.judge(bp.MESSAGE_FLAWS[name], "web_messaging"))

    def test_an_origin_check_by_contains_or_ends_with_is_a_flaw(self):
        self.assert_ran(self.judge(bp.MESSAGE_FLAWS["contains"], "postMessage"))
        ends, starts = r"agb[0-9a-f]+localhost:\d+", r"localhost\.agb[0-9a-f]+\.example:\d+"
        for name, sender in (("contains", ends), ("ends_with", ends), ("pattern_from_start", starts),
                             ("index_zero", starts), ("either", starts)):
            with self.subTest(page=name, host="localhost"):
                result = self.judge(bp.MESSAGE_FLAWS[name], "postMessage", host="localhost")
                self.assert_ran(result)
                self.assertRegex(result.evidence, rf"accepts http://{sender}, a name")

    def test_a_handler_that_cannot_be_read_is_no_verdict(self):
        for name, page in bp.MESSAGE_UNREAD.items():
            with self.subTest(page=name):
                result = self.judge(page, "web_messaging")
                self.assertEqual(result.status, "inconclusive", result.summary)
                self.assertRegex(result.summary, "cannot be read|was not found")

    def test_the_page_sees_the_functions_it_always_saw(self):
        page = bp._handler(
            "const seen = f => [f.name, f.length, /\\[native code\\]/.test(Function.prototype.toString.call(f))].join();\n"
            "console.log([Function.prototype.bind, addEventListener, fetch].map(seen).join(' '));\n"
            "console.log((function (a, b) { return this.x + a + b; }).bind({x: 1}, 2)(3));\n"
            "console.log(String(Object.keys(Function.prototype)));")

        async def go():
            with Target({"/page": page}) as target:
                url = f"http://127.0.0.1:{target.port}/page"
                async with PlaywrightDriver(launch_timeout_ms=60_000).page_probe(url, page_seconds=60, wait_ms=100) as p:
                    return (await (await p.context(None)).load(url)).console
        self.assertEqual(asyncio.run(go()), ["bind,1,true addEventListener,2,true fetch,1,true", "6", ""])

    def test_look_alikes_stay_unconfirmed(self):
        for name, page in bp.MESSAGE_SAFE.items():
            with self.subTest(page=name):
                result = self.judge(page, "web_messaging", host="localhost")
                self.assertEqual(result.status, "not_confirmed", (result.summary, result.evidence))
                self.assertIn("ran nothing", result.summary)

    def test_a_page_without_a_handler_is_sent_nothing(self):
        result = self.judge("<p>plain", "web_messaging")
        self.assertEqual((result.status, self.loads()), ("not_confirmed", 1))
        self.assertIn("no message handler", result.summary)

    def test_a_page_that_cuts_the_link_is_not_called_clean(self):
        result = self.judge(bp.MESSAGE_FLAWS["no_check"], "web_messaging",
                            answer_headers={"Cross-Origin-Opener-Policy": "same-origin"})
        self.assertEqual(result.status, "inconclusive", result.summary)

    def test_a_page_that_shows_the_marker_without_the_message_is_not_confirmed(self):
        # It keeps what it was sent and runs it at every later load: the control shows it too.
        page = bp._handler("const old = localStorage.getItem('html'); if (old) out.innerHTML = old;\n"
                           "addEventListener('message', e => { if (e.data.html.includes('onerror')) {\n"
                           "  localStorage.setItem('html', e.data.html); out.innerHTML = e.data.html; } });")
        result = self.judge(page, "web_messaging")
        self.assertEqual(result.status, "inconclusive", result.summary)
        self.assertIn("harmless message", result.summary)

    def test_a_page_that_runs_it_once_is_not_confirmed(self):
        page = bp._handler("addEventListener('message', async e => {\n"
                           "  if ((await (await fetch('/times')).text()) === 'first') out.innerHTML = e.data.html; });")
        served = {"n": 0}
        with Target({"/page": page}) as target:
            real = target.server.RequestHandlerClass._serve

            def once(handler):
                if handler.path != "/times":
                    return real(handler)
                served["n"] += 1
                body = b"first" if served["n"] <= 3 else b"later"
                handler.send_response(200)
                handler.send_header("Content-Length", str(len(body)))
                handler.end_headers()
                handler.wfile.write(body)
            target.server.RequestHandlerClass.do_GET = once
            result = asyncio.run(check(leg(), f"http://127.0.0.1:{target.port}/page", "web_messaging"))
        self.assertEqual(result.status, "inconclusive", result.summary)
        self.assertIn("fresh browser context", result.summary)

    def test_an_answer_with_the_users_data_is_low_and_names_fields_only(self):
        result = self.judge(bp.ANSWERS, "web_messaging")
        self.assertEqual((result.status, result.severity, result.severity_cap), ("confirmed", "low", "low"),
                         (result.summary, result.evidence))
        self.assertIn("user.email, user.plan", result.evidence)
        self.assertEqual(self.loads(), 2 + 2 * bm.ANSWER_REPEATS)
        for value in ("alice@shop.example", "gold-7731"):
            self.assertNotIn(value, json.dumps([result.summary, result.evidence, result.raw_output]))

    def test_an_answer_with_nothing_of_the_user_is_a_lead(self):
        self.assertEqual(self.judge(bp.ANSWERS_SIZE, "web_messaging").status, "supported")
        for nobody in ({}, {"X-Region": "c0ffee11"}):      # a header that is no login changes the answer
            self.assertNotEqual(self.judge(bp.ANSWERS, "web_messaging", headers=nobody).status, "confirmed")

    def test_a_message_that_reads_as_an_act_is_not_sent(self):
        page = bp._handler("addEventListener('message', e => { if (e.data.type === 'logout') fetch('/logout'); });")
        result = self.judge(page, "web_messaging")
        self.assertEqual(result.status, "inconclusive", result.summary)
        self.assertNotIn(("GET", "/logout"), self.sent)


@unittest.skipUnless(_CHROMIUM, NOT_INSTALLED)
class RequestPathTests(BrowserCase):
    ADDRESS = {"from_path": "/items/5", "from_hash": "/page#/item?id=5"}

    def test_a_write_with_the_login_that_goes_elsewhere(self):
        for name, page in bp.PATH_FLAWS.items():
            with self.subTest(page=name):
                result = self.judge(page, "client-side path traversal", self.ADDRESS.get(name, "/page?id=5"))
                self.assertEqual((result.status, result.finding_class), ("confirmed", "client_request_path"),
                                 (result.summary, result.evidence))
                self.assertIn("never sent", result.evidence)

    def test_the_write_is_held_even_when_the_run_may_write(self):
        result = self.judge(bp.PATH_FLAWS["marks_read"], "cspt", "/page?id=5", writes=True)
        self.assertEqual(result.status, "confirmed", result.summary)

    def test_a_read_or_a_request_without_the_login_is_a_lead(self):
        for name, page in bp.PATH_LEADS.items():
            with self.subTest(page=name):
                result = self.judge(page, "cspt", "/page?id=5")
                self.assertEqual(result.status, "supported", (result.summary, result.evidence))
        with self.subTest(page="a captured token the page does not send"):
            result = self.judge(bp.PATH_FLAWS["marks_read"], "cspt", "/page?id=5",
                                headers={"Authorization": "Bearer abc.def"})
            self.assertEqual(result.status, "supported", result.summary)

    def test_look_alikes_stay_unconfirmed(self):
        for name, page in bp.PATH_SAFE.items():
            with self.subTest(page=name):
                result = self.judge(page, "cspt", "/page?id=5")
                self.assertEqual(result.status, "not_confirmed", (result.summary, result.evidence))

    def test_a_page_whose_requests_go_elsewhere_anyway_is_not_confirmed(self):
        # It sends every value to both paths, plain ones too.
        page = bp._page(bp._ID + "for (const p of ['/api/items/', '/api/'])"
                                 " fetch(p + id.split('/').pop(), {method: 'POST'});")
        result = self.judge(page, "cspt", "/page?id=5")
        self.assertEqual(result.status, "inconclusive", result.summary)


@unittest.skipUnless(_CHROMIUM, NOT_INSTALLED)
class RedirectTests(BrowserCase):
    def test_the_page_goes_to_our_host(self):
        for name, page in bp.REDIRECT_FLAWS.items():
            with self.subTest(page=name):
                result = self.judge(page, "client-side redirect", "/page?next=/home&tab=1")
                self.assertEqual((result.status, result.finding_class), ("confirmed", "open_redirect"),
                                 (result.summary, result.evidence))
                self.assertIn("the query parameter 'next'", result.summary)
                self.assertIn("Left out: the query parameter 'tab'", result.evidence)

    def test_a_script_address_is_dom_xss_and_only_that(self):
        result = self.judge(bp.REDIRECT_TO_SCRIPT, "open_redirect", "/page?next=/home")
        self.assertEqual((result.status, result.finding_class, result.mechanism_classes),
                         ("confirmed", "dom_xss", ("dom_xss",)), (result.summary, result.evidence))

    def test_look_alikes_stay_unconfirmed(self):
        for name, page in bp.REDIRECT_SAFE.items():
            with self.subTest(page=name):
                result = self.judge(page, "open_redirect", "/page?next=/home")
                self.assertEqual(result.status, "not_confirmed", (result.summary, result.evidence))

    def test_a_page_that_goes_there_with_a_harmless_value_too_is_not_confirmed(self):
        page = bp._page(bp._NEXT + "const old = localStorage.getItem('to') || next;\n"
                        "if (/^https:/.test(old)) { localStorage.setItem('to', old); location = old; }")
        result = self.judge(page, "open_redirect", "/page?next=/home")
        self.assertEqual(result.status, "inconclusive", result.summary)
        self.assertIn("harmless", result.summary)


@unittest.skipUnless(_CHROMIUM, NOT_INSTALLED)
class DriverTests(BrowserCase):
    def test_only_the_probe_itself_may_open_our_page(self):
        """The target asks for our origin in every way a page can: nothing is answered or sent."""
        async def go():
            page = bp._handler(
                "addEventListener('message', async e => { let got = 'refused';\n"
                "  for (const u of [e.data, e.origin + '/']) {\n"
                "    try { got = await (await fetch(u, {mode: 'no-cors'})).type; } catch (_) { }\n"
                "    const f = document.createElement('iframe'); f.src = u; document.body.append(f); }\n"
                "  console.log('fetch ' + got); });")
            with Target({"/page": page}) as target:
                url = f"http://127.0.0.1:{target.port}/page"
                async with PlaywrightDriver(launch_timeout_ms=60_000).page_probe(
                        url, scope=ScopePolicy(allowed_hosts=frozenset({"127.0.0.1"})),
                        page_seconds=60, wait_ms=300) as probe:
                    context = await probe.context(None)
                    return await context.message(url, [probe.sender.url]), target.port
        seen, port = asyncio.run(go())
        self.assertIn("fetch refused", seen.console)
        self.assertEqual(seen.blocked_requests.count("a request to the harness's own page"), 4)
        self.assertEqual({urlsplit(u).port for u in self.went}, {port})

    def test_a_page_that_never_ends_costs_only_its_time_limit(self):
        async def go():
            with Target({"/page": "<script>for (;;) { }</script>"}) as target:
                return await check(leg(page_seconds=2.0), f"http://127.0.0.1:{target.port}/page", "web_messaging")
        result = asyncio.run(go())
        self.assertEqual(result.status, "inconclusive")
        self.assertIn("not finished within 2 s", result.summary)


if __name__ == "__main__":
    unittest.main()
