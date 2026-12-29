"""validators.client_injection on real pages: Chromium and a target on a loopback port. Each flaw is
found under its own class, each look-alike is not, and nothing but page loads leaves the browser.
"""
import asyncio
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch
from urllib.parse import urlsplit

from harness.browser_driver import PlaywrightDriver
from harness.browser_driver_router import _IdentityRouter
from harness.models import Finding, HttpExchange
from harness.run_context import RunContext, ScopePolicy
from harness.test_browser_messages import HTML, LOGIN, Target
from harness.testing_fixtures import injection_pages as ip
from harness.testing_fixtures.chromium import NOT_INSTALLED, chromium_available
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.loopback_port import bind_browser_safe
from harness.validators import client_injection_validator as ci
from harness.validators.stored_xss_validator import LEFT_IN_RUN

setUpModule, tearDownModule = module_temp_store()
_CHROMIUM = chromium_available()


class Shop(Target):
    """A target whose /page holds `page`, with ?q= put in as the page says (injection_pages.render)."""

    def __init__(self, page: str, headers: dict[str, str] | None = None):
        self.sent: list[tuple[str, str]] = []
        shop, extra = self, headers or {}

        class Handler(BaseHTTPRequestHandler):
            def _serve(self) -> None:
                shop.sent.append((self.command, self.path))
                path = urlsplit(self.path).path
                body = (ip.render(page, self.path) if path == "/page"
                        else ip.render("{product}", self.path) if path == "/sum" else "")
                data = body.encode()
                self.send_response(200 if body else 404)
                for name, value in {"Content-Type": "text/html; charset=utf-8",
                                    "Content-Length": str(len(data)), **extra}.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = _serve

            def log_message(self, *args) -> None:
                pass
        self.server = bind_browser_safe(lambda: ThreadingHTTPServer(("127.0.0.1", 0), Handler))
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]


@unittest.skipUnless(_CHROMIUM, NOT_INSTALLED)
class InjectionCase(unittest.TestCase):
    CLASS = ""

    def judge(self, page: str, cls: str = "", address: str = "/page?q=red", *, answer_headers=None, left=(), **kw):
        """Generous times: a slow machine must not decide a verdict."""
        went: list[str] = []
        real = _IdentityRouter._send

        async def noted(router, url, *args, **rest):
            went.append(url)
            return await real(router, url, *args, **rest)
        leg = ci.ClientInjectionValidator(**{
            "page_seconds": 60.0, "wait_ms": 100, "driver": PlaywrightDriver(launch_timeout_ms=60_000), **kw})

        async def go(url: str):
            async with RunContext.create(allowed_hosts=["127.0.0.1"], gate_config={"active_enabled": True}) as run:
                leg.run_context = run
                setattr(run, LEFT_IN_RUN, list(left))
                return await leg.validate(
                    Finding(vulnerability_class=cls or self.CLASS, confidence=0.9, severity="high", summary="s",
                            evidence="e", suggested_test="t", basis="inferred"),
                    HttpExchange(url=url, method="GET", request_headers=LOGIN, response_status=200,
                                 response_headers=HTML, response_body="<html></html>"))
        with Shop(page, answer_headers) as shop, patch.object(_IdentityRouter, "_send", noted):
            result = asyncio.run(go(f"http://127.0.0.1:{shop.port}{address}"))
            self.assertEqual({ScopePolicy.origin_of(u) for u in went} - {f"http://127.0.0.1:{shop.port}"}, set(),
                             "a request left the target's address")
            self.assertEqual([m for m, _ in shop.sent if m != "GET"], [], "a write reached the target")
            self.sent = list(shop.sent)
        self.loads = sum(urlsplit(p).path == "/page" for _, p in self.sent)
        self.assertLessEqual(self.loads, ci.PROOF_LOADS + 6)
        return result

    def assert_confirmed(self, result, severity: str, cls: str = ""):
        cls = cls or self.CLASS
        self.assertEqual((result.status, result.finding_class, result.mechanism_classes, result.severity),
                         ("confirmed", cls, (cls,), severity), (result.summary, result.evidence))

    def assert_status(self, result, status: str):
        self.assertEqual(result.status, status, (result.summary, result.evidence))


class TemplateTests(InjectionCase):
    CLASS = ci.TEMPLATE

    def test_a_product_the_page_computes(self):
        for name, page in ip.TEMPLATE_FLAWS.items():
            with self.subTest(page=name):
                result = self.judge(page, "client-side template injection")
                self.assert_confirmed(result, "medium")
                self.assertIn("the query parameter 'q'", result.summary)
                self.assertEqual(self.loads, 2 + ci.PROOF_LOADS)

    def test_look_alikes_stay_unconfirmed(self):
        for name, page in ip.TEMPLATE_SAFE.items():
            with self.subTest(page=name):
                result = self.judge(page)
                # A calculator does show the product: a control stops it, not the first look.
                sums = name.startswith("calculator")
                self.assert_status(result, "inconclusive" if sums else "not_confirmed")
                if not sums:
                    self.assertEqual(self.loads, 1 if name == "no_library" else 2)
                    self.assertEqual("loads no library" in result.summary, name == "no_library")

    def test_a_product_the_server_computes_is_a_lead_that_names_ssti(self):
        for name, page in ip.TEMPLATE_SERVER.items():
            with self.subTest(page=name):
                result = self.judge(page)
                self.assert_status(result, "supported")
                self.assertIn("ssti", result.summary)


class PollutionTests(InjectionCase):
    CLASS = ci.POLLUTION

    def test_a_name_in_the_address_reaches_every_object(self):
        for name, page in ip.POLLUTION_FLAWS.items():
            with self.subTest(page=name):
                result = self.judge(page, "client-side prototype pollution")
                self.assert_confirmed(result, "medium")
                self.assertIn("not a way to use it", result.evidence)
                self.assertIn("the fragment of" if name == "fragment" else "the query of", result.summary)
                self.assertIn("With constructor" if name == "constructor_only" else "With __proto__", result.evidence)

    def test_a_flaw_in_the_fragment_sends_the_server_no_such_name(self):
        self.assert_confirmed(self.judge(ip.POLLUTION_FLAWS["fragment"]), "medium")
        self.assertEqual({p for _, p in self.sent if p.startswith("/page")}, {"/page?q=red"})

    def test_a_library_with_a_known_use_is_named_as_a_lead(self):
        page = ip._page("", "window.jQuery = {fn: {}};\n" + ip._PLAIN + "parse(location.search, {});")
        result = self.judge(page)
        self.assert_confirmed(result, "medium")
        self.assertIn("Lead: the page loads jQuery", result.evidence)

    def test_look_alikes_stay_unconfirmed(self):
        for name, page in ip.POLLUTION_SAFE.items():
            with self.subTest(page=name):
                self.assert_status(self.judge(page), "inconclusive" if name == "any_name" else "not_confirmed")


class ClobberingTests(InjectionCase):
    CLASS = ci.CLOBBERING

    def test_the_script_uses_our_element(self):
        for name, page in ip.CLOBBER_FLAWS.items():
            with self.subTest(page=name):
                result = self.judge(page, "DOM clobbering")
                self.assert_confirmed(result, "medium")
                self.assertIn("asked for that address" if name in ("script_address", "self_default")
                              else "put it into the page", result.evidence)

    def test_look_alikes_stay_unconfirmed(self):
        for name, page in ip.CLOBBER_SAFE.items():
            with self.subTest(page=name):
                result = self.judge(page)
                self.assert_status(result, "inconclusive" if name == "prefetches" else "not_confirmed")

    def test_the_element_alone_is_a_lead(self):
        for name, page in ip.CLOBBER_LEADS.items():
            with self.subTest(page=name):
                result = self.judge(page)
                self.assert_status(result, "supported")
                self.assertIn("did nothing visible", result.summary)

    def test_a_page_whose_script_reads_no_such_name_is_loaded_once(self):
        self.assert_status(self.judge(ip.MARKUP_FLAWS["form"][0]), "not_confirmed")
        self.assertEqual(self.loads, 1)


class MarkupTests(InjectionCase):
    CLASS = ci.MARKUP

    def test_a_form_a_frame_or_a_style_in_the_browsers_tree(self):
        for name, (page, what, severity) in ip.MARKUP_FLAWS.items():
            with self.subTest(page=name):
                result = self.judge(page, "HTML injection")
                self.assert_confirmed(result, severity)
                self.assertIn(what, result.summary)
                self.assertEqual(result.severity_cap, severity)

    def test_a_policy_that_stops_scripts_leaves_the_form(self):
        result = self.judge(ip._page("<div>{q}</div>"), answer_headers={"Content-Security-Policy": "script-src 'none'"})
        self.assert_confirmed(result, "medium")

    def test_harmless_markup_is_a_lead_with_what_passes(self):
        for name, passes in (("keeps_bold", "Passes: bold text."), ("loose_button", "Passes: bold text."),
                             ("markdown", "Passes: bold text, a link, an image.")):
            with self.subTest(page=name):
                result = self.judge(ip.MARKUP_LEADS[name])
                self.assert_status(result, "supported")
                self.assertEqual(result.evidence, passes)

    def test_where_scripts_pass_too_the_xss_checks_are_named(self):
        for name, check in (("everything", "dom_xss"), ("everything_from_server", "browser_xss")):
            with self.subTest(page=name):
                result = self.judge(ip.MARKUP_LEADS[name])
                self.assert_status(result, "supported")
                self.assertIn(check, result.summary)

    def test_look_alikes_stay_unconfirmed(self):
        for name, page in ip.MARKUP_SAFE.items():
            with self.subTest(page=name):
                self.assert_status(self.judge(page), "not_confirmed")

    def test_a_page_that_undoes_the_escaping_is_not_confirmed(self):
        page = ip.MARKUP_FLAWS["form"][0].replace("clean(q)", "clean(q.replace(/&lt;/g, '<').replace(/&gt;/g, '>'))")
        self.assert_status(self.judge(page), "inconclusive")

    def test_a_filter_that_drops_a_value_with_a_handler_is_asked_without_one(self):
        page = ip.MARKUP_FLAWS["form"][0].replace("innerHTML = clean(q)", "innerHTML = q.includes('onclick') ? '' : clean(q)")
        self.assert_confirmed(self.judge(page), "medium")

    def test_what_stored_xss_left_in_this_run_is_a_lead(self):
        page = ip._page("<ul><li><svg/onload=alert(123456*654321)></li></ul>")
        policy = {"Content-Security-Policy": "script-src 'none'"}
        left = ["<svg/onload=alert(123456*654321);console.log(123456*654321)>"]
        self.assert_status(self.judge(page, answer_headers=policy, left=left), "supported")
        self.assert_status(self.judge(page, answer_headers=policy), "not_confirmed")
        shown = ip._page("<input value='<svg/onload=alert(123456*654321)>'>")
        self.assert_status(self.judge(shown, left=left), "not_confirmed")


class AddressTests(InjectionCase):
    CLASS = ci.MARKUP

    def test_the_fragment_and_a_second_input(self):
        page = ip.MARKUP_FLAWS["form"][0]
        from_hash = page.replace(ip._READ_Q, "const q = decodeURIComponent(location.hash.slice(1));\n")
        result = self.judge(from_hash, address="/page")
        self.assert_confirmed(result, "medium")
        self.assertIn("the fragment of", result.summary)
        result = self.judge(page, address="/page?tab=1&q=red")
        self.assert_confirmed(result, "medium")
        self.assertIn("'q'", result.summary)

    def test_a_proof_that_does_not_fit_the_run_stays_a_lead(self):
        result = self.judge(ip.MARKUP_FLAWS["form"][0], max_pages=17)
        self.assert_status(result, "supported")
        self.assertIn("takes 16 page loads and this run has 15 left", result.summary)
        self.assertEqual(self.loads, 2)


if __name__ == "__main__":
    unittest.main()
