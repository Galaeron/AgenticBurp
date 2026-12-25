"""Relative links resolve as in a browser: against the page's `<base href>`, and against the
address a redirect ended at. Through crawler.crawl and build_engagement."""
from __future__ import annotations

import asyncio
import unittest
from urllib.parse import urlsplit

from harness import crawler
from harness.document_base import document_base
from harness.feature_workflow import extract_forms, extract_links
from harness.testing_fixtures.fake_run import make_run
from harness.testing_fixtures.loopback_app import LoopbackApp

_PAGE = ("<html><head>{head}</head><body><a href='people'>People</a><script src='static/app.js'></script>"
         "<img src='thumb?file=a.png'><form method='post' action='save'><input name='q' value='1'></form>"
         "<form method='get'><input name='s'></form></body></html>")


def _site(pages, redirects=()):
    """`pages` {path: body}; `redirects` {path: location}."""
    moved = dict(redirects)

    def handler(method, path, headers, body):
        path = urlsplit(path).path
        if path in moved:
            return 302, {"Location": moved[path]}, ""
        if path not in pages:
            return 404, {}, "<html><body>no such page</body></html>"
        script = path.endswith(".js")
        return 200, {"Content-Type": "text/javascript" if script else "text/html"}, pages[path]
    return LoopbackApp(handler)


class CrawlTests(unittest.TestCase):
    def crawl(self, app, start):
        async def go():
            async with make_run() as run:
                return await crawler.crawl(app.base + start, allowed_hosts=["127.0.0.1"], max_depth=2,
                                           max_pages=30, run_context=run)
        with app:
            result = asyncio.run(go())
            self.asked = {urlsplit(p).path for _m, p, _b in app.sent}
            self.origin = app.base
        return result

    def _expect(self, result, folder):
        self.assertIn(f"{folder}people", self.asked)
        self.assertIn(f"{folder}static/app.js", self.asked)
        self.assertIn("/api/from-the-script", result.endpoints)
        self.assertIn(f"{folder}thumb?file=a.png", result.endpoints)
        self.assertIn(f"{self.origin}{folder}save", {f.action for f in result.forms})

    def _pages(self, page, folder, head=""):
        return {page: _PAGE.format(head=head), f"{folder}people": "<html><body>all</body></html>",
                f"{folder}static/app.js": 'fetch("/api/from-the-script")'}

    def test_base_href(self):
        for head, folder in (("<base href='/portal/'>", "/portal/"), ('<BASE target="_top" HREF="/">', "/"),
                             ("<base href=../up/>", "/up/")):
            with self.subTest(head):
                result = self.crawl(_site(self._pages("/deep/start", folder, head)), "/deep/start")
                self._expect(result, folder)
                # The form without an action still goes to the page.
                self.assertIn(f"{self.origin}/deep/start", {f.action for f in result.forms})

    def test_a_redirect(self):
        result = self.crawl(_site(self._pages("/docs/", "/docs/"), {"/docs": "/docs/"}), "/docs")
        self._expect(result, "/docs/")

    def test_a_page_without_either_is_read_as_before(self):
        result = self.crawl(_site(self._pages("/deep/start", "/deep/")), "/deep/start")
        self._expect(result, "/deep/")
        self.assertNotIn("/people", self.asked)

    def test_a_base_on_another_host_is_not_followed(self):
        result = self.crawl(_site(self._pages("/deep/start", "/deep/", "<base href='http://cdn.invalid/'>")),
                            "/deep/start")
        self.assertNotIn("/deep/people", self.asked)
        self.assertEqual({f.action for f in result.forms}, {f"{self.origin}/deep/start"})


class EngagementTests(unittest.TestCase):
    def test_the_engagement_reaches_the_page_and_the_script(self):
        from harness.engagement_builder import build_engagement
        from harness.role_crawl import RoleSession
        from harness.testing_fixtures.fake_store import temp_store
        from harness import global_throttle
        temp_store(self)
        stats = global_throttle.throttle.stats()
        self.addCleanup(global_throttle.configure, stats["rate_per_second"] if stats["enabled"] else 0.0,
                        stats["burst"] if stats["enabled"] else None)
        global_throttle.configure(0)
        pages = CrawlTests()._pages("/deep/start", "/portal/", "<base href='/portal/'>")
        pages["/"] = "<html><body><a href='/deep/start'>Start</a></body></html>"
        with _site(pages) as app:
            asyncio.run(build_engagement(app.base + "/", roles=[RoleSession("anonymous", {})],
                                         allowed_hosts=["127.0.0.1"], discovery_max_probes=60))
            asked = {urlsplit(p).path for _m, p, _b in app.sent}
        self.assertLessEqual({"/portal/people", "/portal/static/app.js", "/api/from-the-script"}, asked)


class DocumentBaseTests(unittest.TestCase):
    def test_what_counts_as_a_base(self):
        page = "http://a.test/x/y"
        for body, base in (("", page), ("<p>no base</p>", page), ("<!-- <base href='/c/'> --><p>", page),
                           ("<base target=_blank>", page), ("<base href='javascript:1'>", page),
                           ("<base href='/one/'><base href='/two/'>", "http://a.test/one/"),
                           ("<basefont href='/f/'>", page), ("<base href='/a&amp;b/'>", "http://a.test/a&b/")):
            with self.subTest(body):
                self.assertEqual(document_base(body, page), base)

    def test_a_long_hostile_head_is_read_fast(self):
        import time
        began = time.monotonic()
        document_base("<base " * 40_000, "http://a.test/")
        document_base("<!--" * 50_000 + "<base", "http://a.test/")
        self.assertLess(time.monotonic() - began, 5)

    def test_the_form_reader_uses_it(self):
        body = _PAGE.format(head="<base href='/b/'>")
        self.assertEqual([f.action for f in extract_forms(body, "http://a.test/x/y")],
                         ["http://a.test/b/save", "http://a.test/x/y"])
        self.assertEqual(extract_links(body, "http://a.test/x/y"), ["http://a.test/b/people"])


if __name__ == "__main__":
    unittest.main()
