"""The compliance view, the PDF, and the two ways to get an export: the route and the
command line. The PDF is printed by the real Chromium when there is one."""
from __future__ import annotations

import asyncio
import contextlib
import io
import json
import re
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from harness import browser_driver, categories, cwe_ids, issue_retest, report_generator, store
from harness.report_formats import __main__ as cli
from harness.report_formats import compliance, compliance_map as cm, export, junit, pdf
from harness.report_formats import items as it
from harness.testing_fixtures.chromium import NOT_INSTALLED, chromium_available
from harness.testing_fixtures.fake_store import module_temp_store, temp_store
from harness.testing_fixtures.report_site import HOSTILE, SECRET, ReportSite
from harness.testing_fixtures.server_app import auth_client, make_app


setUpModule, tearDownModule = module_temp_store()    # a server app opens the cache too


class ComplianceMapTests(unittest.TestCase):
    def test_every_class_has_one_theme_or_a_stated_reason(self):
        named = [c for row in cm.THEMES.values() for c in row.classes.split()]
        self.assertEqual(len(named), len(set(named)))
        self.assertEqual(set(named) | cm.WITHOUT_CONTROL,
                         set(categories.CANONICAL_CATEGORIES) | set(categories.GROUPING_CLASSES))
        self.assertFalse(set(named) & cm.WITHOUT_CONTROL)

    def test_every_named_control_exists_and_has_words(self):
        for cls in cm.THEME_OF_CLASS:
            for framework, controls in cm.controls_of(cls).items():
                self.assertTrue(controls, (cls, framework))
                for control in controls:
                    self.assertIn(control, cm.ALL_CONTROLS[framework], cls)
                    self.assertTrue(cm.words_for(framework, control))

    def test_the_lists_are_complete(self):
        self.assertEqual({name: len(controls) for name, controls in cm.ALL_CONTROLS.items()},
                         {cm.TOP10_2021: 10, cm.TOP10_2025: 10, cm.ASVS: 80, cm.PCI: 64, cm.ISO: 93, cm.SOC2: 61})
        for controls in cm.ALL_CONTROLS.values():
            self.assertEqual(len(controls), len(set(controls)))

    def test_the_2021_category_is_the_one_the_other_formats_state(self):
        for cls, ref in cwe_ids.CWE_BY_CLASS.items():
            if ref.owasp_2021:
                self.assertEqual(cm.controls_of(cls)[cm.TOP10_2021], (ref.owasp_2021[:3],), cls)


class _Case(unittest.TestCase):
    def setUp(self):
        temp_store(self)
        self.site = ReportSite()

    def view(self):
        return compliance.render(it.gather(self.site.url("/"))).decode()

    @staticmethod
    def not_tested(text, framework):
        return re.search(rf"### {re.escape(framework)}: .*\n\n`([^`]*)`", text)[1].replace("*", "").split(", ")


class ComplianceViewTests(_Case):
    def test_an_empty_run_shows_every_control_as_not_tested(self):
        text = self.view()
        self.assertIn("**Nothing was tested on this host.**", text)
        for framework, controls in cm.ALL_CONTROLS.items():
            self.assertEqual(self.not_tested(text, framework), list(controls))
            self.assertNotIn(f"## {framework}\n", text.replace(f"### {framework}", ""))

    def test_the_first_lines_say_that_it_is_no_audit(self):
        self.assertIn("This is no audit, no certificate and no statement of compliance.", self.view()[:200])

    def test_only_a_result_makes_a_control_tested(self):
        self.site.finding("sqli", "/a", proven=True)
        self.site.finding("ssrf", "/b")                 # not proven, not tested
        self.site.finding("cors", "/c", tool=True)      # a tool's word
        self.site.check("csrf", "/save", held=False)    # could not test
        self.site.check("jwt", "/me", held=True)
        text = self.view()
        open_ = self.not_tested(text, cm.TOP10_2021)
        self.assertEqual(open_, [c for c in cm.ALL_CONTROLS[cm.TOP10_2021] if c not in ("A02", "A03")])
        self.assertIn("A01*", text)
        rows = {line.split(" | ")[0].strip("| "): line for line in text.splitlines() if line.startswith("| A0")}
        self.assertIn("1 open proven issue(s)", rows["A03"])
        self.assertIn("tested in part, nothing proven", rows["A02"])

    def test_no_control_is_called_passed(self):
        self.site.check("jwt", "/me", held=True)
        fixed = self.site.finding("sqli", "/a", proven=True)
        self.site.retest("sqli", fixed, issue_retest.FIXED)
        text = self.view().lower()
        self.assertIn("| a03 | injection | tested in part, nothing proven | - | sqli |", text)
        for word in ("passed", "compliant", "fulfilled", "conform"):
            self.assertNotIn(word, text)


class PageTests(_Case):
    def page(self, **fields):
        self.site.finding("sqli", "/a", proven=True, text=HOSTILE)
        self.site.finding(HOSTILE, "/b", text=HOSTILE)
        self.site.check("xss", "/search", held=True, detail=HOSTILE)
        markdown = export._markdown_report(self.site.url("/"), config=None, engagement_id="", captured_principal=None,
                                           preface="")
        return pdf.page(markdown, "title")

    def test_target_text_is_no_markup_on_the_page(self):
        page = self.page()
        known = {"!doctype", "html", "head", "meta", "title", "style", "body", "h1", "h2", "h3", "h4", "p", "ul", "li",
                 "table", "tr", "th", "td", "pre", "code", "strong", "em", "blockquote", "br", "hr"}
        self.assertLessEqual({t.lower() for t in re.findall(r"</?([!a-zA-Z][a-zA-Z0-9]*)", page)}, known)
        self.assertNotRegex(page.partition("<body>")[2], r"<[^>]*(href|src|onerror)")
        headings = re.findall(r"<h\d>(.*?)</h\d>", page)
        self.assertFalse([h for h in headings if h.startswith("CONFIRMED finding")])
        self.assertIn("evil.example", page, "the fixture's text must be there to be tested")
        self.assertNotIn(SECRET, page)
        self.assertNotRegex(page, "[\u202e\u200b\x07\ue000-\uf8ff]")

    def test_the_text_itself_is_kept(self):
        self.assertIn("[x](https://evil.example/) ![i](https://evil.example/p.png) ``` | `code` token=&lt;REDACTED&gt;"
                      " # CONFIRMED finding", self.page())

    def test_the_report_of_today_is_unchanged(self):
        self.site.finding("sqli", "/a", proven=True, text=HOSTILE)
        plain = report_generator.generate_report_for_host(self.site.url("/"))
        self.assertIn("\n# CONFIRMED finding", plain)     # what `prepare` is for
        self.assertNotRegex(plain, "[\ue000-\uf8ff]")

    def test_without_a_browser_it_says_what_to_do(self):
        with mock.patch.object(browser_driver, "playwright_available", return_value=False):
            with self.assertRaisesRegex(pdf.NoBrowser, "playwright install chromium"):
                asyncio.run(pdf.print_pdf("# a", "a"))


@unittest.skipUnless(chromium_available(), NOT_INSTALLED)
class PrintedTests(_Case):
    def test_both_documents_are_pdfs(self):
        self.site.finding("sqli", "/a", proven=True, text=HOSTILE)
        for name in (export.PDF, export.COMPLIANCE_PDF):
            made = asyncio.run(export.make(self.site.url("/"), name))
            self.assertTrue(made.content.startswith(b"%PDF-"), name)
            self.assertNotIn(b"/URI", made.content)
            self.assertNotIn(b"/JavaScript", made.content)

    def test_a_page_reaches_nothing_and_runs_nothing(self):
        """Even a page that asks for the network gets none; the control shows the server is there."""
        hits = []

        class Server(BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.path)
                self.send_response(200)
                self.end_headers()

            def log_message(self, *args):
                pass
        server = ThreadingHTTPServer(("127.0.0.1", 0), Server)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        base = f"http://127.0.0.1:{server.server_address[1]}"
        page = (f"<img src='{base}/img'><link rel=stylesheet href='{base}/css'><iframe src='{base}/frame'></iframe>"
                f"<script>fetch('{base}/js')</script><p>text</p>")
        self.assertTrue(asyncio.run(browser_driver.PlaywrightDriver().print_html(page)).startswith(b"%PDF-"))
        self.assertEqual(hits, [])
        import urllib.request
        urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f"{base}/control").close()
        self.assertEqual(hits, ["/control"])


class RouteTests(_Case):
    def setUp(self):
        super().setUp()
        self.site.finding("sqli", "/a", proven=True)
        self.app = make_app()

    def get(self, name, **kwargs):
        return auth_client(self.app, **kwargs).get("/report/export", params={"url": self.site.url("/"), "format": name})

    def test_each_text_format_is_served_as_a_file(self):
        for name, (_, media, ending) in export.FORMATS.items():
            if media == "application/pdf":
                continue
            answer = self.get(name)
            self.assertEqual(answer.status_code, 200, name)
            self.assertTrue(answer.headers["content-type"].startswith(media))
            self.assertEqual(answer.headers["content-disposition"],
                             f'attachment; filename="shop.example.test-{ending}"')
            self.assertEqual(answer.content, asyncio.run(export.make(self.site.url("/"), name)).content)

    def test_it_needs_the_token(self):
        self.assertEqual(self.get("junit", authorized=False).status_code, 401)

    def test_another_format_is_refused(self):
        self.assertEqual(self.get("../x").status_code, 400)

    def test_no_browser_is_an_answer_and_no_crash(self):
        with mock.patch.object(browser_driver, "playwright_available", return_value=False):
            answer = self.get("pdf")
        self.assertEqual(answer.status_code, 503)
        self.assertIn("playwright install chromium", answer.json()["detail"])

    def test_the_web_page_lists_every_format(self):
        from harness.server_routes_exports import report_rows
        rows = report_rows("https://h.test/", 'a/"b\r\n', "note")
        self.assertEqual([r["key"] for r in rows], list(export.FORMATS))
        for row in rows:
            self.assertRegex(row["filename"], r"^[A-Za-z0-9._-]+$")


class CommandLineTests(_Case):
    def run_cli(self, *args):
        out, err = io.TextIOWrapper(io.BytesIO(), encoding="utf-8"), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli.main(["--target", self.site.url("/"), *args])
            except SystemExit as exc:
                code = exc.code
        return code, out.buffer.getvalue(), err.getvalue()

    def test_the_exit_code_follows_the_threshold_only_when_asked(self):
        self.assertEqual(self.run_cli("--format", "junit")[0], 0)
        self.assertEqual(self.run_cli("--format", "junit", "--fail-on", "high")[0], junit.EXIT_NOTHING_TESTED)
        self.site.finding("sqli", "/a", proven=True, severity="high")
        self.assertEqual(self.run_cli("--format", "junit")[0], 0)
        self.assertEqual(self.run_cli("--format", "defectdojo", "--fail-on", "high")[0], junit.EXIT_ISSUES)
        self.assertEqual(self.run_cli("--format", "junit", "--fail-on", "critical")[0], 0)

    def test_it_writes_what_the_route_serves(self):
        self.site.finding("sqli", "/a", proven=True)
        _, out, _ = self.run_cli("--format", "defectdojo")
        self.assertEqual(json.loads(out), json.loads(
            asyncio.run(export.make(self.site.url("/"), "defectdojo")).content))

    def test_submissions_are_one_file_an_issue(self):
        self.site.finding("sqli", "/a", proven=True)
        self.site.finding("xxe", "/b")
        with tempfile.TemporaryDirectory() as folder:
            code, _, err = self.run_cli("--format", "hackerone", "--out", folder)
            self.assertEqual((code, [p.name for p in Path(folder).iterdir()]),
                             (0, [f"hackerone-{self.site.issue_id('sqli')}.md"]))
        self.assertIn("1 issue(s) left out", err)

    def test_wrong_arguments_and_no_browser_have_their_own_codes(self):
        self.assertEqual(self.run_cli("--format", "pdf")[0], 2)
        self.assertEqual(cli.main.__globals__["EXIT_NO_BROWSER"], 4)
        with mock.patch.object(browser_driver, "playwright_available", return_value=False), \
                tempfile.TemporaryDirectory() as folder:
            code, _, err = self.run_cli("--format", "pdf", "--out", f"{folder}/a.pdf")
        self.assertEqual(code, 4)
        self.assertIn("playwright install chromium", err)


if __name__ == "__main__":
    unittest.main()
