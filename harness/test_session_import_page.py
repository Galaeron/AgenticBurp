"""The recorded-session part of the New run form, in a real browser against the real server:
upload, preview, choice, start. No credential of the recording is ever on the page, and text
of the recording is shown as text."""
import json
import tempfile
import unittest
from pathlib import Path

from harness.test_ui_page_browser import HOST, TOKEN, PageServer
from harness.testing_fixtures import session_recordings as rec
from harness.testing_fixtures.chromium import NOT_INSTALLED, chromium_available
from harness.testing_fixtures.session_recordings import row

BASE = f"https://{HOST}"
MARKUP = "<img src=x onerror=window.hit=1>"


@unittest.skipUnless(chromium_available(), NOT_INSTALLED)
class ImportPageTests(unittest.TestCase):
    def setUp(self):
        import shutil
        self.folder = Path(tempfile.mkdtemp(prefix="import_page_"))
        self.addCleanup(shutil.rmtree, self.folder, ignore_errors=True)
        self.server = PageServer(self.folder)
        self.addCleanup(self.server.kill)
        self.server.start()
        from playwright.sync_api import sync_playwright
        playwright = sync_playwright().start()
        self.addCleanup(playwright.stop)
        browser = playwright.chromium.launch()
        self.addCleanup(browser.close)
        self.page = browser.new_page()
        self.page.set_default_timeout(30_000)
        self.errors = []
        self.page.on("pageerror", lambda e: self.errors.append(str(e)))
        self.page.goto(self.server.base + "/ui")
        self.page.evaluate("t => sessionStorage.setItem('harness_ui_token', t)", TOKEN)
        self.page.goto(self.server.base + "/ui")
        self.page.click("#tabs button[data-tab=start]")

    def _files(self):
        def login(user):
            return [("Cookie", f"sid={rec.SID[user]}")]
        har = self.folder / "walk.har"
        har.write_bytes(rec.har([
            row(BASE + "/"), row(BASE + "/login", "POST", body=f"user=alice&password={rec.PASSWORD}",
                                 answer_headers=[("Set-Cookie", f"sid={rec.SID['alice']}; HttpOnly")]),
            row(BASE + "/me", headers=login("alice"), answer=MARKUP), row(BASE + "/other", headers=login("bob")),
            row("https://elsewhere.example/x")]))
        collection, environment = self.folder / "shop.json", self.folder / "environment.json"
        collection.write_bytes(rec.collection([{"request": {"url": "{{base}}/from-postman"}},
                                               {"request": {"url": "{{base}}/" + "{{" + MARKUP + "}}"}}]))
        environment.write_bytes(rec.environment({"base": BASE}))
        self.page.set_input_files("#import-files", [str(har), str(collection)])
        self.page.set_input_files("#import-environment", str(environment))

    def _assert_no_secret(self):
        html = self.page.evaluate("""() => document.documentElement.outerHTML
            + [...document.querySelectorAll('input, textarea')].map(e => e.value).join('\\n')
            + JSON.stringify(window.HarnessUI.S) + JSON.stringify({...sessionStorage, ...localStorage})""")
        for secret in rec.SECRETS:
            self.assertNotIn(secret, html)

    def test_a_recording_becomes_a_run(self):
        page = self.page
        self._files()
        page.click("#import-read")
        page.wait_for_selector("#import-use")
        text = page.inner_text("#import-preview")
        for wanted in ("5 of 7 recorded requests", "/from-postman", "elsewhere.example (1)", MARKUP + " (1)", "cookie sid ["):
            self.assertIn(wanted, text)
        self.assertIsNone(page.evaluate("() => window.hit || null"))
        self._assert_no_secret()
        names = page.locator("#import-preview table input[type=text]")
        names.nth(0).fill("alice")
        page.locator("#import-preview table input[type=checkbox]").nth(1).uncheck()
        page.click("#import-use")
        page.wait_for_selector("#import-in-use .alert")
        self.assertIn("4 requests on " + BASE + ", as anonymous, alice", page.inner_text("#import-in-use"))
        self._assert_no_secret()
        with page.expect_request(lambda r: r.method == "POST" and r.url.endswith("/investigate")) as sent:
            page.click("text=Start run")
        body = json.loads(sent.value.post_data)
        self.assertEqual(body["roles"], [{"role": "anonymous", "headers": {}},
                                         {"role": "user", "name": "alice", "headers": {"Cookie": f"sid={rec.SID['alice']}"}}])
        self.assertEqual([e["url"].removeprefix(BASE) for e in body["seed_exchanges"]], ["/", "/login", "/me", "/from-postman"])
        page.wait_for_selector("#run-body")
        self._assert_no_secret()
        # The next run does not start from it, and the form of the last run, which stays until the new one is drawn, says so.
        self.assertEqual(page.text_content("#import-in-use"), "")
        page.click("#tabs button[data-tab=start]")
        page.wait_for_selector("#import-read")
        self.assertEqual(page.inner_text("#import-in-use"), "")
        self.assertEqual(self.errors, [])

    def test_a_refusal_is_shown_and_another_target_does_not_use_the_recording(self):
        page = self.page
        page.click("#import-read")
        page.wait_for_selector("#import-preview .alert")
        self.assertIn("choose a recording first", page.inner_text("#import-preview"))
        self._files()
        page.click("#import-read")
        page.click("#import-use")
        page.wait_for_selector("#import-in-use .alert")
        started = []
        page.on("request", lambda r: started.append(r.url) if r.url.endswith("/investigate") else None)
        page.locator("#view-start input[type=text]").first.fill(f"https://{HOST}:8443/")
        page.click("text=Start run")
        page.wait_for_function("() => document.querySelector('#status').innerText.includes('read it again for this base URL')")
        self.assertEqual(started, [])


if __name__ == "__main__":
    unittest.main()
