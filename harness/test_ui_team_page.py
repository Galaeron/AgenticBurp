"""The Team tab in a real browser, for the owner, a tester and a reader. Skipped without Chromium."""
from __future__ import annotations

import unittest

from harness import team_accounts
from harness.testing_fixtures.chromium import NOT_INSTALLED, chromium_available
from harness.testing_fixtures.live_harness import serving
from harness.testing_fixtures.team_world import ACME, BETA, MARK, NOBODY, SOON, TeamWorld, bearer


@unittest.skipUnless(chromium_available(), NOT_INSTALLED)
class TeamPageTests(TeamWorld, unittest.TestCase):
    def setUp(self):
        from playwright.sync_api import sync_playwright
        self.build_world()
        live = serving(self.server.app)
        self.address = live.__enter__()
        self.addCleanup(live.__exit__, None, None, None)
        playwright = sync_playwright().start()
        self.addCleanup(playwright.stop)
        self.browser = playwright.chromium.launch()
        self.addCleanup(self.browser.close)
        self.errors: list[str] = []

    def open(self, headers, tab="team"):
        page = self.browser.new_context().new_page()
        page.set_default_timeout(15_000)
        page.on("pageerror", lambda e: self.errors.append(str(e)))
        page.goto(self.address + "/ui")
        page.evaluate("t => sessionStorage.setItem('harness_ui_token', t)", headers["Authorization"][7:])
        page.reload()
        page.wait_for_selector("#tabs [data-tab=team]:visible")
        page.click(f"#tabs [data-tab={tab}]")
        return page

    def tabs(self, page):
        return set(page.eval_on_selector_all("#tabs .tab", "all => all.filter(b => b.offsetParent).map(b => b.dataset.tab)"))

    def test_each_role_sees_its_tabs_and_its_client(self):
        for headers, missing in ((self.reader, {"settings", "unsafe", "start"}), (self.tester, {"settings", "unsafe"}), (self.owner, set())):
            page = self.open(headers)
            page.wait_for_selector("#team-issues button")
            self.assertEqual(self.tabs(page), {"runs", "start", "agents", "settings", "tools", "unsafe", "team", "connection"} - missing)
            text = page.inner_text("body")
            self.assertEqual(page.locator("#team-audit").count(), int(headers is self.owner))
            if headers is not self.owner:
                for foreign in (MARK[BETA], MARK[NOBODY], BETA, NOBODY):
                    self.assertNotIn(foreign, text)
            for tab in ("runs", "agents", "tools"):     # they work for every role
                page.click(f"#tabs [data-tab={tab}]")
                page.wait_for_function("t => document.querySelector('#view-' + t).innerText.trim().length > 0", arg=tab)
                self.assertEqual(page.locator(f"#view-{tab} > .alert.bad").count(), 0, tab)
        self.assertEqual(self.errors, [])

    def test_two_testers_on_one_issue_and_the_owners_log(self):
        tina = bearer(team_accounts.add("tina", "tester", ["acme-2027"], SOON)[1])
        first, second = self.open(self.tester), self.open(tina)
        for page in (first, second):
            page.click("#team-issues button")
            page.wait_for_selector("#team-verdict")
        first.select_option("#team-verdict", "agreed")
        first.fill("#team-text", "<img src=x onerror=alert(1)>")
        first.click("#team-issue button:text-is('Judge')")
        first.wait_for_selector("#team-issue td:text('tom')")
        second.select_option("#team-verdict", "false_positive")
        second.click("#team-issue button:text-is('Judge')")
        second.wait_for_selector("#team-conflict")
        self.assertIn("tom", second.inner_text("#team-issue"))
        self.assertIn("<img src=x onerror=alert(1)>", second.inner_text("#team-issue"))
        self.assertEqual(second.locator("#team-issue img").count(), 0)
        owner = self.open(self.owner)
        owner.select_option("#team-host", ACME)
        owner.wait_for_selector("#team-audit td:text('tina')")
        self.assertIn("chain holds", owner.inner_text("#team-audit"))
        with owner.expect_download() as saved:
            owner.click("#team-audit >> text=Export")
        self.assertIn("team.change", open(saved.value.path(), encoding="utf-8").read())
        reader = self.open(self.reader)
        reader.click("#team-issues button")
        reader.wait_for_selector("#team-issue")
        self.assertEqual(reader.locator("#team-verdict").count(), 0)
        self.assertEqual(self.errors, [])


if __name__ == "__main__":
    unittest.main()
