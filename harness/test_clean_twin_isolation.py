"""The clean twin's pages for browser_isolation: look-alikes stay quiet, flaws confirm (P18)."""
import unittest

from harness.testing_fixtures.chromium import NOT_INSTALLED, chromium_available
from harness.testing_fixtures.clean_twin_cases import GroupCases


class CleanTwinIsolationTests(GroupCases, unittest.TestCase):
    group = "isolation"

    def test_safe_pages_at_the_shipped_defaults(self):
        self.check_safe_pages_at_the_shipped_defaults()

    def test_safe_pages_with_every_active_check(self):
        # They send no framing or content policy, which csp reports, correctly: with one the browser
        # would refuse every frame, and the pages would no longer be safe for the reason they show.
        self.check_safe_pages_with_every_active_check(without="csp")

    @unittest.skipUnless(chromium_available(), NOT_INSTALLED)
    def test_each_vulnerable_form_confirms_and_no_other_page_does(self):
        self.check_each_vulnerable_form()


if __name__ == "__main__":
    unittest.main()
