"""The clean twin's pages for browser_storage's script policy and service worker: look-alikes stay quiet, flaws confirm (P18b)."""
import unittest

from harness.testing_fixtures.chromium import NOT_INSTALLED, chromium_available
from harness.testing_fixtures.clean_twin_cases import GroupCases


class CleanTwinStorageScriptsTests(GroupCases, unittest.TestCase):
    group = "storage_scripts"

    def test_safe_pages_at_the_shipped_defaults(self):
        self.check_safe_pages_at_the_shipped_defaults()

    def test_safe_pages_with_every_active_check(self):
        # They send no content policy, or a weak one that has to be there for the page's own script to
        # run: csp reports that, correctly.
        self.check_safe_pages_with_every_active_check(without="csp")

    @unittest.skipUnless(chromium_available(), NOT_INSTALLED)
    def test_each_vulnerable_form_confirms_and_no_other_page_does(self):
        self.check_each_vulnerable_form()


if __name__ == "__main__":
    unittest.main()
