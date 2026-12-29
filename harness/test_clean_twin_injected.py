"""The clean twin's pages for client_injection: look-alikes stay quiet, flaws confirm (P17)."""
import unittest

from harness.testing_fixtures.chromium import NOT_INSTALLED, chromium_available
from harness.testing_fixtures.clean_twin_cases import GroupCases


class CleanTwinInjectedTests(GroupCases, unittest.TestCase):
    group = "injected"

    def test_safe_pages_at_the_shipped_defaults(self):
        self.check_safe_pages_at_the_shipped_defaults()

    def test_safe_pages_with_every_active_check(self):
        # They send no Content-Security-Policy, which csp reports, correctly (as test_clean_twin_messages).
        self.check_safe_pages_with_every_active_check(without="csp")

    @unittest.skipUnless(chromium_available(), NOT_INSTALLED)
    def test_each_vulnerable_form_confirms_and_no_other_page_does(self):
        self.check_each_vulnerable_form()


if __name__ == "__main__":
    unittest.main()
