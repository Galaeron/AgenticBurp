"""The clean twin's page of an application that promises one session an account."""
import unittest

from harness.testing_fixtures.clean_twin_cases import GroupCases


class CleanTwinOneSessionTests(GroupCases, unittest.TestCase):
    group = "one_session"

    def test_safe_pages_at_the_shipped_defaults(self):
        self.check_safe_pages_at_the_shipped_defaults()

    def test_safe_pages_with_every_active_check(self):
        # Its login has no limit.
        self.check_safe_pages_with_every_active_check(without="rate_limit")

    def test_each_vulnerable_form_confirms_and_no_other_page_does(self):
        self.check_each_vulnerable_form()


if __name__ == "__main__":
    unittest.main()
