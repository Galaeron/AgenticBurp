"""The clean twin's logins with listed accounts, with validators.password_checks on."""
import unittest

from harness.testing_fixtures.clean_twin_cases import GroupCases


class CleanTwinPasswordTests(GroupCases, unittest.TestCase):
    group = "passwords"

    def test_safe_pages_at_the_shipped_defaults(self):
        self.check_safe_pages_at_the_shipped_defaults()

    def test_safe_pages_with_every_active_check(self):
        # Its logins have no limit.
        self.check_safe_pages_with_every_active_check(without="rate_limit")

    def test_each_vulnerable_form_confirms_and_no_other_page_does(self):
        self.check_each_vulnerable_form()


if __name__ == "__main__":
    unittest.main()
