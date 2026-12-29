"""The clean twin's pages about sessions, names and identifiers, with validators.session_identity on."""
import unittest

from harness.testing_fixtures.clean_twin_cases import GroupCases


class CleanTwinIdentityTests(GroupCases, unittest.TestCase):
    group = "identity"

    def test_safe_pages_at_the_shipped_defaults(self):
        self.check_safe_pages_at_the_shipped_defaults()

    def test_safe_pages_with_every_active_check(self):
        # Its logins have no limit, and its registration takes any password and names a taken name.
        self.check_safe_pages_with_every_active_check(without="rate_limit auth_sequence")

    def test_each_vulnerable_form_confirms_and_no_other_page_does(self):
        self.check_each_vulnerable_form()


if __name__ == "__main__":
    unittest.main()
