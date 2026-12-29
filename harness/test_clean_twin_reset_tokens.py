"""The clean twin's pages about the tokens of a password reset, with P20's check and mailbox on."""
import unittest

from harness.testing_fixtures.clean_twin_cases import GroupCases


class CleanTwinResetTokensTests(GroupCases, unittest.TestCase):
    group = "reset_tokens"

    def test_safe_pages_at_the_shipped_defaults(self):
        self.check_safe_pages_at_the_shipped_defaults()

    def test_safe_pages_with_every_active_check(self):
        self.check_safe_pages_with_every_active_check()

    def test_each_vulnerable_form_confirms_and_no_other_page_does(self):
        self.check_each_vulnerable_form()


if __name__ == "__main__":
    unittest.main()
