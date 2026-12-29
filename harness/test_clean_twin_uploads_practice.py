"""The clean twin's pages that take a file, for the checks that run on practice targets only."""
import unittest

from harness.testing_fixtures.clean_twin_cases import GroupCases


class CleanTwinUploadPracticeTests(GroupCases, unittest.TestCase):
    group = "uploads_practice"

    def test_safe_pages_at_the_shipped_defaults(self):
        self.check_safe_pages_at_the_shipped_defaults()

    def test_safe_pages_with_every_active_check(self):
        self.check_safe_pages_with_every_active_check()

    def test_each_vulnerable_form_confirms_and_no_other_page_does(self):
        self.check_each_vulnerable_form()


if __name__ == "__main__":
    unittest.main()
