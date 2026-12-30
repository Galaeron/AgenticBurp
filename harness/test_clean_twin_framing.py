"""The clean twin's pages for the desync checks: one server that cuts every request in the right place (P23)."""
import unittest

from harness.testing_fixtures.clean_twin_cases import GroupCases


class CleanTwinFramingTests(GroupCases, unittest.TestCase):
    group = "framing"

    def test_safe_pages_at_the_shipped_defaults(self):
        self.check_safe_pages_at_the_shipped_defaults()

    def test_safe_pages_with_every_active_check(self):
        self.check_safe_pages_with_every_active_check()


if __name__ == "__main__":
    unittest.main()
