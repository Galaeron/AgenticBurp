"""The clean twin's noisy pages: refusals that answer 200 stay quiet (P01).

These pages have no vulnerable form (test_clean_twin checks that only this group lacks them).
"""
import unittest

from harness.testing_fixtures.clean_twin_cases import GroupCases


class CleanTwinNoisyTests(GroupCases, unittest.TestCase):
    group = "noisy"

    def test_safe_pages_at_the_shipped_defaults(self):
        self.check_safe_pages_at_the_shipped_defaults()

    def test_safe_pages_with_every_active_check(self):
        self.check_safe_pages_with_every_active_check()


if __name__ == "__main__":
    unittest.main()
