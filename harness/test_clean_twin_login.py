"""The clean twin's login pages: safe forms stay quiet, vulnerable forms confirm (P01)."""
import unittest

from harness.testing_fixtures.clean_twin_cases import GroupCases


class CleanTwinLoginTests(GroupCases, unittest.TestCase):
    group = "login"


if __name__ == "__main__":
    unittest.main()
