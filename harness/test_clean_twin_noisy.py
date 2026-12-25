"""The clean twin's noisy pages: safe forms stay quiet, vulnerable forms confirm (P01)."""
import unittest

from harness.testing_fixtures.clean_twin_cases import GroupCases


class CleanTwinNoisyTests(GroupCases, unittest.TestCase):
    group = "noisy"


if __name__ == "__main__":
    unittest.main()
