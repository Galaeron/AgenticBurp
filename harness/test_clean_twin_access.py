"""The clean twin's access pages: safe forms stay quiet, vulnerable forms confirm (P01)."""
import unittest

from harness.testing_fixtures.clean_twin_cases import GroupCases


class CleanTwinAccessTests(GroupCases, unittest.TestCase):
    group = "access"


if __name__ == "__main__":
    unittest.main()
