"""The clean twin's exposure pages: safe forms stay quiet, vulnerable forms confirm (P01)."""
import unittest

from harness.testing_fixtures.clean_twin_cases import GroupCases


class CleanTwinExposureTests(GroupCases, unittest.TestCase):
    group = "exposure"


if __name__ == "__main__":
    unittest.main()
