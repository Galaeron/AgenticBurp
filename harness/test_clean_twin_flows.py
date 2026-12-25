"""The clean twin's flows pages: safe forms stay quiet, vulnerable forms confirm (P01)."""
import unittest

from harness.testing_fixtures.clean_twin_cases import GroupCases


class CleanTwinFlowsTests(GroupCases, unittest.TestCase):
    group = "flows"


if __name__ == "__main__":
    unittest.main()
