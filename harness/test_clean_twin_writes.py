"""The clean twin's writes pages: safe forms stay quiet, vulnerable forms confirm (P01)."""
import unittest

from harness.testing_fixtures.clean_twin_cases import GroupCases


class CleanTwinWritesTests(GroupCases, unittest.TestCase):
    group = "writes"


if __name__ == "__main__":
    unittest.main()
