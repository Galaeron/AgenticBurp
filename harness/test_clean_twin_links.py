"""The clean twin's links pages: safe forms stay quiet, vulnerable forms confirm (P01)."""
import unittest

from harness.testing_fixtures.clean_twin_cases import GroupCases


class CleanTwinLinksTests(GroupCases, unittest.TestCase):
    group = "links"


if __name__ == "__main__":
    unittest.main()
