"""The clean twin's injection pages: safe forms stay quiet, vulnerable forms confirm (P01)."""
import unittest

from harness.testing_fixtures.clean_twin_cases import GroupCases


class CleanTwinInjectionTests(GroupCases, unittest.TestCase):
    group = "injection"


if __name__ == "__main__":
    unittest.main()
