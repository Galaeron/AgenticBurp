"""The clean twin's value pages (code, options, directives): safe forms stay quiet, vulnerable forms confirm (P13)."""
import unittest

from harness.categories import finding_class
from harness.testing_fixtures.clean_twin_cases import GroupCases
from harness.testing_fixtures.clean_twin_run import run_twin


class CleanTwinValuesTests(GroupCases, unittest.TestCase):
    group = "values"

    def test_safe_pages_at_the_shipped_defaults(self):
        self.check_safe_pages_at_the_shipped_defaults()

    def test_safe_pages_with_every_active_check(self):
        self.check_safe_pages_with_every_active_check()

    def test_each_vulnerable_form_confirms_and_no_other_page_does(self):
        self.check_each_vulnerable_form()

    def test_a_link_preview_is_ssrf_for_every_active_check_together(self):
        """No check may take a fetch of any address in a text for a payload that ran."""
        out = run_twin(self, ["link-preview"], vulnerable=["link-preview"])
        self.assertEqual(out.problems, [])
        self.assertEqual({finding_class(label) for _page, _leg, label in out.confirmed}, {"ssrf"}, out.confirmed)


if __name__ == "__main__":
    unittest.main()
