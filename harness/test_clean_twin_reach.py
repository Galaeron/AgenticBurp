"""The clean twin's pages that fetch an address, with validators.ssrf's checks of what the fetch reaches on. Both forms of these
pages do call our listener, so `ssrf` confirms them, rightly; nothing else may."""
import unittest

from harness.testing_fixtures.clean_twin import PAGES, pages
from harness.testing_fixtures.clean_twin_cases import GroupCases
from harness.testing_fixtures.clean_twin_run import run_twin
from harness.testing_fixtures.fake_model import OVER_CLAIMS


class CleanTwinReachTests(GroupCases, unittest.TestCase):
    group = "reach"

    def test_safe_pages_at_the_shipped_defaults(self):
        self.check_safe_pages_at_the_shipped_defaults()

    def test_safe_pages_reach_nothing(self):
        names = pages(self.group)
        self.quiet(names, run_twin(self, names, claims=OVER_CLAIMS["ssrf"]))

    def quiet(self, names, out):
        self.assertEqual(out.problems, [])
        self.assertEqual({(name, leg, label) for name, leg, label in out.confirmed}, {(name, "ssrf", "ssrf") for name in names})
        for name in names:
            # Every reach check gave a verdict: it was not left out for want of a call to our listener.
            self.assertLessEqual({"reach_metadata", "reach_services", "reach_protocols", "reach_filter"}, out.judged[name], name)

    def test_each_vulnerable_form_confirms_and_no_other_page_does(self):
        for name in pages(self.group):
            with self.subTest(page=name):
                leg, proves = PAGES[name].legs[0], PAGES[name].proves[0]
                out = run_twin(self, pages(self.group), vulnerable=[name], legs=PAGES[name].legs, claims={"ssrf", proves})
                self.assertEqual(out.problems, [])
                self.assertEqual({(page, by, label) for page, by, label in out.confirmed if label != "ssrf"}, {(name, leg, proves)})
                self.assertTrue(out.exported, "confirmed, but not exported as proven")

    def test_a_page_that_quotes_the_address_and_every_claim(self):
        """The other pages show less than this one: it stands for them, as every claim takes some 5,000 requests a page."""
        self.quiet(["region-check"], run_twin(self, ["region-check"]))


if __name__ == "__main__":
    unittest.main()
