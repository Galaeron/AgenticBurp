"""validators.browser_storage, the script policy, on real pages."""
import unittest

from harness.test_browser_storage import _CHROMIUM, PartCases, Target, run_check
from harness.testing_fixtures import storage_pages as sp
from harness.testing_fixtures.chromium import NOT_INSTALLED
from harness.testing_fixtures.fake_store import module_temp_store

setUpModule, tearDownModule = module_temp_store()


@unittest.skipUnless(_CHROMIUM, NOT_INSTALLED)
class PageTests(PartCases, unittest.TestCase):
    def test_a_policy_that_lets_an_injection_run(self):
        self.flaws("policy")

    def test_a_policy_that_holds(self):
        self.look_alikes("policy")

    def test_without_a_place_to_inject_it_stays_an_observation(self):
        with Target(sp.Shop()) as target:
            result = run_check(target, "policy", "wildcard", query="")
        self.assertEqual(result.status, "supported", result.summary)
        self.assertIn("would not stop", result.summary)
        self.assertIn("No place to inject was found", result.evidence)

if __name__ == "__main__":
    unittest.main()
