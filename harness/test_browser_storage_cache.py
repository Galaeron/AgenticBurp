"""validators.browser_storage: account pages in the browser's cache after a logout, on real pages."""
import unittest

from harness.test_browser_storage import _CHROMIUM, PartCases, Target, run_check
from harness.testing_fixtures import storage_pages as sp
from harness.testing_fixtures.chromium import NOT_INSTALLED
from harness.testing_fixtures.fake_store import module_temp_store

setUpModule, tearDownModule = module_temp_store()


@unittest.skipUnless(_CHROMIUM, NOT_INSTALLED)
class PageTests(PartCases, unittest.TestCase):
    def test_the_account_shown_from_the_cache(self):
        self.flaws("cached")

    def test_nothing_of_the_account_in_the_cache(self):
        self.look_alikes("cached")

    def test_a_logout_that_answers_with_a_page_itself(self):
        """Nothing leads on to another address, so the first step back is the logout's own answer, which is not kept."""
        class Direct(sp.Shop):
            def _logout(self, token, came_from):
                super()._logout(token, came_from)
                return sp.Answer("<!doctype html><title>Bye</title><p>You are signed out.", headers=(("Cache-Control", "no-store"),))
        for flawed, kind, status in ((True, "plain", "confirmed"), (False, "no_store", "not_confirmed")):
            with self.subTest(kind=kind), Target(Direct(flawed)) as target:
                result = run_check(target, "cached", kind)
                self.assertEqual(result.status, status, result.summary)

    def test_each_proof_ends_what_it_signed_in(self):
        with Target(sp.Shop()) as target:
            result = run_check(target, "cached", "max_age")
            self.assertEqual(result.status, "confirmed", result.summary)
            self.assertEqual((target.shop.logins, target.shop.logouts), (9, 9))


if __name__ == "__main__":
    unittest.main()
