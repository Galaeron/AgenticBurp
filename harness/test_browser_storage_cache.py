"""validators.browser_storage: account pages in the browser's cache after a logout, on real pages."""
import asyncio
import unittest
from types import SimpleNamespace

from harness.browser_driver_storage import TunnelContext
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


class LatePageTests(unittest.TestCase):
    """In a slow browser the page a logout leads to arrives while the check already goes on to its empty page."""

    def _to_empty(self, *answers: str) -> list[str]:
        done: list[str] = []

        class Page:
            async def goto(self, url, **kw):
                done.append(url)
                if len(answers) >= len(done) and answers[len(done) - 1]:
                    raise RuntimeError(answers[len(done) - 1])

            async def wait_for_load_state(self, state, **kw):
                done.append(state)
        context = TunnelContext(SimpleNamespace(empty_url="empty", page_seconds=1), None, None, None)
        self.done = done
        asyncio.run(context._to_empty(Page()))
        return done

    LATE = 'Page.goto: Navigation to "empty" is interrupted by another navigation to "/bye"'

    def test_the_step_is_made_again_once_that_page_is_there(self):
        self.assertEqual(self._to_empty(self.LATE), ["empty", "load", "empty"])

    def test_not_for_ever_and_not_for_another_error(self):
        with self.assertRaisesRegex(RuntimeError, "interrupted"):
            self._to_empty(*[self.LATE] * 9)
        self.assertEqual(self.done, ["empty", "load"] * 2 + ["empty"])
        with self.assertRaisesRegex(RuntimeError, "refused"):
            self._to_empty("refused")
        self.assertEqual(self.done, ["empty"])


if __name__ == "__main__":
    unittest.main()
