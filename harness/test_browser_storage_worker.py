"""validators.browser_storage: a stranger's script as the site's service worker, on real pages."""
import unittest
from unittest import mock

from harness import browser_driver_storage as driver
from harness.test_browser_storage import _CHROMIUM, PartCases
from harness.testing_fixtures import storage_pages as sp
from harness.testing_fixtures.chromium import NOT_INSTALLED
from harness.testing_fixtures.fake_store import module_temp_store

setUpModule, tearDownModule = module_temp_store()


@unittest.skipUnless(_CHROMIUM, NOT_INSTALLED)
class PageTests(PartCases, unittest.TestCase):
    def test_a_strangers_script_as_the_service_worker(self):
        self.flaws("worker")

    def test_a_worker_nobody_can_choose(self):
        with self.slow(answers=True) as asked:
            self.look_alikes("worker")
        self.assertEqual(set(asked), {1.0})      # nobody waits longer for a worker that cannot be ours

    @staticmethod
    def slow(*, answers: bool):
        """Workers that have not answered within a second; `answers`: they do when they get longer."""
        plain, asked = driver.TunnelContext.workers_say, []

        async def say(context, page, seconds=1.0):
            asked.append(seconds)
            said = await plain(context, page, min(seconds, 2.0))
            return said if answers and seconds > 1 else [{**one, "said": ""} for one in said]

        class Slow:
            def __enter__(self):
                self.patch = mock.patch.object(driver.TunnelContext, "workers_say", say)
                self.patch.start()
                return asked

            def __exit__(self, *_exc):
                self.patch.stop()
        return Slow()

    def test_a_worker_that_needs_longer_to_answer(self):
        for kind in sp.FLAWS["worker"]:
            with self.subTest(kind), self.slow(answers=True):
                self.assertEqual(self.judge("worker", kind, True)[0].status, "confirmed")

    def test_a_worker_with_our_script_that_never_answers_is_not_called_safe(self):
        for kind in sp.FLAWS["worker"]:
            with self.subTest(kind), self.slow(answers=False):
                result, _ = self.judge("worker", kind, True)
                self.assertEqual(result.status, "inconclusive", result.summary)
                self.assertIn("never answered", result.summary)


if __name__ == "__main__":
    unittest.main()
