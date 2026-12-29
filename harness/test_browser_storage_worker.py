"""validators.browser_storage: a stranger's script as the site's service worker, on real pages."""
import unittest

from harness.test_browser_storage import _CHROMIUM, PartCases
from harness.testing_fixtures.chromium import NOT_INSTALLED
from harness.testing_fixtures.fake_store import module_temp_store

setUpModule, tearDownModule = module_temp_store()


@unittest.skipUnless(_CHROMIUM, NOT_INSTALLED)
class PageTests(PartCases, unittest.TestCase):
    def test_a_strangers_script_as_the_service_worker(self):
        self.flaws("worker")

    def test_a_worker_nobody_can_choose(self):
        self.look_alikes("worker")


if __name__ == "__main__":
    unittest.main()
