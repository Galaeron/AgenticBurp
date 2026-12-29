"""upload_two_kinds: a picture that is also a page. The real browser decides; a stand-in counts for the chance test."""
from __future__ import annotations

import asyncio
import random
import unittest
from unittest import mock

from harness.browser_driver import ExecutionObservation
from harness.testing_fixtures.chromium import NOT_INSTALLED, chromium_available
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.upload_runs import ask, in_process, writes
from harness.validators import random_order, upload_two_kinds_validator
from harness.validators.upload_two_kinds_validator import UploadTwoKindsValidator

setUpModule, tearDownModule = module_temp_store()
LEG = "upload_two_kinds"
COMPUTED = upload_two_kinds_validator.Computed


class Coin:
    """A browser that runs the script by chance, whatever it is shown."""

    def __init__(self, seed: int, at: list) -> None:
        self.chance, self.at = random.Random(seed), at

    async def visit(self, url, **_):
        line = self.at[0].result if self.chance.random() < 0.9 else ""
        return ExecutionObservation(url, console=[line], final_url=url)


class Elsewhere:
    """A browser that ends on another origin than it was sent to."""

    def __init__(self, at: list) -> None:
        self.at = at

    async def visit(self, url, **_):
        return ExecutionObservation(url, console=[self.at[0].result], final_url="http://files.test/x.html")


@unittest.skipUnless(chromium_available(), NOT_INSTALLED)
class InTheBrowser(unittest.TestCase):
    def test_a_picture_served_as_a_page_is_confirmed_and_removed(self):
        result, world, run = ask(LEG, "pages")
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertEqual(sorted(writes(world)), ["DELETE", "DELETE", "POST", "POST"])
        self.assertEqual(sorted(world.files), [1])
        self.assertEqual(run.gate.mutating_headroom(f"f-{LEG}", LEG)[1], 4)

    def test_look_alikes(self):
        for words in ("", "as_text", "as_download", "checks_name", "renames"):
            with self.subTest(words=words):
                result, world, _ = ask(LEG, words)
                self.assertEqual(result.status, "not_confirmed", result.summary)
                self.assertNotIn("Lead", result.summary)
                self.assertEqual(sorted(world.files), [1])

    def test_a_server_that_calls_everything_a_page_is_a_lead(self):
        result, world, _ = ask(LEG, "any_page")
        self.assertEqual(result.status, "not_confirmed")
        self.assertIn("Lead", result.summary)
        self.assertEqual(sorted(world.files), [1])


class WithoutABrowser(unittest.TestCase):
    def test_no_browser_is_not_tested_and_uploads_nothing(self):
        with mock.patch.object(upload_two_kinds_validator.browser_driver, "default_driver", return_value=None):
            result, world, _ = ask(LEG, "pages")
        self.assertEqual((result.status, writes(world)), ("inconclusive", []))

    def test_a_script_on_another_origin_is_no_finding(self):
        values: list = []
        with self._watched(values), mock.patch.object(UploadTwoKindsValidator, "driver", Elsewhere(values)):
            result, _, _ = ask(LEG, "pages")
        self.assertEqual(result.status, "not_confirmed")

    def test_a_browser_that_runs_it_by_chance_is_not_confirmed(self):
        async def always(attacks, controls):
            return True
        with mock.patch.object(upload_two_kinds_validator, "reads_follow", always):
            self.assertGreater(self._confirmed(20), 10)         # without the comparison it would be
        self.assertEqual(self._confirmed(300), 0)

    def _watched(self, values: list):
        def made():
            values[:] = [COMPUTED()]
            return values[0]
        return mock.patch.object(upload_two_kinds_validator, "Computed", made)

    def _confirmed(self, seeds: int) -> int:
        async def go() -> int:
            count = 0
            for seed in range(seeds):
                values: list = []
                with self._watched(values), mock.patch.object(UploadTwoKindsValidator, "driver", Coin(seed, values)), \
                        mock.patch.object(random_order.secrets, "SystemRandom", lambda: random.Random(seed)):
                    count += (await in_process(LEG, "pages", seed)).status == "confirmed"
            return count
        return asyncio.run(go())


if __name__ == "__main__":
    unittest.main()
