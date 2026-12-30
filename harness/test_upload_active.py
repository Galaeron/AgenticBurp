"""upload_active: a file the server runs. Practice targets only."""
import asyncio
import random
import unittest
from unittest import mock

from harness.models import HttpExchange
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.upload_runs import ask, context, in_process, writes
from harness.testing_fixtures.upload_server import World
from harness.validators import random_order, upload_active_validator
from harness.validators.page_language import page_language

setUpModule, tearDownModule = module_temp_store()
LEG = "upload_active"


class ActiveTests(unittest.TestCase):
    def test_a_file_the_server_runs_is_confirmed_and_removed(self):
        result, world, run = ask(LEG, "runs")
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertEqual(sorted(writes(world)), ["DELETE"] * 6 + ["POST"] * 6)
        self.assertEqual(result.impact_facts, {"code_execution": True})
        self.assertEqual(sorted(world.files), [1])
        self.assertEqual(run.gate.mutating_headroom(f"f-{LEG}", LEG)[1], 12)

    def test_look_alikes(self):
        for words in ("", "as_text", "refuses", "renames", "mixed"):
            with self.subTest(words=words):
                result, world, _ = ask(LEG, words)
                self.assertEqual(result.status, "not_confirmed", result.summary)
                self.assertNotIn("Lead", result.summary)
                self.assertEqual(sorted(world.files), [1])

    def test_a_server_that_works_out_every_file_is_not_confirmed(self):
        result, world, _ = ask(LEG, "runs_all")
        self.assertEqual(result.status, "not_confirmed", result.summary)
        self.assertEqual(sorted(world.files), [1])

    def test_a_file_that_stays_comes_first(self):
        result, world, _ = ask(LEG, "runs lying_delete")
        self.assertTrue(result.summary.startswith("LEFT CHANGED: http://127.0.0.1"), result.summary)
        self.assertEqual(len(world.files), 7)

    def test_not_a_practice_target_sends_nothing(self):
        result, world, _ = ask(LEG, "runs", practice=())
        self.assertEqual((result.status, world.log), ("skipped", []))
        self.assertIn("practice target", result.summary)

    def test_no_known_language_uploads_nothing(self):
        with mock.patch.object(upload_active_validator, "page_language", return_value=""):
            result, world, _ = ask(LEG, "runs")
        self.assertEqual((result.status, world.log), ("inconclusive", []))

    def test_a_server_that_runs_it_by_chance_is_not_confirmed(self):
        def confirmed(seeds, words):
            async def go():
                count = 0
                for seed in range(seeds):
                    chance = random.Random(seed)        # one generator: out_of_step draws until an order fits
                    with mock.patch.object(random_order.secrets, "SystemRandom", lambda chance=chance: chance):
                        count += (await in_process(LEG, words, seed)).status == "confirmed"
                return count
            return asyncio.run(go())
        self.assertEqual(confirmed(5, "runs"), 5)
        self.assertEqual(confirmed(300, "any_by_chance"), 0)

        async def always(attacks, controls):
            return True
        with mock.patch.object(upload_active_validator, "reads_follow", always):
            # Without the closing reads it would be, when all six files happen to fit: about once in 64.
            self.assertGreater(confirmed(300, "any_by_chance"), 1)


class LanguageTests(unittest.TestCase):
    def test_the_captures_name_it(self):
        def language(url, headers=None, **request):
            world = World()
            capture = HttpExchange(url=world.base + url, method="GET", request_headers=request, request_body="", response_status=200,
                                   response_headers=headers or {}, response_body="")
            return page_language(context(world, captures=[capture]), capture)
        for wanted, url, headers in (("php", "/a.php?x=1", {}), ("php", "/", {"X-Powered-By": "PHP/8.3"}), ("jsp", "/a.do", {}),
                                     ("jsp", "/", {"Set-Cookie": "JSESSIONID=1"}), ("aspx", "/a.aspx", {"X-Powered-By": "ASP.NET"}),
                                     ("asp", "/a.asp", {}), ("", "/", {}), ("", "/a.php", {"X-Powered-By": "ASP.NET"}),
                                     ("", "/?page=a.php", {})):
            with self.subTest(url=url, headers=headers):
                self.assertEqual(language(url, headers), wanted)


if __name__ == "__main__":
    unittest.main()
