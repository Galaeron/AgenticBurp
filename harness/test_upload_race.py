"""validators.upload_depth: a forbidden upload that is served for a moment (upload_race)."""
from __future__ import annotations

import asyncio
import random
import re
import unittest
from unittest import mock

from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.upload_folder_server import FolderWorld, ask, in_process, unnamed
from harness.testing_fixtures.upload_runs import RESETTABLE, writes
from harness.validators import upload_race_validator
from harness.validators.upload_race_validator import UploadRaceValidator as Check, _Round

setUpModule, tearDownModule = module_temp_store()


class TheMoment(unittest.TestCase):
    def test_a_file_served_until_it_is_removed_is_confirmed(self):
        for words, removals in (("scans", 1), ("late", 4), ("scans at_root", 1)):
            with self.subTest(words=words):
                result, world, _ = ask(Check, words)
                self.assertEqual((result.status, result.severity_cap), ("confirmed", "medium"), result.summary)
                self.assertIn("CWE-367", result.summary)
                self.assertEqual((writes(world).count("POST"), writes(world).count("DELETE"), world.own_files()), (4, removals, []))
                for at in {path for _, path in world.log if path.endswith(".php")}:
                    self.assertLessEqual([path for _, path in world.log].count(at), 1 + 10 + 1 + 8 + 1)

    def test_look_alikes(self):
        for words, status, told in (
                ("checks", "not_confirmed", "no file ending in .php was served during its upload"), ("", "not_confirmed", "keeps a script and a page"),
                ("once", "not_confirmed", "one of 3 files"), ("scans own_folder", "inconclusive", "folder of its own"),
                ("scans renames", "inconclusive", "under the name it came with"), ("scans as_file", "inconclusive", "as a download"),
                ("refuses", "inconclusive", "refused a small text file")):
            with self.subTest(words=words):
                result, world, _ = ask(Check, words)
                self.assertEqual((result.status, world.own_files()), (status, []), result.summary)
                self.assertIn(told, result.summary)

    def test_a_refused_file_that_stays_is_named_first(self):
        for practice in (("127.0.0.1",), RESETTABLE):
            result, world, _ = ask(Check, "stays", practice=practice)
            self.assertEqual(result.status, "not_confirmed")
            self.assertRegex(result.summary, r"\ALEFT CHANGED: http://127\.0\.0\.1:\d+/site/up/probe-\w+\.php\. Lead")
            self.assertEqual((len(world.own_files()), writes(world).count("POST")), (1, 2))

    def test_every_file_that_stays_is_named_when_reads_fail(self):
        async def at_once(*_):
            return None
        with mock.patch.object(upload_race_validator.asyncio, "sleep", at_once):
            for words in ("stays", "late no_delete", "no_delete", "lying_delete", "moves no_delete"):
                for busy in (0.3, 0.04):
                    with self.subTest(words=words, busy=busy):
                        left, missing = asyncio.run(unnamed(Check, words, 40, busy))
                        self.assertEqual(missing, [])
                        if (words, busy) != ("stays", 0.3):      # there it ends before the first forbidden file
                            self.assertGreater(left, 0)

    def test_an_accepted_file_no_look_caught_is_found_under_the_name_the_answer_gives(self):
        for words, count in (("moves", 0), ("moves no_delete", 4)):      # the text and three scripts
            result, world, _ = ask(Check, words)
            left = world.own_files()
            self.assertEqual((result.status, len(left)), ("not_confirmed", count), result.summary)
            for at in left:
                self.assertIn(world.base + at, result.summary)

    def test_nothing_is_sent_elsewhere_or_without_the_gates(self):
        for more in ({"practice": ()}, {"practice": ("example.test",)}, {"captures": []}, {"gate": {"active_enabled": False}},
                     {"gate": {"allow_mutating_replay": False}}, {"gate": {"mutating_ceiling_by_check": {Check.name: 7}}}):
            result, world, _ = ask(Check, "scans", **more)
            self.assertEqual((result.status, world.log), ("skipped", []), more)

    def test_the_files_hold_words_only(self):
        seen: list[bytes] = []
        store = FolderWorld._forbidden

        def keep(self, number, at, data, answer):
            seen.append(data)
            return store(self, number, at, data, answer)
        with mock.patch.object(FolderWorld, "_forbidden", keep):
            ask(Check, "scans")
        self.assertEqual(len(seen), 3)
        for data in seen:
            self.assertTrue(re.fullmatch(rb"[a-z]{8} [a-z]{8}\n", data), data)

    def test_chance(self):
        async def go(words: str, seeds: int) -> int:
            count = 0
            for seed in range(seeds):
                random.seed(seed)
                count += (await in_process(Check, words, seed))[0].status == "confirmed"
            return count

        async def at_once(*_):
            return None
        with mock.patch.object(upload_race_validator.asyncio, "sleep", at_once):
            self.assertEqual(asyncio.run(go("stays mixed", 100)), 0)
            self.assertEqual(asyncio.run(go("mixed", 100)), 0)

    def test_the_reads_after_it_decide(self):
        """A file that is refused and kept is no race; without the reads after the upload it would look like one."""
        async def went(*_):
            return True
        with mock.patch.object(Check, "_went", went):
            self.assertEqual(ask(Check, "stays")[0].status, "confirmed")
        self.assertTrue(_Round(None, refused=True).forbidden)
        self.assertFalse(_Round(None).forbidden)


if __name__ == "__main__":
    unittest.main()
