"""validators.upload_depth: what the checks share (upload_leg.py), and the place in an uploaded picture (upload_photo)."""
from __future__ import annotations

import asyncio
import random
import unittest
from unittest import mock

from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.upload_runs import RESETTABLE, ask, in_process, writes
from harness.validators import random_order, upload_photo_validator

setUpModule, tearDownModule = module_temp_store()
LEG = "upload_photo"


class TheWayBack(unittest.TestCase):
    """The shared half: what must be known before a file is sent, and what is said when one stays."""

    def test_nothing_starts_without_a_way_back(self):
        from harness.testing_fixtures.upload_server import World
        for captures in ([], [World().capture("DELETE", "/notes/7")], [World().capture("DELETE", "/files")],
                         [World().capture("DELETE", "/files?id=7")]):
            result, world, _ = ask(LEG, "keeps", captures=captures)
            self.assertEqual((result.status, world.log), ("skipped", []))
            self.assertIn("DELETE", result.summary)

    def test_a_resettable_target_may_keep_a_file_and_it_is_named(self):
        result, world, _ = ask(LEG, "", captures=[], practice=RESETTABLE)
        self.assertEqual(result.status, "not_confirmed")
        self.assertTrue(result.summary.startswith("LEFT CHANGED: http://127.0.0.1:"))
        self.assertEqual(writes(world), ["POST"])

    def test_a_file_that_stays_is_named_first(self):
        for word in ("no_delete", "lying_delete"):
            result, world, _ = ask(LEG, f"keeps {word}")
            self.assertTrue(result.summary.startswith("LEFT CHANGED: http://127.0.0.1:"), result.summary)
            self.assertIn("/files/2/probe-", result.summary)
            self.assertTrue(result.evidence.startswith("LEFT CHANGED"))

    def test_the_users_one_picture_is_never_deleted(self):
        result, world, _ = ask(LEG, "keeps one_picture")
        self.assertNotIn("DELETE", writes(world))
        self.assertNotEqual(result.status, "confirmed")
        self.assertIn("LEFT CHANGED", result.summary)

    def test_a_one_time_token_is_read_anew_for_each_file(self):
        result, world, _ = ask(LEG, "keeps token")
        self.assertEqual(result.status, "confirmed", result.summary)
        self.assertEqual(sorted(world.files), [1])

    def test_the_gates(self):
        for gate in ({"active_enabled": False}, {"allow_mutating_replay": False}, {"mutating_ceiling_by_check": {}},
                     {"mutating_ceiling_by_check": {LEG: 3}}):
            result, world, _ = ask(LEG, "keeps", gate=gate)
            self.assertEqual((result.status, world.log), ("skipped", []))

    def test_once_a_run_and_never_past_the_number_of_files(self):
        from harness.validators.upload_leg import UploadSettings
        result, world, _ = ask(LEG, "keeps", times=2)
        self.assertEqual((result.status, writes(world).count("POST")), ("skipped", 2))
        result, world, _ = ask(LEG, "keeps", options={"settings": UploadSettings(max_files=1)})
        self.assertEqual((result.status, writes(world)), ("inconclusive", ["POST", "DELETE"]))
        self.assertIn("max_files", result.summary)

    def test_the_numbers_have_an_end(self):
        from types import SimpleNamespace

        from harness.validators.upload_leg import UploadSettings
        wide = UploadSettings.of(SimpleNamespace(max_files=500, max_bytes=10**9, callback_timeout=900))
        self.assertEqual((wide.max_files, wide.max_bytes, wide.callback_timeout), (12, 65536, 60.0))
        self.assertEqual(UploadSettings.of(SimpleNamespace(max_files=True)).max_files, 12)


class ThePlace(unittest.TestCase):
    def test_a_picture_that_keeps_its_place_is_confirmed_and_removed(self):
        for words in ("keeps", "keeps renames"):
            result, world, run = ask(LEG, words)
            self.assertEqual((result.status, result.severity_cap), ("confirmed", "low"), result.summary)
            self.assertIn("CWE-1230", result.summary)
            self.assertEqual(sorted(writes(world)), ["DELETE", "DELETE", "POST", "POST"])
            self.assertEqual(sorted(world.files), [1])          # only the user's own is left
            self.assertEqual(run.gate.mutating_headroom(f"f-{LEG}", LEG)[1], 4)
            self.assertLessEqual(len(world.log), 34)

    def test_look_alikes(self):
        for words, status in (("", "not_confirmed"), ("keeps private", "not_confirmed"), ("refuses", "inconclusive"),
                              ("renames", "not_confirmed")):
            with self.subTest(words=words):
                result, world, _ = ask(LEG, words)
                self.assertEqual(result.status, status, result.summary)
                self.assertEqual(sorted(world.files), [1])

    def test_a_server_that_mixes_its_files_up_is_not_confirmed(self):
        async def once(attacks, controls):
            return True
        with mock.patch.object(upload_photo_validator, "reads_follow", once):
            self.assertGreater(self._confirmed("keeps mixed", 20), 10)       # without the comparison it would be
        self.assertEqual(self._confirmed("keeps mixed", 300), 0)

    def _confirmed(self, words: str, seeds: int) -> int:
        async def go() -> int:
            count = 0
            for seed in range(seeds):
                with mock.patch.object(random_order.secrets, "SystemRandom", lambda: random.Random(seed)):
                    count += (await in_process(LEG, words, seed)).status == "confirmed"
            return count
        return asyncio.run(go())


if __name__ == "__main__":
    unittest.main()
