"""validators.upload_depth: a per-folder settings file among the uploads (upload_settings)."""
from __future__ import annotations

import asyncio
import random
import unittest
from unittest import mock

from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.upload_folder_server import FolderWorld, ask as ask_any, in_process, unnamed
from harness.testing_fixtures.upload_runs import RESETTABLE, writes
from harness.validators import random_order, upload_settings_validator
from harness.validators.upload_settings_validator import UploadSettingsValidator as Check

setUpModule, tearDownModule = module_temp_store()


async def _always(self, folder, extension, value):
    return folder.watched.got, ""


def ask(check, words="", **more):
    return ask_any(check, words, **{"practice": RESETTABLE, **more})


class SettingsFiles(unittest.TestCase):
    def test_a_folder_that_obeys_an_uploaded_file_is_confirmed_and_cleaned(self):
        for words in ("obeys", "obeys at_root", "obeys token"):
            with self.subTest(words=words):
                result, world, run = ask(Check, words)
                self.assertEqual(result.status, "confirmed", result.summary)
                self.assertIn("CWE-434", result.summary)
                self.assertIn("reset the target", result.evidence)
                self.assertEqual((writes(world).count("POST"), writes(world).count("DELETE"), world.own_files()), (7, 7, []))
                self.assertEqual(run.gate.mutating_headroom("f-upload_settings", "upload_settings")[1], 14)
                self.assertLessEqual(len(world.log), 120)        # nine states, eight reads each

    def test_a_delete_by_name_does_it_too(self):
        with mock.patch.object(FolderWorld, "captures", lambda self: [self.upload(), self.capture("DELETE", "/files/old.jpg", status=204)]):
            result, world, _ = ask(Check, "obeys")
        self.assertEqual((result.status, world.own_files()), ("confirmed", []), result.summary)

    def test_look_alikes(self):
        for words, status, told in (
                ("", "not_confirmed", "did not change the type"), ("any_name", "not_confirmed", "harmless name"),
                ("denied", "not_confirmed", "does not let it set a type"), ("no_dots", "not_confirmed", "refuses a file named"),
                ("obeys own_folder", "not_confirmed", "did not change the type"), ("obeys renames", "not_confirmed", "under the name"),
                ("refuses", "inconclusive", "refused a text file")):
            with self.subTest(words=words):
                result, world, _ = ask(Check, words)
                self.assertEqual((result.status, world.own_files()), (status, []), result.summary)
                self.assertIn(told, result.summary)

    def test_a_file_or_an_effect_that_stays_is_named_first_and_ends_the_check(self):
        for word in ("no_delete", "lying_delete", "sticky"):
            result, world, _ = ask(Check, f"obeys {word}")
            self.assertEqual(result.status, "not_confirmed")
            self.assertRegex(result.summary, r"\ALEFT CHANGED: http://127\.0\.0\.1:\d+/site/up/\.htaccess[.,]")
            self.assertEqual(writes(world).count("POST"), 2)

    def test_a_removal_that_cannot_be_seen_is_said(self):
        result, _, _ = ask(Check, "hidden")
        self.assertTrue(result.summary.startswith("REMOVAL NOT VERIFIED: .htaccess (uploaded to /files)"), result.summary)

    def test_a_target_that_cannot_be_put_back_gets_no_file(self):
        """Whatever the address answers: a server can hide a settings file that is there."""
        for words in ("obeys", "obeys hidden", "obeys hidden has_one", "obeys guarded", "obeys iis"):
            result, world, _ = ask(Check, words, practice=("127.0.0.1",))
            self.assertEqual((result.status, world.log), ("skipped", []), result.summary)
            self.assertIn("resettable", result.summary)

    def test_a_server_that_hides_its_settings_files(self):
        for words in ("obeys guarded", "obeys hidden", "obeys iis"):
            result, world, _ = ask(Check, words)
            self.assertEqual((result.status, world.own_files()), ("confirmed", []), result.summary)
            self.assertIn("reset the target", result.evidence)

    def test_a_result_that_is_no_finding_says_it_too(self):
        for words, said in (("denied", True), ("", True), ("no_dots", False)):
            self.assertEqual("reset the target" in ask(Check, words)[0].evidence, said, words)

    def test_without_a_captured_delete_one_file_goes_out_and_is_named(self):
        result, world, _ = ask(Check, "obeys", captures=[])
        self.assertEqual((result.status, writes(world)), ("not_confirmed", ["POST", "POST"]))
        self.assertTrue(result.summary.startswith("LEFT CHANGED: http://127.0.0.1:"), result.summary)

    def test_one_that_can_be_read_is_never_written_over(self):
        result, world, _ = ask(Check, "obeys has_one")
        self.assertEqual((result.status, world.disk["/site/up/.htaccess"][1]), ("inconclusive", b"Options -Indexes\n"))

    def test_nothing_is_sent_elsewhere_or_without_the_gates(self):
        for more in ({"practice": ()}, {"practice": ("example.test",)}, {"gate": {"active_enabled": False}},
                     {"gate": {"allow_mutating_replay": False}}, {"gate": {"mutating_ceiling_by_check": {Check.name: 13}}}):
            result, world, _ = ask(Check, "obeys", **more)
            self.assertEqual((result.status, world.log), ("skipped", []), more)

    def test_the_file_makes_nothing_run(self):
        seen: list[bytes] = []
        store = FolderWorld._store

        def keep(self, headers, body):
            seen.append(body)
            return store(self, headers, body)
        with mock.patch.object(FolderWorld, "_store", keep):
            ask(Check, "obeys")
        self.assertEqual(len(seen), 7)
        for body in seen:
            self.assertNotRegex(body.lower(), rb"handler|php|cgi|exec|script|<\?")

    def test_every_file_that_stays_is_named_when_reads_fail(self):
        for words in ("obeys no_delete", "obeys lying_delete", "no_delete", "any_name no_delete", "obeys own_folder no_delete"):
            for busy in (0.3, 0.04):
                with self.subTest(words=words, busy=busy):
                    left, missing = asyncio.run(unnamed(Check, words, 40, busy))
                    self.assertEqual(missing, [])
                    self.assertGreater(left, 0)

    def test_settings_that_show_in_some_reads_only_are_a_lead(self):
        async def go(words: str, seeds: int) -> tuple[int, int, int]:
            """(confirmed, leads for this reason, runs that left a file)"""
            count = leads = left = 0
            for seed in range(seeds):
                with mock.patch.object(random_order.secrets, "SystemRandom", return_value=random.Random(seed)):
                    result, world = await in_process(Check, words, seed, practice=RESETTABLE)
                count += result.status == "confirmed"
                leads += "in some reads only" in result.summary
                left += bool(world.own_files()) or "LEFT CHANGED" in result.summary
            return count, leads, left

        async def at_once(*_):
            return None
        for words, seeds in (("any_name half", 300), ("obeys half", 100), ("any_name half iis", 100)):
            with mock.patch.object(upload_settings_validator.asyncio, "sleep", at_once):
                confirmed, leads, left = asyncio.run(go(words, seeds))
            self.assertEqual((confirmed, left), (0, 0), words)
            self.assertGreater(leads, seeds * 0.9, words)
        with mock.patch.object(upload_settings_validator, "READ_REPEATS", 1):       # the repeats decide it
            self.assertGreater(asyncio.run(go("any_name half", 300))[0], 0)

    def test_a_server_that_mixes_its_files_up(self):
        """Where any file is served for any other the parameter still follows the settings file only; the control needs its own."""
        async def go(words: str, seeds: int) -> int:
            count = 0
            for seed in range(seeds):
                with mock.patch.object(random_order.secrets, "SystemRandom", return_value=random.Random(seed)):
                    count += (await in_process(Check, words, seed, practice=RESETTABLE))[0].status == "confirmed"
            return count
        self.assertEqual(asyncio.run(go("any_name mixed", 200)), 0)
        with mock.patch.object(Check, "_harmless", _always):        # without the control it would be
            self.assertGreater(asyncio.run(go("any_name", 5)), 4)


if __name__ == "__main__":
    unittest.main()
