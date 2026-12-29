"""validators.upload_depth: an archive whose entry leaves its folder (upload_archive)."""
from __future__ import annotations

import asyncio
import io
import random
import tarfile
import unittest
import zipfile
from unittest import mock

from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.upload_folder_server import FolderWorld, ask, in_process, unnamed
from harness.testing_fixtures.upload_runs import RESETTABLE, writes
from harness.validators import random_order
from harness.validators.upload_archive_validator import UploadArchiveValidator as Check, _Unpacked
from harness.validators.upload_leg import UploadSettings

setUpModule, tearDownModule = module_temp_store()


def _ask(words: str, **more):
    return ask(Check, words, **{"practice": RESETTABLE, **more})


class ArchivePaths(unittest.TestCase):
    def test_an_entry_that_climbs_is_confirmed(self):
        for words, uploads in (("unzips climbs", 8), ("untars climbs", 9), ("unzips untars climbs zip_safe", 10), ("unzips climbs own", 8), ("unzips climbs own_folder", 8),
                               ("unzips climbs renames", 8)):
            with self.subTest(words=words):
                result, world, run = _ask(words + " tidy")
                self.assertEqual(result.status, "confirmed", result.summary)
                self.assertIn("CWE-22", result.summary)
                self.assertEqual((writes(world).count("POST"), writes(world).count("DELETE"), world.own_files()), (uploads, uploads, []))
                self.assertEqual(run.gate.mutating_headroom("f-upload_archive", "upload_archive")[1], 2 * uploads)
                self.assertLessEqual(len(world.log), 110)

    def test_what_stays_is_named_first_with_every_address(self):
        for more in ({}, {"captures": []}):
            result, world, _ = _ask("unzips climbs", **more)
            self.assertEqual(result.status, "confirmed", result.summary)
            self.assertTrue(result.summary.startswith("LEFT CHANGED: http://127.0.0.1:"), result.summary)
            left = world.own_files()
            self.assertEqual(sum(at.startswith("/site/probe-") for at in left), 4)
            for at in left:
                self.assertIn(at, result.summary)

    def test_look_alikes(self):
        for words, status, told in (
                ("", "inconclusive", "no entry"), ("unzips", "not_confirmed", "did not land"), ("unzips strict", "not_confirmed", "did not land"),
                ("unzips everywhere", "not_confirmed", "the control without it did too"), ("unzips climbs at_root", "inconclusive", "root of the site"),
                ("unzips climbs own own_folder", "inconclusive", "another one for each archive"), ("refuses", "inconclusive", "refused a small ZIP")):
            with self.subTest(words=words):
                result, world, _ = _ask(words + " tidy")
                self.assertEqual((result.status, world.own_files()), (status, []), result.summary)
                self.assertIn(told, result.summary)

    def test_an_entry_nobody_saw_again_is_said(self):
        result, _, _ = _ask("unzips silent tidy")
        self.assertRegex(result.summary, r"\ALEFT CHANGED: probe-\w+\.txt, one level above the folder of probe-\w+\.zip if ")
        self.assertEqual(result.status, "not_confirmed")

    def test_every_file_that_stays_is_named_when_reads_fail(self):
        for words in ("unzips climbs", "untars climbs", "unzips everywhere", "untars links", "unzips climbs own", "unzips climbs no_delete",
                      "untars everywhere links"):
            for busy in (0.3, 0.04):
                with self.subTest(words=words, busy=busy):
                    left, missing = asyncio.run(unnamed(Check, words, 40, busy))
                    self.assertEqual(missing, [])
                    self.assertGreater(left, 0)

    def test_an_entry_is_named_until_reads_show_what_became_of_it(self):
        plain = _ask("")[0].summary         # stored, and not unpacked as far as reads can tell
        self.assertRegex(plain, r"\ALEFT CHANGED: probe-\w+\.txt, from probe-\w+\.zip if the application unpacked it, probe-\w+\.txt, from "
                                r"probe-\w+\.tar if the application unpacked it\. Not tested")
        for words in ("refuses", "unzips strict tidy", "untars strict tidy"):        # refused; a link that is not made
            self.assertNotIn("one level above", _ask(words)[0].summary, words)
        self.assertNotIn("LEFT CHANGED", _ask("refuses")[0].summary)

    def test_an_archive_that_never_went_out_is_not_named(self):
        result, world, _ = _ask("unzips untars climbs tidy", options={"settings": UploadSettings(max_files=1)})
        self.assertEqual((writes(world).count("POST"), result.status), (1, "inconclusive"))
        self.assertNotIn("LEFT CHANGED", result.summary)

    def test_a_link_in_a_tar_is_a_lead(self):
        result, world, _ = _ask("untars links tidy")
        self.assertEqual((result.status, world.own_files()), ("not_confirmed", []))
        self.assertIn("symbolic link", result.summary)
        self.assertNotIn("symbolic link", _ask("untars tidy")[0].summary)

    def test_only_a_target_that_can_be_put_back_and_with_the_gates(self):
        for more in ({"practice": ("127.0.0.1",)}, {"practice": ()}, {"practice": [{"host": "example.test", "resettable": True}]},
                     {"gate": {"active_enabled": False}}, {"gate": {"allow_mutating_replay": False}},
                     {"gate": {"mutating_ceiling_by_check": {Check.name: 15}}}):
            result, world, _ = _ask("unzips climbs", **more)
            self.assertEqual((result.status, world.log), ("skipped", []), more)

    def test_the_entries_stay_small_and_near(self):
        seen: list[tuple[str, int]] = []
        store = FolderWorld._unpack

        def keep(self, number, at, data):
            if at.endswith(".zip"):
                seen.extend((i.filename, i.file_size) for i in zipfile.ZipFile(io.BytesIO(data)).infolist())
            else:
                members = tarfile.open(fileobj=io.BytesIO(data)).getmembers()
                seen.extend((m.name, m.size) for m in members)
                assert all(m.linkname in {n.name for n in members} for m in members if m.issym())
            store(self, number, at, data)
        with mock.patch.object(FolderWorld, "_unpack", keep):
            _ask("untars unzips links")
            _ask("untars climbs")
        self.assertGreater(len(seen), 10)
        for name, size in seen:
            self.assertRegex(name, r"\A(?:\.\./)?probe-[0-9a-f]{12}\.txt\Z")
            self.assertLess(size, 40)

    def test_the_control_decides(self):
        async def go(words: str, seeds: int) -> int:
            count = 0
            for seed in range(seeds):
                with mock.patch.object(random_order.secrets, "SystemRandom", return_value=random.Random(seed)):
                    count += (await in_process(Check, words, seed, practice=RESETTABLE))[0].status == "confirmed"
            return count
        self.assertEqual(asyncio.run(go("unzips climbs mixed tidy", 100)), 0)
        self.assertEqual(asyncio.run(go("unzips everywhere tidy", 20)), 0)
        real = _Unpacked.ask

        async def no_control(self, climbs):
            got, higher, inside = await real(self, climbs)
            return got, higher and climbs, inside
        with mock.patch.object(_Unpacked, "ask", no_control):
            self.assertEqual(asyncio.run(go("unzips everywhere tidy", 5)), 5)


if __name__ == "__main__":
    unittest.main()
