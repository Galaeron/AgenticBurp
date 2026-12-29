"""The checks of validators.upload_depth for practice targets through investigate_engagement's coverage drive: a finding a flaw
when its switch is on and the target is listed, nothing sent by them otherwise."""
from __future__ import annotations

import unittest
from unittest import mock

from harness import test_upload_depth_drive as shared
from harness.practice_targets import PRACTICE_ONLY
from harness.testing_fixtures.fake_store import module_temp_store
from harness.testing_fixtures.upload_folder_server import FolderWorld
from harness.testing_fixtures.upload_runs import RESETTABLE
from harness.validators.factory import UPLOAD_DEPTH, validator_class

setUpModule, tearDownModule = module_temp_store()
# row -> (leg, the flaw of FolderWorld that it proves)
ROWS = {"AV-UPLOAD-SETTINGS-01": ("upload_settings", "obeys"), "AV-UPLOAD-ARCHIVE-01": ("upload_archive", "unzips climbs tidy"),
        "AV-UPLOAD-RACE-01": ("upload_race", "scans")}
LEGS = {leg: validator_class(leg) for leg, _ in ROWS.values()}
CLASSES = {leg: check.finding_class for leg, check in LEGS.items()}


class DriveTests(unittest.TestCase):
    def drive(self, words, switches, practice=RESETTABLE):
        with mock.patch.multiple(shared, World=FolderWorld, ROWS=ROWS, LEGS=LEGS, CLASSES=CLASSES):
            return shared.DriveTests.drive(self, words, switches, practice)

    def test_on_each_flaw_is_a_finding_of_its_class_and_nothing_stays(self):
        for row, (leg, flaw) in ROWS.items():
            with self.subTest(leg):
                cells, findings, world = self.drive(flaw, {UPLOAD_DEPTH[leg]: True})
                self.assertIn(shared.CellStatus.CONFIRMED, cells[row])
                self.assertEqual({f["vulnerability_class"] for f in findings if f["confirmed"]}, {CLASSES[leg]})
                self.assertEqual(world.own_files(), [])

    def test_a_target_that_is_not_listed_gets_no_file(self):
        self.assertLessEqual(set(LEGS), PRACTICE_ONLY)
        for practice in ([], ["example.test"]):
            _, findings, world = self.drive("obeys unzips climbs scans", {UPLOAD_DEPTH[leg]: True for leg in LEGS}, practice)
            self.assertEqual([f for f in findings if f["confirmed"]], [])
            self.assertFalse([p for m, p in world.log if m == "DELETE" or "probe-" in p])
            self.assertEqual((world.top, world.own_files()), (0, []))

    def test_off_no_file_goes_out(self):
        _, findings, world = self.drive("obeys unzips climbs scans", {})
        self.assertEqual((findings, world.top, world.own_files()), ([], 0, []))


if __name__ == "__main__":
    unittest.main()
