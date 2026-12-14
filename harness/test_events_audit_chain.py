"""Item 19: the audit log stays tamper-evident across rotation (harness.events_audit_chain).

Each tampering test has the same negative control: the untouched log verifies. Logs are
written through the real AuditLogger, small max_file_size so they rotate."""
from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from harness.audit_logger import AuditEventType, AuditLogger
from harness.events_audit_chain import (ARCHIVE_DIR, RETENTION_EVENT, parse_line, read_manifest,
                                        verify)


class _ChainCase(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.log = self.dir / "audit.log"

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def write(self, n=30, *, max_backups=None, start=0):
        logger = AuditLogger(name="chain_test", log_file=str(self.log), max_file_size=1500,
                             max_backups=max_backups)
        for i in range(start, start + n):
            logger.log(AuditEventType.LLM_PROMPT, data={"i": i})
        logger.close()

    def archives(self):
        return sorted((self.dir / ARCHIVE_DIR).glob("audit.log.*"))

    def assertVerifies(self):
        report = verify(self.log)
        self.assertTrue(report["ok"], report["errors"])
        return report

    def assertTampered(self, fragment):
        report = verify(self.log)
        self.assertFalse(report["ok"], "tampering went undetected")
        self.assertTrue(any(fragment in e for e in report["errors"]), report["errors"])


class RotationArchivesTest(_ChainCase):
    def test_rotation_archives_and_untouched_log_verifies(self):
        self.write()
        archives = self.archives()
        self.assertGreaterEqual(len(archives), 3, "the log did not rotate")
        report = self.assertVerifies()
        self.assertEqual(report["lines_verified"], 30, "rotation lost lines")
        manifest = read_manifest(str(self.log) + ".manifest.jsonl")
        self.assertEqual([e["status"] for e in manifest], ["archived"] * len(archives))

    def test_each_file_starts_from_the_previous_files_final_hash(self):
        self.write()
        manifest = read_manifest(str(self.log) + ".manifest.jsonl")
        for earlier, later in zip(manifest, manifest[1:]):
            self.assertEqual(later["first_previous_hash"], earlier["final_hash"])
        first_live = parse_line(self.log.read_text(encoding="utf-8").splitlines()[0])
        self.assertEqual(first_live["previous_hash"], manifest[-1]["final_hash"])

    def test_a_reopened_logger_continues_the_chain(self):
        self.write(10)
        self.write(10, start=10)
        self.assertEqual(self.assertVerifies()["lines_verified"], 20)


class TamperingDetectedTest(_ChainCase):
    def setUp(self):
        super().setUp()
        self.write()
        self.assertVerifies()   # negative control for every test below

    def test_deleting_a_rotated_file(self):
        os.remove(self.archives()[1])
        self.assertTampered("missing")

    def test_deleting_a_rotated_file_and_its_manifest_line(self):
        victim = self.archives()[1]
        os.remove(victim)
        manifest = Path(str(self.log) + ".manifest.jsonl")
        lines = [l for l in manifest.read_text(encoding="utf-8").splitlines()
                 if victim.name not in l]
        manifest.write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.assertTampered("does not start from the previous file's final hash")

    def test_editing_a_rotated_file(self):
        victim = self.archives()[0]
        text = victim.read_text(encoding="utf-8")
        victim.write_text(text.replace('"i": 1}', '"i": 9}', 1), encoding="utf-8")
        self.assertNotEqual(text, victim.read_text(encoding="utf-8"))
        self.assertTampered("edited")

    def test_editing_a_rotated_file_and_its_manifest_digest(self):
        victim = self.archives()[0]
        text = victim.read_text(encoding="utf-8")
        victim.write_text(text.replace('"i": 1}', '"i": 9}', 1), encoding="utf-8")
        import hashlib
        manifest = Path(str(self.log) + ".manifest.jsonl")
        rows = [json.loads(l) for l in manifest.read_text(encoding="utf-8").splitlines()]
        rows[0]["sha256"] = hashlib.sha256(victim.read_bytes()).hexdigest()
        manifest.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
        self.assertTampered("edited")

    def test_reordering_lines_in_a_rotated_file(self):
        victim = self.archives()[1]
        lines = victim.read_text(encoding="utf-8").splitlines()
        lines[0], lines[1] = lines[1], lines[0]
        victim.write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.assertTampered("breaks the chain")

    def test_reordering_rotated_files(self):
        first, second = self.archives()[:2]
        a, b = first.read_bytes(), second.read_bytes()
        first.write_bytes(b)
        second.write_bytes(a)
        self.assertTampered("sha256")

    def test_truncating_a_rotated_file(self):
        victim = self.archives()[1]
        lines = victim.read_text(encoding="utf-8").splitlines()
        victim.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
        self.assertTampered("lines, manifest says")

    def test_editing_the_live_file(self):
        text = self.log.read_text(encoding="utf-8")
        self.log.write_text(text.replace('"i": 2', '"i": 7', 1), encoding="utf-8")
        self.assertNotEqual(text, self.log.read_text(encoding="utf-8"))
        self.assertTampered("edited")


class RetentionTest(_ChainCase):
    def test_retention_deletions_are_chained_and_verify(self):
        self.write(60, max_backups=2)
        report = self.assertVerifies()   # negative control
        self.assertTrue(report["deleted_files"], "retention never deleted a file")
        self.assertEqual(len(self.archives()), 2)
        live = [parse_line(l) for l in self.log.read_text(encoding="utf-8").splitlines()]
        archived = [parse_line(l) for p in self.archives()
                    for l in p.read_text(encoding="utf-8").splitlines()]
        self.assertTrue(any(r["event_type"] == RETENTION_EVENT for r in live + archived))

    def test_deleting_a_kept_archive_and_marking_it_deleted_is_detected(self):
        self.write(60, max_backups=2)
        self.assertVerifies()
        victim = self.archives()[0]
        seq = int(victim.suffix[1:])
        os.remove(victim)
        with open(str(self.log) + ".manifest.jsonl", "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"seq": seq, "status": "deleted", "reason": "retention"}) + "\n")
        self.assertTampered("retention record")


class PreChainTest(_ChainCase):
    def _legacy_line(self, i):
        record = {"event_type": "llm.prompt", "level": "INFO", "timestamp": "2026-01-01T00:00:00Z",
                  "data": {"i": i}, "previous_hash": None}
        return f"[2026-01-01T00:00:00Z] [llm.prompt] [INFO] {json.dumps(record, sort_keys=True)}\n"

    def test_unopened_legacy_log_is_reported_pre_chain(self):
        self.log.write_text(self._legacy_line(0), encoding="utf-8")
        report = verify(self.log)
        self.assertTrue(report.get("pre_chain"))
        self.assertTrue(report["ok"])

    def test_legacy_log_and_backups_are_archived_as_pre_chain_then_verified(self):
        self.log.write_text(self._legacy_line(0), encoding="utf-8")
        Path(str(self.log) + ".1").write_text(self._legacy_line(1), encoding="utf-8")
        self.write(5)
        report = self.assertVerifies()
        self.assertEqual(len(report["pre_chain_files"]), 2)
        self.assertEqual(report["lines_verified"], 5)
        self.assertFalse(Path(str(self.log) + ".1").exists())
        # A pre-chain archive is still pinned by its digest.
        pre = self.dir / report["pre_chain_files"][0]
        pre.write_text("changed\n", encoding="utf-8")
        self.assertTampered("pre-chain archive changed")

    def test_a_damaged_chained_log_is_not_filed_away_as_pre_chain(self):
        self.write(5)
        with open(self.log, "a", encoding="utf-8") as fh:
            fh.write("garbage line\n")
        self.write(1, start=5)
        self.assertTampered("not a chained audit line")


if __name__ == "__main__":
    unittest.main()
