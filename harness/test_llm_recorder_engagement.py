"""ollama.record with an OPS-5 engagement bound (owner decision 2026-11-30).

Caller-level: calls go through the real OllamaClient (fake /api/chat), the
engagement is bound with the real store.select_engagement_store against a
temporary legacy store, and the close is the real store.close_engagement
(export, then removal). Each test carries a negative control showing its
assertion can fail.
"""
import hashlib
import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from harness import data_maintenance, llm_recorder, store
from harness import test_llm_recorder as recorder_tests

_A, _B = "acme-2026", "globex-2026"
_RUN = "job-abc123"


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


class _EngagementRecorderCase(recorder_tests._RecorderCase):
    """A temporary legacy store (as test_engagement_stores) plus the recorder
    fixture; `self.dir` is the operator-set ollama.record.directory."""

    def setUp(self):
        super().setUp()
        self.state = Path(tempfile.mkdtemp(prefix="llmrec-state-"))
        self.addCleanup(shutil.rmtree, self.state, True)
        saved = (store._DB_PATH, store._ACTIVE_ENGAGEMENT, store._ACTIVE_STORE_PATH,
                 store._LEGACY_DB_PATH)

        def restore():
            store._release_store_lock()
            (store._DB_PATH, store._ACTIVE_ENGAGEMENT, store._ACTIVE_STORE_PATH,
             store._LEGACY_DB_PATH) = saved
        self.addCleanup(restore)
        store._DB_PATH = self.state / "harness_state.db"
        store._ACTIVE_ENGAGEMENT, store._ACTIVE_STORE_PATH = "", None

    def flush(self):
        for recorder in list(llm_recorder._RECORDERS.values()):
            self.assertTrue(recorder.flush(5.0))

    def engagement_file(self, engagement_id=_A, run_id=_RUN) -> Path:
        return store.engagement_store_dir(engagement_id) / "llm-recordings" / f"{run_id}.jsonl"

    def default_file(self, run_id=_RUN) -> Path:
        return self.dir / f"{run_id}.jsonl"


class PlacementTests(_EngagementRecorderCase):
    def test_a_bound_engagement_gets_the_recording_not_the_configured_directory(self):
        store.select_engagement_store(_A)
        client, _ = self.client(enabled=True)
        result = self.call(client)
        self.assertEqual(result.data["verdict"], "none")
        self.flush()
        path = self.engagement_file()
        self.assertTrue(path.is_file())
        self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["run_id"], _RUN)
        self.assertFalse(self.default_file().exists())
        self.assertFalse(self.dir.exists())
        if os.name != "nt":
            self.assertEqual(_mode(path.parent), 0o700)
            self.assertEqual(_mode(path), 0o600)
        # The other engagement's directory holds nothing of it.
        self.assertFalse(store.engagement_store_dir(_B).exists())

    def test_negative_control_without_the_engagement_lookup_it_lands_in_the_default(self):
        store.select_engagement_store(_A)
        client, _ = self.client(enabled=True)
        with patch.object(llm_recorder, "current_engagement_dir", return_value=None):
            self.call(client)
        self.flush()
        self.assertTrue(self.default_file().is_file())
        self.assertFalse(self.engagement_file().exists())

    def test_no_engagement_uses_the_configured_directory(self):
        client, _ = self.client(enabled=True)
        self.call(client)
        self.flush()
        self.assertTrue(self.default_file().is_file())
        self.assertFalse(store.engagements_root().exists())

    def test_switching_engagements_switches_the_file(self):
        store.select_engagement_store(_A)
        client, _ = self.client(enabled=True)
        self.call(client, user="for A")
        store.select_engagement_store(_B)
        self.call(client, user="for B")
        self.flush()
        rows_a = self.engagement_file(_A).read_text(encoding="utf-8").splitlines()
        rows_b = self.engagement_file(_B).read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(rows_a), 1)
        self.assertEqual(len(rows_b), 1)
        self.assertIn("for A", rows_a[0])
        self.assertIn("for B", rows_b[0])
        # Each file keeps its own sequence (run budgets are per file).
        self.assertEqual(json.loads(rows_b[0])["seq"], 1)

    def test_recording_off_writes_nothing_anywhere(self):
        store.select_engagement_store(_A)
        client, _ = self.client(enabled=False)
        self.assertIsNone(client.recorder)
        self.call(client)
        self.flush()
        self.assertFalse((store.engagement_store_dir(_A) / "llm-recordings").exists())
        self.assertFalse(self.dir.exists())
        # Negative control: the same call with recording on does write.
        client, _ = self.client(enabled=True)
        self.call(client)
        self.flush()
        self.assertTrue(self.engagement_file().is_file())

    def test_the_environment_variable_is_honoured_before_the_store_is_loaded(self):
        # The call path never imports the store: with it not loaded, the
        # snapshot carries HARNESS_ENGAGEMENT_ID for the writer thread.
        modules = dict(sys.modules)
        modules.pop("harness.store")
        with patch.dict(os.environ, {"HARNESS_ENGAGEMENT_ID": _A}), \
                patch.object(sys, "modules", modules):
            self.assertIsNone(llm_recorder.current_engagement_dir())
            self.assertEqual(llm_recorder._pending_engagement_id(), _A)
        # Negative control: once the store is loaded it is the authority.
        with patch.dict(os.environ, {"HARNESS_ENGAGEMENT_ID": _A}):
            self.assertIsNone(llm_recorder._pending_engagement_id())


class CloseTests(_EngagementRecorderCase):
    def _record_under(self, engagement_id):
        store.select_engagement_store(engagement_id)
        client, _ = self.client(enabled=True)
        self.call(client)
        self.flush()
        store.select_engagement_store("")
        return client

    def test_close_exports_the_recording_then_removes_it(self):
        self._record_under(_A)
        source = self.engagement_file()
        original = source.read_bytes()
        self.assertTrue(original)
        export_root = self.state / "exports"
        receipt = store.close_engagement(_A, export_root=export_root)
        self.assertEqual(receipt["status"], "closed")
        self.assertFalse(source.exists())
        self.assertFalse(store.engagement_store_dir(_A).exists())
        exported = Path(receipt["export_dir"]) / "engagement_store" / "llm-recordings" / f"{_RUN}.jsonl"
        self.assertEqual(exported.read_bytes(), original)        # copied as written
        entry = receipt["exported"][f"engagement_store/llm-recordings/{_RUN}.jsonl"]
        self.assertEqual(entry["sha256"], hashlib.sha256(original).hexdigest())
        self.assertEqual(entry["bytes"], len(original))
        manifest = json.loads((Path(receipt["export_dir"]) / "export_manifest.json").read_text())
        self.assertIn(f"engagement_store/llm-recordings/{_RUN}.jsonl", manifest["files"])
        # An export that can hold recordings carries the bumped format (owner, 2026-11-30).
        self.assertEqual(receipt["export_format"], "sqlite-snapshot-v2")
        self.assertEqual(manifest["format"], "sqlite-snapshot-v2")
        if os.name != "nt":
            self.assertEqual(_mode(exported.parent), 0o700)
            self.assertEqual(_mode(exported), 0o600)

    def test_negative_control_another_engagement_and_the_default_survive(self):
        self._record_under(_A)
        self._record_under(_B)
        client, _ = self.client(enabled=True)
        self.call(client)                 # no engagement: the configured directory
        self.flush()
        store.close_engagement(_A, export_root=self.state / "exports")
        self.assertFalse(self.engagement_file(_A).exists())
        self.assertTrue(self.engagement_file(_B).is_file())
        self.assertTrue(self.default_file().is_file())

    def test_close_after_recording_in_this_process_releases_the_open_file(self):
        client = self._record_under(_A)
        key = os.path.abspath(self.engagement_file())
        self.assertIn(key, client.recorder._files)
        store.close_engagement(_A, export_root=self.state / "exports")
        self.assertNotIn(key, client.recorder._files)
        self.assertNotIn(key, client.recorder._run_bytes)

    def test_an_unexpected_entry_in_the_recordings_folder_fails_closed(self):
        self._record_under(_A)
        stray = self.engagement_file().parent / "notes.txt"
        stray.write_text("operator notes", encoding="utf-8")
        with self.assertRaises(ValueError):
            store.close_engagement(_A, export_root=self.state / "exports")
        self.assertTrue(self.engagement_file().is_file())
        self.assertFalse((self.state / "exports").exists()
                         and any((self.state / "exports").iterdir()))
        # Negative control: without the stray file the close goes through.
        stray.unlink()
        self.assertEqual(store.close_engagement(_A, export_root=self.state / "exports")["status"],
                         "closed")

    def test_store_entries_accepts_only_the_recordings_folder(self):
        directory = self.state / "probe"
        directory.mkdir()
        (directory / "llm-recordings").mkdir()
        (directory / "llm-recordings" / "r.jsonl").write_text("{}\n")
        self.assertEqual(data_maintenance._store_entries(directory), [])
        (directory / "other-folder").mkdir()
        with self.assertRaises(ValueError):
            data_maintenance._store_entries(directory)


class FailureIsolationTests(_EngagementRecorderCase):
    def test_a_closed_engagement_drops_the_record_and_is_not_recreated(self):
        store.select_engagement_store(_A)
        client, _ = self.client(enabled=True)
        gone = self.state / "gone-engagement"
        with patch.object(llm_recorder, "current_engagement_dir", return_value=gone):
            result = self.call(client)
        self.assertEqual(result.data["verdict"], "none")
        self.flush()
        self.assertFalse(gone.exists())
        self.assertFalse(self.dir.exists())
        self.assertEqual(client.recorder.counts["dropped_engagement_gone"], 1)
        self.assertEqual(client.recorder.counts["written"], 0)

    def test_an_unwritable_recordings_folder_never_fails_the_call(self):
        store.select_engagement_store(_A)
        (store.engagement_store_dir(_A) / "llm-recordings").write_text("a file, not a folder")
        client, _ = self.client(enabled=True)
        result = self.call(client)
        self.assertEqual(result.data["verdict"], "none")
        self.flush()
        self.assertGreaterEqual(client.recorder.counts["write_errors"], 1)
        self.assertFalse(self.dir.exists())
        # Negative control: a working folder writes.
        (store.engagement_store_dir(_A) / "llm-recordings").unlink()
        self.call(client, run_id="job-second")
        self.flush()
        self.assertTrue(self.engagement_file(run_id="job-second").is_file())


if __name__ == "__main__":
    unittest.main()
