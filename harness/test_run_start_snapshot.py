"""Batch G (X leftover): the provenance snapshot (git subprocesses) is taken once
at run start, not on the run's first analysis. Caller level: a real RunContext
entered with `async with`; the git work is replaced by a counting fake."""
import subprocess
import threading
import unittest
from unittest.mock import patch

from harness import evidence_ledger as el, source_identity as si
from harness.run_context import RunContext


class RunStartSnapshotTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.calls = []
        el._code_version.cache_clear()
        si.process_source_snapshot.cache_clear()
        self.addCleanup(el._code_version.cache_clear)
        self.addCleanup(si.process_source_snapshot.cache_clear)

        def capture(root=None):
            self.calls.append(threading.get_ident())
            return si.SourceSnapshot()

        def git(*a, **k):
            self.calls.append(threading.get_ident())
            return subprocess.CompletedProcess(a, 0, stdout="abc123\n", stderr="")

        for target in (patch.object(si, "capture_source_snapshot", capture),
                       patch.object(el.subprocess, "run", git)):
            target.start()
            self.addCleanup(target.stop)

    async def test_entering_a_run_takes_the_snapshot_before_any_analysis(self):
        loop_thread = threading.get_ident()
        async with RunContext.create(allowed_hosts=["shop.invalid"], max_requests=5):
            self.assertEqual(len(self.calls), 2)          # git revision + source identity
            self.assertNotIn(loop_thread, self.calls)     # on a worker thread, not the loop
            prov = el.Provenance.capture(config={})       # the run's first analysis
        self.assertEqual(len(self.calls), 2)              # paid nothing more
        self.assertEqual(prov.code_version, "abc123")

    async def test_control_without_a_run_the_first_analysis_pays_for_it(self):
        self.assertEqual(self.calls, [])
        el.Provenance.capture(config={})
        self.assertEqual(len(self.calls), 2)


if __name__ == "__main__":
    unittest.main()
