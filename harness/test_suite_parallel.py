"""harness.suite_parallel runs every module unittest discovery would, and hides no failure."""
import argparse
import contextlib
import io
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from harness import suite_parallel
from harness.suite import PYTEST_NATIVE, ROOT, commands
from harness.suite_parallel import ModuleResult

PASS = 'import unittest\nclass T(unittest.TestCase):\n def test_a(self): pass\n def test_b(self): self.skipTest("x")\n'
FAIL = 'import unittest\nclass T(unittest.TestCase):\n def test_a(self): self.fail("the reason")\n'
HANG = 'import time, unittest\nclass T(unittest.TestCase):\n def test_a(self): time.sleep(60)\n'


class SelectionTests(unittest.TestCase):
    def test_every_test_file_is_run_or_pytest_native(self):
        files = {p.relative_to(ROOT).as_posix() for p in (ROOT / 'harness').glob('test_*.py')}
        modules = suite_parallel.unit_modules()
        self.assertEqual(len(modules), len(set(modules)))
        self.assertEqual({m.replace('.', '/') + '.py' for m in modules} | set(PYTEST_NATIVE), files)

    def test_slow_modules_exist_and_start_first(self):
        n = len(suite_parallel.SLOW_FIRST)
        self.assertEqual(tuple(suite_parallel.unit_modules()[:n]), suite_parallel.SLOW_FIRST)

    def test_modules_that_run_alone_exist(self):
        self.assertLessEqual(set(suite_parallel.RUN_ALONE), set(suite_parallel.unit_modules()))

    def test_every_module_is_in_exactly_one_part(self):
        modules = suite_parallel.unit_modules()
        for n in (1, 3, 4):
            parts = [suite_parallel.part_of(modules, (k, n)) for k in range(1, n + 1)]
            self.assertEqual(sorted(m for p in parts for m in p), sorted(modules))
            slow = [len(set(p) & set(suite_parallel.SLOW_FIRST)) for p in parts]
            self.assertLessEqual(max(slow) - min(slow), 1)

    def test_the_tiers_hand_their_part_on(self):
        self.assertEqual(commands('unit', part='2/4'), [['-m', 'harness.suite_parallel', '--part', '2/4']])
        together = [m for k in range(1, 5) for m in commands('discover', part=f'{k}/4')[0][2:]]
        self.assertEqual(sorted(together), sorted(suite_parallel.unit_modules()))

    def test_what_is_no_part_is_refused(self):
        for text in ('0/4', '5/4', '1/0', '4', '1/4/4', '-1/4', ''):
            with self.subTest(text=text), self.assertRaises(argparse.ArgumentTypeError):
                suite_parallel.part_named(text)

    def test_windows_gets_one_worker_per_cpu(self):
        with patch.object(suite_parallel.os, 'cpu_count', return_value=4):
            for name, workers in (('nt', 4), ('posix', 8)):
                with patch.object(suite_parallel.os, 'name', name):
                    self.assertEqual(suite_parallel.default_workers(), workers)


class OrderTests(unittest.TestCase):
    def test_run_alone_modules_run_after_the_others_and_one_at_a_time(self):
        lock, running, seen = threading.Lock(), set(), {}

        def run(module):
            with lock:
                running.add(module)
                for m in running:
                    seen.setdefault(m, set()).update(running)
            time.sleep(0.1)
            with lock:
                running.discard(module)
            return ModuleResult(module, 0, 0.0, '')

        others = [f'harness.test_{n}' for n in range(6)]
        results = suite_parallel.run_all([*suite_parallel.RUN_ALONE, *others], 3, run)
        order = [r.module for r in results]
        self.assertEqual(set(order[:6]), set(others))
        self.assertEqual(sorted(order[6:]), sorted(suite_parallel.RUN_ALONE))
        for module in suite_parallel.RUN_ALONE:
            self.assertEqual(seen[module], {module})
        self.assertTrue(any(len(seen[m]) > 1 for m in others), 'the others overlap')


class RunTests(unittest.TestCase):
    """Real child processes, on throwaway modules."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / 'harness').mkdir()
        (self.root / 'harness' / '__init__.py').write_text('', encoding='utf-8')
        env = {k: v for k, v in os.environ.items() if k != 'PYTHONPATH'}
        for patcher in (patch.object(suite_parallel, 'ROOT', self.root),
                        patch.dict(os.environ, env, clear=True)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def _main(self, part='1/1', **files):
        for name, source in files.items():
            (self.root / 'harness' / f'test_{name}.py').write_text(source, encoding='utf-8')
        modules = suite_parallel.unit_modules(self.root)
        out = io.StringIO()
        with patch.object(suite_parallel, 'unit_modules', return_value=modules), \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = suite_parallel.main(['--workers', '2', '--part', part])
        return code, out.getvalue()

    def test_a_pass_is_counted(self):
        code, out = self._main(one=PASS, two=PASS)
        self.assertEqual(code, 0, out)
        self.assertIn('2 modules, 4 tests, 2 skipped, 0 modules failed', out)

    def test_one_failure_fails_the_run_and_the_others_still_run(self):
        code, out = self._main(a=FAIL, b=PASS, c=PASS)
        self.assertEqual(code, 1)
        self.assertIn('the reason', out)
        self.assertIn('3 modules, 5 tests', out)
        self.assertIn('failed: harness.test_a', out)

    def test_a_module_that_runs_no_test_or_does_not_import_fails(self):
        code, out = self._main(empty='x = 1\n', broken='import no_such_module_here\n')
        self.assertEqual(code, 1)
        self.assertIn('failed: harness.test_broken, harness.test_empty', out)

    def test_a_part_runs_its_modules_only(self):
        for part, ran in (('1/2', 2), ('2/2', 1)):
            code, out = self._main(a=PASS, b=PASS, c=PASS, part=part)
            self.assertEqual(code, 0, out)
            self.assertIn(f'{ran} modules, {2 * ran} tests', out)

    def test_no_module_at_all_fails(self):
        self.assertEqual(self._main()[0], 1)

    def test_a_hung_module_fails(self):
        (self.root / 'harness' / 'test_h.py').write_text(HANG, encoding='utf-8')
        result = suite_parallel.run_module('harness.test_h', timeout=15)     # a busy computer needs seconds to start it
        self.assertEqual(result.returncode, 124)
        self.assertIn('stopped after 15 s', result.output)
        self.assertRegex(result.output, r'File ".*test_h\.py", line \d+ in test_')   # where it hung


class ResultTests(unittest.TestCase):
    def test_counts_come_from_the_last_summary(self):
        text = 'Ran 9 tests in 1s\n\nOK\nnoise\nRan 3 tests in 0.1s\n\nFAILED (failures=1, skipped=2)\n'
        result = ModuleResult('m', 1, 0.0, text)
        self.assertEqual((result.tests, result.skipped), (3, 2))
        text = 'Ran 9 tests in 1s\n\nOK (skipped=2)\n.\nRan 3 tests in 0.1s\n\nOK\n'   # a runner inside a test
        self.assertEqual(ModuleResult('m', 0, 0.0, text).skipped, 0)


if __name__ == '__main__':
    unittest.main()
