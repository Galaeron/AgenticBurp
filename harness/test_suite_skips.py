"""A skipped test is printed, and with --strict-skips an unexpected one fails the run
(harness.suite_skips); and the shared Chromium check never calls a broken browser "missing"."""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from harness import suite, suite_skips
from harness.testing_fixtures import chromium

SOURCE = '''import unittest
class T(unittest.TestCase):
    def test_runs(self): pass
    @unittest.skip("no such tool")
    def test_skips(self): pass
    def test_part(self):
        with self.subTest(n=1): self.skipTest("half of it")
'''
SKIPS = [("harness.test_one.T.test_part", "half of it"), ("harness.test_one.T.test_skips", "no such tool")]


def _entry(tests, reason, platforms=(sys.platform,)) -> str:
    return f"[[skip]]\ntests = {json.dumps(tests)}\nplatforms = {json.dumps(list(platforms))}\nreason = \"{reason}\"\n"


LISTED = _entry([SKIPS[0][0]], "half of it") + _entry([SKIPS[1][0]], "no such tool")


class _Checkout(unittest.TestCase):
    """A throwaway checkout with harness/test_one.py, run by the real suite commands."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        (self.root / "harness").mkdir()
        (self.root / "harness" / "__init__.py").write_text("", encoding="utf-8")
        self.write(SOURCE)
        self.allowlist = self.root / "skip_allowlist.toml"
        real = suite_skips.load_allowlist
        for patcher in (patch.object(suite, "ROOT", self.root),
                        patch.object(suite.sys, "path", [str(self.root), *sys.path]),
                        patch.object(suite_skips, "load_allowlist", lambda: real(self.allowlist)),
                        patch("harness.verification_snapshot.preflight")):
            patcher.start()
            self.addCleanup(patcher.stop)

    def write(self, source: str) -> None:
        (self.root / "harness" / "test_one.py").write_text(source, encoding="utf-8")

    def run_suite(self, allowlist: str, *arguments: str) -> tuple[int, str]:
        self.allowlist.write_text(allowlist, encoding="utf-8")
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed), contextlib.redirect_stderr(printed):
            code = suite.main(list(arguments or ("modules", "harness.test_one", "--strict-skips")))
        return code, printed.getvalue()


class StrictSkipTests(_Checkout):
    def test_a_local_run_prints_each_skip_with_its_reason_and_passes(self):
        code, printed = self.run_suite("", "modules", "harness.test_one")
        self.assertEqual(code, 0, printed)
        for test, reason in SKIPS:
            self.assertIn(f"skipped: {test} ({reason})", printed)
        self.assertNotIn("skip check:", printed)

    def test_an_unlisted_skip_fails_and_names_the_test(self):
        code, printed = self.run_suite(_entry([SKIPS[0][0]], "half of it"))
        self.assertEqual(code, 1)
        self.assertIn(f"skip check: {SKIPS[1][0]} was skipped (no such tool)", printed)
        self.assertNotIn(f"skip check: {SKIPS[0][0]}", printed)

    def test_listed_skips_pass(self):
        for arguments in (("modules", "harness.test_one", "--strict-skips"), ("discover", "--strict-skips")):
            code, printed = self.run_suite(LISTED, *arguments)
            self.assertEqual(code, 0, printed)
            self.assertIn(f"skipped: {SKIPS[1][0]}", printed)

    def test_a_skip_for_another_reason_or_platform_fails(self):
        code, printed = self.run_suite(LISTED.replace("no such tool", "too slow"))
        self.assertEqual(code, 1)
        self.assertIn("was skipped for another reason (no such tool)", printed)
        other = next(p for p in suite_skips.PLATFORMS if p != sys.platform)
        code, printed = self.run_suite(_entry([SKIPS[0][0]], "half of it")
                                       + _entry([SKIPS[1][0]], "no such tool", [other]))
        self.assertEqual(code, 1, printed)

    def test_an_entry_for_a_test_that_is_gone_fails_on_every_platform(self):
        for test in ("harness.test_one.T.test_renamed", "harness.test_deleted.T.test_x"):
            for platform in suite_skips.PLATFORMS:
                with self.subTest(test=test, platform=platform):
                    gone = _entry([test], "why", [platform])
                    problems = suite_skips.problems({t for t, _ in SKIPS}, [], self._parsed(gone), root=self.root)
                    self.assertEqual(problems, [f"harness/skip_allowlist.toml lists {test}, which no longer exists"])
        code, printed = self.run_suite(LISTED + _entry(["harness.test_one.T.test_renamed"], "why"))
        self.assertEqual(code, 1)
        self.assertIn("test_renamed, which no longer exists", printed)

    def _parsed(self, text: str):
        self.allowlist.write_text(text, encoding="utf-8")
        return suite_skips.load_allowlist()

    def test_control_an_entry_of_a_module_this_run_did_not_load_is_not_judged(self):
        (self.root / "harness" / "test_two.py").write_text(SOURCE, encoding="utf-8")
        code, printed = self.run_suite(LISTED + _entry(["harness.test_two.T.test_skips"], "no such tool"))
        self.assertEqual(code, 0, printed)

    def test_a_failure_still_fails_and_its_skips_are_still_reported(self):
        self.write(SOURCE + "    def test_bad(self): self.fail('x')\n")
        code, printed = self.run_suite(LISTED)
        self.assertEqual(code, 1)
        self.assertIn(f"skipped: {SKIPS[1][0]}", printed)
        self.assertNotIn("skip check:", printed)

    def test_tests_that_end_without_a_report_fail(self):
        self.write("import os, unittest\nclass T(unittest.TestCase):\n def test_x(self): os._exit(0)\n")
        code, printed = self.run_suite("")
        self.assertEqual(code, 1)
        self.assertIn("no skip report", printed)

    def test_a_suite_that_a_test_starts_does_not_add_to_this_report(self):
        self.write("import os, unittest\nclass T(unittest.TestCase):\n"
                   f" def test_x(self): self.assertNotIn('{suite_skips.REPORT_DIR_ENV}', os.environ)\n")
        code, printed = self.run_suite("")
        self.assertEqual(code, 0, printed)

    def test_the_folder_of_the_runner_does_not_shadow_top_level_names(self):
        self.write("import unittest\nclass T(unittest.TestCase):\n def test_x(self):\n"
                   "  with self.assertRaises(ImportError): import suite_skips\n")
        code, printed = self.run_suite("")
        self.assertEqual(code, 0, printed)


class PytestSkipTests(unittest.TestCase):
    def test_a_pytest_skip_is_reported_and_an_expected_failure_is_not(self):
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "test_native.py").write_text(
                "import pytest\ndef test_a(): pytest.skip('not here')\ndef test_b(): pass\n"
                "@pytest.mark.xfail\ndef test_c(): assert False\n", encoding="utf-8")
            reports = Path(folder) / "reports"
            reports.mkdir()
            root = str(Path(__file__).resolve().parent.parent)
            done = subprocess.run(
                [sys.executable, *suite_skips.reporting(["-m", "pytest", "-q", "test_native.py"])], cwd=folder,
                env={**os.environ, "PYTHONPATH": root, suite_skips.REPORT_DIR_ENV: str(reports)},
                capture_output=True, text=True, timeout=300)
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            tests, skips = suite_skips.read_reports(reports)
        self.assertEqual(tests, {f"test_native.py::test_{n}" for n in "abc"})
        self.assertEqual(skips, [("test_native.py::test_a", "not here")])


class CommittedAllowlistTests(unittest.TestCase):
    def test_it_parses_and_every_module_exists(self):
        allowed = suite_skips.load_allowlist()
        self.assertTrue(allowed)
        self.assertEqual(suite_skips.problems(set(), [], allowed), [])

    def test_no_entry_excuses_a_missing_browser(self):
        for (test, _platform), reason in suite_skips.load_allowlist().items():
            self.assertNotRegex(reason.lower(), "chromium|playwright", test)

    def test_a_bad_entry_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "list.toml"
            for text in (_entry(["a.B.c"], ""), _entry([], "why"), _entry(["a.B.c"], "why", ["windows"]),
                         _entry(["a.B.c"], "why", []), _entry(["a.B.c"], "why") + "note = 'x'\n",
                         _entry(["a.B.c"], "why") * 2):
                path.write_text(text, encoding="utf-8")
                with self.subTest(text=text), self.assertRaises(ValueError):
                    suite_skips.load_allowlist(path)


class ChromiumCheckTests(unittest.TestCase):
    def check(self, error: Exception | None) -> bool:
        async def launch():
            if error is not None:
                raise error
        with patch.object(chromium, "_launch_once", launch):
            return chromium.chromium_available.__wrapped__()

    def test_not_installed_is_a_skip(self):
        self.assertFalse(self.check(ModuleNotFoundError("No module named 'playwright'", name="playwright")))
        self.assertFalse(self.check(RuntimeError("BrowserType.launch: Executable doesn't exist at /x/chrome")))
        self.assertTrue(self.check(None))

    def test_installed_but_not_starting_is_a_failure(self):
        for error in (RuntimeError("BrowserType.launch: Target page, context or browser has been closed"),
                      TimeoutError("launch: Timeout 30000ms exceeded"), OSError("libnss3.so: cannot open"),
                      ModuleNotFoundError("No module named 'greenlet'", name="greenlet")):
            with self.subTest(error=error), self.assertRaises(chromium.ChromiumDoesNotStart):
                self.check(error)

    def test_a_page_that_does_not_load_is_a_failure(self):
        """The real launch code, with a driver whose browser dies or whose page is not served."""
        for error, status in (("Error: BrowserType.launch: Target closed", None), ("", 502)):
            seen = SimpleNamespace(load_error=error, navigation_status=status)
            with self.subTest(error=error, status=status), \
                    patch("harness.browser_driver.PlaywrightDriver.visit", AsyncMock(return_value=seen)), \
                    self.assertRaises(chromium.ChromiumDoesNotStart):
                chromium.chromium_available.__wrapped__()

    def test_the_wording_is_what_playwright_says_of_a_missing_browser(self):
        """The real Playwright, pointed at a folder without browsers, in a process of its own."""
        with tempfile.TemporaryDirectory() as folder:
            done = subprocess.run(
                [sys.executable, "-c", "from harness.testing_fixtures.chromium import chromium_available\n"
                                       "print(chromium_available())"],
                cwd=Path(__file__).resolve().parent.parent, capture_output=True, text=True, timeout=300,
                env={**os.environ, "PLAYWRIGHT_BROWSERS_PATH": folder})
        self.assertEqual((done.returncode, done.stdout.split()), (0, ["False"]), done.stderr[-2000:])

    def test_no_test_module_has_a_check_of_its_own(self):
        own = [p.name for p in Path(__file__).resolve().parent.glob("test_*.py")
               if "def _chromium_available" in p.read_text(encoding="utf-8")
               and p != Path(__file__).resolve()]
        self.assertEqual(own, [])


if __name__ == "__main__":
    unittest.main()
