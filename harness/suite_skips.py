"""Which tests a harness.suite command skipped, and which skips are expected.

Run as a script, this is `python -m unittest` that also writes a report: every test it
loaded and every skip with its reason. Loaded with `pytest -p harness.suite_skips` it writes
the same report for pytest. The report goes to the folder named by REPORT_DIR_ENV, one file
per process; without that variable nothing is written.

harness.suite prints the skips, and with --strict-skips fails on `problems()`: a skip that
harness/skip_allowlist.toml does not hold for this platform with this reason, and an entry
whose test no longer exists.

Stdlib only and no harness import: the script half runs in a test's throwaway checkout too.
"""
from __future__ import annotations

import faulthandler
import json
import os
from pathlib import Path
import sys
import tomllib
import unittest
import uuid

REPORT_DIR_ENV = 'HARNESS_SKIP_REPORT_DIR'
# After so many seconds the script writes to stderr where every thread stands, and goes on.
STACKS_AFTER_ENV = 'HARNESS_STACKS_AFTER_SECONDS'
ALLOWLIST = Path(__file__).with_name('skip_allowlist.toml')
PLATFORMS = ('linux', 'win32')
# Where a test module lives, relative to the repository root. A module of the evaluation
# tier is loaded by its bare name.
_TEST_FOLDERS = ('', 'testing', 'evaluation_integrity/tests')


def _take_report_dir() -> str:
    """The report folder, removed from the environment: a runner that a test starts itself
    must not add its throwaway tests to this run's report."""
    return os.environ.pop(REPORT_DIR_ENV, '')


def _write_report(folder: str, tests, skips) -> None:
    path = Path(folder) / f'{uuid.uuid4().hex}.json'
    path.write_text(json.dumps({'tests': sorted(set(tests)), 'skips': sorted(set(skips))}),
                    encoding='utf-8')


# --- unittest -------------------------------------------------------------------

def _ids(suite) -> list[str]:
    if isinstance(suite, unittest.TestSuite):
        return [name for part in suite for name in _ids(part)]
    return [suite.id()]


class _Result(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.skips: list[tuple[str, str]] = []

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        # A skipped subtest is a skip of its test.
        self.skips.append((getattr(test, 'test_case', test).id(), str(reason)))


def _runner(folder: str):
    class Runner(unittest.TextTestRunner):
        resultclass = _Result

        def run(self, test):
            tests = _ids(test)   # before the run: a suite drops each test it has run
            result = super().run(test)
            _write_report(folder, tests, result.skips)
            return result
    return Runner


def unittest_command(arguments: list[str]) -> list[str]:
    """Interpreter arguments that run `python -m unittest <arguments>` with a report. -P: this
    file's folder must not shadow top-level names."""
    return ['-P', str(Path(__file__).resolve()), *arguments]


def reporting(command: list[str]) -> list[str]:
    """`command` (interpreter arguments, as harness.suite.commands gives them), made to report."""
    if command[:2] == ['-m', 'unittest']:
        return unittest_command(command[2:])
    if command[:2] == ['-m', 'pytest']:
        return [*command[:2], '-p', 'harness.suite_skips', *command[2:]]
    return command


# --- pytest hooks ---------------------------------------------------------------

_pytest: dict = {}


def pytest_configure(config):
    _pytest.update(folder=_take_report_dir(), tests=[], skips=[])


def pytest_collection_modifyitems(items):
    _pytest['tests'].extend(item.nodeid for item in items)


def _pytest_skip(report) -> None:
    if report.skipped and isinstance(report.longrepr, tuple):   # not an expected failure
        _pytest['skips'].append((report.nodeid, report.longrepr[2].removeprefix('Skipped: ')))


def pytest_runtest_logreport(report):
    _pytest_skip(report)


def pytest_collectreport(report):
    _pytest_skip(report)


def pytest_unconfigure(config):
    if _pytest.get('folder'):
        _write_report(_pytest['folder'], _pytest['tests'], _pytest['skips'])


# --- the reader (harness.suite) ---------------------------------------------------

def read_reports(folder: Path | str) -> tuple[set[str], list[tuple[str, str]]] | None:
    """(tests loaded, sorted (test, reason) skips) of every report in `folder`; None when
    there is none."""
    reports = [json.loads(p.read_text(encoding='utf-8')) for p in sorted(Path(folder).glob('*.json'))]
    if not reports:
        return None
    return ({t for r in reports for t in r['tests']},
            sorted({(test, reason) for r in reports for test, reason in r['skips']}))


def load_allowlist(path: Path = ALLOWLIST) -> dict[tuple[str, str], str]:
    """(test id, platform) -> the one reason it may be skipped for. ValueError on a bad entry."""
    allowed: dict[tuple[str, str], str] = {}
    for number, entry in enumerate(tomllib.loads(path.read_text(encoding='utf-8')).get('skip', []), 1):
        tests, platforms, reason = (entry.get(k) for k in ('tests', 'platforms', 'reason'))
        if (set(entry) != {'tests', 'platforms', 'reason'} or not reason or not tests or not platforms
                or not set(platforms) <= set(PLATFORMS)):
            raise ValueError(f'{path.name}: entry {number} needs tests, platforms (of '
                             f'{", ".join(PLATFORMS)}) and reason')
        for key in ((test, platform) for test in tests for platform in platforms):
            if key in allowed:
                raise ValueError(f'{path.name}: {key[0]} is listed twice for {key[1]}')
            allowed[key] = reason
    return allowed


def _module_of(test: str) -> str:
    """'pkg.mod' of 'pkg.mod.Class.test' or of pytest's 'pkg/mod.py::test'."""
    if '/' in test or '::' in test:
        return test.split('::')[0].removesuffix('.py').replace('/', '.')
    return test.rsplit('.', 2)[0]


def _file_exists(module: str, root: Path) -> bool:
    return any((root / folder / (module.replace('.', '/') + '.py')).is_file() for folder in _TEST_FOLDERS)


def problems(tests: set[str], skips, allowed: dict[tuple[str, str], str], *,
             platform: str = sys.platform, root: Path | None = None) -> list[str]:
    """Why these skips are not acceptable; [] when each is expected. An entry is stale when
    its module is gone, or was loaded here without the test."""
    root = root or Path(__file__).resolve().parent.parent
    found = []
    for test, reason in skips:
        expected = allowed.get((test, platform))
        if expected is None:
            found.append(f'{test} was skipped ({reason}) and is not in harness/{ALLOWLIST.name} for {platform}')
        elif expected != reason:
            found.append(f'{test} was skipped for another reason ({reason}) than harness/{ALLOWLIST.name} '
                         f'gives ({expected})')
    loaded = {_module_of(t) for t in tests}
    for test in sorted({test for test, _platform in allowed}):
        module = _module_of(test)
        if test not in tests and (module in loaded or not _file_exists(module, root)):
            found.append(f'harness/{ALLOWLIST.name} lists {test}, which no longer exists')
    return found


if __name__ == '__main__':
    sys.path.insert(0, os.getcwd())   # as `python -m unittest` does
    _folder = _take_report_dir()
    if _after := os.environ.pop(STACKS_AFTER_ENV, ''):
        faulthandler.dump_traceback_later(float(_after))
    sys.argv[0] = 'python -m unittest'
    unittest.main(module=None, testRunner=_runner(_folder) if _folder else None)
