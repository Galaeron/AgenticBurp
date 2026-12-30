"""Canonical local/CI test selections; execution tiers do not prove model accuracy."""
from __future__ import annotations
import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import uuid

from harness import suite_skips

ROOT = Path(__file__).resolve().parent.parent
SMOKE_MODULES = (
    'harness.test_smoke_detection', 'harness.test_smoke_investigate',
    'harness.test_smoke_shape_precondition', 'harness.test_smoke_authorization_workflow',
    'harness.test_smoke_phase0_capture_review', 'harness.test_mass_assignment_slice',
    'harness.test_open_redirect_slice', 'harness.test_coverage_manifest',
    'harness.test_pipeline_gate', 'harness.test_no_orphan_test_files',
    'harness.test_async_test_hygiene',
    # Write the evidence for the confirmation-leg requirement aspects the smoke gate checks
    # (coverage_manifest._CALLER_EVIDENCE names a test class in each of these modules).
    'harness.test_leg_live_verification',
    'harness.test_auth_logout_invalidation', 'harness.test_file_upload_busl08',
    # Session adoption (cookie and URL id) on a loopback login app.
    'harness.test_session_fixation_probes',
    # Race (BUSL-05), NoSQL (INJT-05.6) and CORS (CLNT-07) loopback legs.
    'harness.test_oracle_gaps_race', 'harness.test_oracle_gaps_nosql',
    'harness.test_cors_transport',
    # In-band SQL/LDAP/XPath injection, GraphQL and denied-read spellings.
    'harness.test_inband_injection', 'harness.test_graphql_validator', 'harness.test_access_bypass',
    # The harness safety properties (coverage_manifest._SAFETY_EVIDENCE).
    'harness.test_live_safety_loopback',
)
PYTEST_NATIVE = (
    'harness/test_plugin_system.py', 'harness/test_execution_protocol.py',
    'harness/test_hardening.py',
)
# Real runs write these; a test never should (a test gives its artifacts a temporary folder
# and its store a temporary database: testing_fixtures.fake_store.temp_store). Every command
# this module runs fails if it creates, changes or removes any of them.
RUN_OUTPUT = Path('harness') / 'run-output'
REAL_FOLDERS = (RUN_OUTPUT, Path('harness') / 'engagements', Path('harness') / 'engagement_exports')
REAL_DATABASES = ('*.db', '*.db-wal', '*.db-shm', '*.db-journal')   # harness/harness_state.db & co.


def real_state(root: Path | None = None) -> dict[str, tuple[int, int]]:
    """posix path (from `root`, default ROOT) -> (size, mtime_ns) of every file a real run
    writes: under REAL_FOLDERS, and the databases directly in harness/."""
    base = root or ROOT
    files = [f for pattern in REAL_DATABASES for f in (base / 'harness').glob(pattern)]
    files += [f for folder in REAL_FOLDERS if (base / folder).is_dir()
              for f in (base / folder).rglob('*')]
    state = {}
    for f in files:
        try:
            if f.is_file():
                st = f.stat()
                state[f.relative_to(base).as_posix()] = (st.st_size, st.st_mtime_ns)
        except OSError:   # removed while listed
            continue
    return state


def real_state_problem(before: dict, after: dict, what: str) -> str:
    """The message for real-run files `what` created, changed or removed, else ''."""
    parts = []
    for label, names in (('created', sorted(after.keys() - before.keys())),
                         ('changed', sorted(n for n in after.keys() & before.keys()
                                            if after[n] != before[n])),
                         ('removed', sorted(before.keys() - after.keys()))):
        if names:
            shown = ', '.join(names[:10]) + (f' (+{len(names) - 10} more)' if len(names) > 10 else '')
            parts.append(f'{label} {shown}')
    if not parts:
        return ''
    return (f'{what} touched files only a real run writes: {"; ".join(parts)}. A test used the real '
            'store or run folder (a process-wide setting left by an earlier test, or no temporary '
            'store); give it temp_store() / a temporary folder.')


def test_modules(root: Path = ROOT) -> list[str]:
    """Every harness/test_*.py unittest can collect from."""
    native = {Path(p).name for p in PYTEST_NATIVE}
    return [f'harness.{p.stem}' for p in sorted((root / 'harness').glob('test_*.py')) if p.name not in native]


def part_named(text: str) -> tuple[int, int]:
    """(K, N) of 'K/N'."""
    if not (m := re.fullmatch(r'([1-9]\d?)/([1-9]\d?)', text)) or int(m[1]) > int(m[2]):
        raise argparse.ArgumentTypeError(f'{text!r} is no part K/N with K from 1 to N')
    return int(m[1]), int(m[2])


def part_of(modules: list[str], which: tuple[int, int]) -> list[str]:
    return modules[which[0] - 1::which[1]]


def commands(tier: str, modules: tuple[str, ...] = (), part: str = '') -> list[list[str]]:
    unit = ['-m', 'harness.suite_parallel', *(['--part', part] if part else [])]
    native = ['-m', 'pytest', '-q', *PYTEST_NATIVE]
    coverage_gate = ['-m', 'harness.coverage_manifest', '--check']
    evaluation = [
        ['-m', 'unittest', 'discover', '-s', 'testing', '-p', 'test_*.py'],
        ['-m', 'unittest', 'discover', '-s', 'evaluation_integrity/tests', '-p', 'test_*.py'],
    ]
    if tier == 'unit':
        return [unit]
    if tier == 'discover' and part:
        return [['-m', 'unittest', *part_of(test_modules(), part_named(part))]]
    if tier == 'discover':   # the unit tests in one process: shows state a module leaves for the next
        return [['-m', 'unittest', 'discover', '-t', '.', '-s', 'harness', '-p', 'test_*.py']]
    if tier == 'native':
        return [native]
    if tier == 'evaluation':
        return evaluation
    if tier == 'smoke':
        return [['-m', 'unittest', *SMOKE_MODULES], coverage_gate]
    if tier == 'modules':
        return [['-m', 'unittest', *modules]]
    if tier == 'full':
        return [unit, coverage_gate, native, *evaluation]
    raise ValueError(f'Unknown test tier: {tier}')


def skip_report(folder: str, command: list[str], strict: bool) -> bool:
    """Print each test `command` skipped; with `strict`, whether the skips are acceptable
    (suite_skips.problems). A command that runs no tests has none to report."""
    if not {'unittest', 'pytest', 'harness.suite_parallel'} & set(command):
        return True
    report = suite_skips.read_reports(folder)
    if report is None:
        if strict:
            print('no skip report: the tests ended before they could write one', file=sys.stderr)
        return not strict
    tests, skips = report
    for test, reason in skips:
        print(f'skipped: {test} ({reason})')
    if not strict:
        return True
    found = suite_skips.problems(tests, skips, suite_skips.load_allowlist(), root=ROOT)
    for problem in found:
        print(f'skip check: {problem}', file=sys.stderr)
    return not found


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('tier', nargs='?', choices=('smoke', 'unit', 'discover', 'native', 'evaluation', 'full', 'modules'))
    parser.add_argument('modules', nargs='*', help="Test modules for the 'modules' tier")
    parser.add_argument('--list', action='store_true', help='Print commands without running tests')
    parser.add_argument('--strict-skips', action='store_true',
                        help='Fail on a skipped test that harness/skip_allowlist.toml does not '
                             'hold for this platform, and on an entry whose test is gone')
    parser.add_argument('--part', default='', metavar='K/N',
                        help="Only the K-th of N parts of the modules ('unit' and 'discover'); CI runs all parts")
    parser.add_argument('--real-state-empty', action='store_true',
                        help='Only check that no file a real run writes exists (harness/run-output, '
                             'the harness databases, engagement stores): a fresh CI checkout after '
                             'its unit run')
    args = parser.parse_args(argv)
    if args.real_state_empty:
        problem = real_state_problem({}, real_state(), 'The test run')
        print(problem or 'no real-run files', file=sys.stderr if problem else sys.stdout)
        return int(bool(problem))
    if args.tier is None:
        parser.error('a tier is required')
    if (args.tier == 'modules') != bool(args.modules):
        parser.error("name test modules with the 'modules' tier, and only with it")
    if args.part:
        if args.tier not in ('unit', 'discover'):
            parser.error("--part goes with 'unit' and 'discover'")
        try:
            part_named(args.part)
        except argparse.ArgumentTypeError as error:
            parser.error(str(error))
    if not args.list:
        from harness.verification_snapshot import preflight, SnapshotError, INVENTORY, isolate_imports
        try:
            preflight(ROOT)
            if (ROOT / INVENTORY).exists():
                isolate_imports(ROOT)
        except SnapshotError as error:
            print(f"Verification preflight failed: {error}", file=sys.stderr)
            return 2
    failed = False
    # Isolate suites while preserving the caller's explicit import environment.
    env = os.environ.copy()
    # Local runs must not reuse evidence merely because Git HEAD is unchanged.
    env.setdefault('COVERAGE_RUN_ID', 'local-' + uuid.uuid4().hex)
    env['PYTHONPATH'] = os.pathsep.join(str(Path(p or '.').resolve()) for p in sys.path)
    for command in commands(args.tier, tuple(args.modules), args.part):
        line = subprocess.list2cmdline([sys.executable, *command])
        print(line, flush=True)
        if not args.list:
            before = real_state()
            with tempfile.TemporaryDirectory(prefix='harness-skips-') as folder:
                result = subprocess.run([sys.executable, *suite_skips.reporting(command)], cwd=ROOT,
                                        env={**env, suite_skips.REPORT_DIR_ENV: folder})
                failed |= result.returncode != 0
                failed |= not skip_report(folder, command, args.strict_skips)
            problem = real_state_problem(before, real_state(), line)
            if problem:
                print(problem, file=sys.stderr)
                failed = True
    return int(failed)


if __name__ == '__main__':
    raise SystemExit(main())
