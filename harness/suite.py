"""Canonical local/CI test selections; execution tiers do not prove model accuracy."""
from __future__ import annotations
import argparse
import os
from pathlib import Path
import subprocess
import sys
import uuid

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
    # Race (BUSL-05), NoSQL (INJT-05.6) and CORS (CLNT-07) loopback legs.
    'harness.test_oracle_gaps_race', 'harness.test_oracle_gaps_nosql',
    'harness.test_cors_transport',
    # The harness safety properties (coverage_manifest._SAFETY_EVIDENCE).
    'harness.test_live_safety_loopback',
)
PYTEST_NATIVE = (
    'harness/test_plugin_system.py', 'harness/test_execution_protocol.py',
    'harness/test_hardening.py',
)
# Real runs write here; a test never should (a test that writes its own artifacts gives
# them a temporary folder). Every command this module runs is checked for new files.
RUN_OUTPUT = Path('harness') / 'run-output'


def run_output_files(root: Path | None = None) -> set[str]:
    """Files under harness/run-output of `root` (default ROOT), as posix paths."""
    folder = (root or ROOT) / RUN_OUTPUT
    if not folder.is_dir():
        return set()
    return {f.relative_to(folder).as_posix() for f in folder.rglob('*') if f.is_file()}


def run_output_problem(before: set[str], after: set[str], what: str) -> str:
    """The message for files a command left under harness/run-output, else ''."""
    new = sorted(after - before)
    if not new:
        return ''
    shown = ', '.join(new[:10]) + (f' (+{len(new) - 10} more)' if len(new) > 10 else '')
    return (f'{what} left {len(new)} new file(s) in {RUN_OUTPUT.as_posix()}: {shown}. A test wrote '
            'into the real run folder (a process-wide setting such as the sandbox log folder, '
            'left by an earlier test?); give it a temporary folder.')


def commands(tier: str, modules: tuple[str, ...] = ()) -> list[list[str]]:
    native = ['-m', 'pytest', '-q', *PYTEST_NATIVE]
    coverage_gate = ['-m', 'harness.coverage_manifest', '--check']
    evaluation = [
        ['-m', 'unittest', 'discover', '-s', 'testing', '-p', 'test_*.py'],
        ['-m', 'unittest', 'discover', '-s', 'evaluation_integrity/tests', '-p', 'test_*.py'],
    ]
    if tier == 'native':
        return [native]
    if tier == 'evaluation':
        return evaluation
    if tier == 'smoke':
        return [['-m', 'unittest', *SMOKE_MODULES], coverage_gate]
    if tier == 'modules':
        return [['-m', 'unittest', *modules]]
    if tier == 'full':
        return [['-m', 'unittest', 'discover', '-t', '.', '-s', 'harness', '-p', 'test_*.py'], coverage_gate, native, *evaluation]
    raise ValueError(f'Unknown test tier: {tier}')


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('tier', nargs='?', choices=('smoke', 'native', 'evaluation', 'full', 'modules'))
    parser.add_argument('modules', nargs='*', help="Test modules for the 'modules' tier")
    parser.add_argument('--list', action='store_true', help='Print commands without running tests')
    parser.add_argument('--run-output-empty', action='store_true',
                        help='Only check that harness/run-output holds no file (a fresh CI checkout '
                             'after its unit run)')
    args = parser.parse_args(argv)
    if args.run_output_empty:
        problem = run_output_problem(set(), run_output_files(), 'The test run')
        print(problem or f'{RUN_OUTPUT.as_posix()}: no files', file=sys.stderr if problem else sys.stdout)
        return int(bool(problem))
    if args.tier is None:
        parser.error('a tier is required')
    if (args.tier == 'modules') != bool(args.modules):
        parser.error("name test modules with the 'modules' tier, and only with it")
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
    for command in commands(args.tier, tuple(args.modules)):
        line = subprocess.list2cmdline([sys.executable, *command])
        print(line, flush=True)
        if not args.list:
            before = run_output_files()
            result = subprocess.run([sys.executable, *command], cwd=ROOT, env=env)
            failed |= result.returncode != 0
            problem = run_output_problem(before, run_output_files(), line)
            if problem:
                print(problem, file=sys.stderr)
                failed = True
    return int(failed)


if __name__ == '__main__':
    raise SystemExit(main())
