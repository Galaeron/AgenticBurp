"""Run every harness unittest module, each in its own process, several at a time.

`python -m harness.suite unit` (and the first command of `full`) runs this. It selects the
files `unittest discover -t . -s harness -p "test_*.py"` selects, less the pytest-native ones,
from which unittest collects nothing. Most of the suite's time is waiting (timeouts, browsers,
loopback servers), so the default is twice as many workers as CPUs. Windows gets one per CPU:
twice as many tripled the modules' total time on the 4-CPU CI runner. The RUN_ALONE modules
run after the others, one at a time.

A module fails on a non-zero exit, which includes one that ran no test, and on the time limit;
shortly before the limit it writes where each of its threads stands. Nothing is retried. A
module's output is printed only when it fails. All modules write their coverage evidence under
the one COVERAGE_RUN_ID that harness.suite sets.

`--part K/N` runs the K-th of N parts: every module is in exactly one, and the slow ones are spread.
CI runs the parts side by side, each on a machine of its own.

State that one module leaves for the next inside a process cannot show here; the nightly CI
run keeps the one-process discovery for that.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import NamedTuple

from harness import suite_skips
from harness.suite import ROOT, part_named, part_of, test_modules

# For a module that hangs. The slowest one, every active check on a group of clean-twin pages, takes up to 1,600 s on Windows.
MODULE_TIMEOUT_SECONDS = 3000
# The slowest modules, started first so that none is left running alone at the end.
SLOW_FIRST = (
    'harness.test_spa_route_xss', 'harness.test_owner_decisions_rvr',
    'harness.test_cross_request_decisions_rvt', 'harness.test_spa_route_probes',
    'harness.test_execution_registry', 'harness.test_dom_xss_query_source',
    'harness.test_pipeline_gate', 'harness.test_engagement_transport_callers',
    'harness.test_browser_experiments', 'harness.test_click_explore',
    'harness.test_discovery_spa_wildcards', 'harness.test_transport_politeness',
    'harness.test_sensitive_file_confirmation', 'harness.test_final_pass_callers',
    'harness.test_sqlmap_rescan',
    'harness.test_clean_twin_flows', 'harness.test_clean_twin_links', 'harness.test_clean_twin_writes',
    'harness.test_clean_twin_messages', 'harness.test_clean_twin_injected', 'harness.test_client_injection',
    'harness.test_clean_twin_isolation', 'harness.test_browser_isolation_reads', 'harness.test_browser_isolation',
    'harness.test_clean_twin_values', 'harness.test_clean_twin_oauth', 'harness.test_clean_twin_oauth_codes',
    'harness.test_clean_twin_oauth_rights', 'harness.test_clean_twin_identity', 'harness.test_session_identity_accounts',
    'harness.test_session_identity', 'harness.test_clean_twin_passwords', 'harness.test_password_checks_chance',
    'harness.test_password_checks',
    'harness.test_clean_twin_reset', 'harness.test_clean_twin_reset_tokens',
    'harness.test_clean_twin_outputs', 'harness.test_output_checks',
    'harness.test_clean_twin_storage', 'harness.test_clean_twin_storage_scripts', 'harness.test_browser_storage',
    'harness.test_browser_storage_form', 'harness.test_browser_storage_cache', 'harness.test_browser_storage_scripts',
    'harness.test_browser_storage_worker',
    'harness.test_clean_twin_upload_folders', 'harness.test_clean_twin_uploads', 'harness.test_clean_twin_uploads_practice',
    'harness.test_clean_twin_framing', 'harness.test_clean_twin_ciphers', 'harness.test_desync_checks', 'harness.test_desync_drive',
    'harness.test_ssrf_reach', 'harness.test_clean_twin_reach',
    'harness.test_clean_twin_protocols', 'harness.test_message_checks', 'harness.test_message_checks_drive',
)
# These assert how much real work overlaps within a real time window (throughput, reviews done
# before a sweep ends), so a machine busy with other modules fails them.
RUN_ALONE = (
    'harness.test_coverage_drive_pool', 'harness.test_idle_review', 'harness.test_review_overlap',
)
_RAN = re.compile(r'^Ran (\d+) tests? in ', re.MULTILINE)
_SKIPPED = re.compile(r'^(?:OK|FAILED) \(.*?skipped=(\d+)', re.MULTILINE)


class ModuleResult(NamedTuple):
    module: str
    returncode: int
    seconds: float
    output: str

    @property
    def tests(self) -> int:
        return sum(int(n) for n in _RAN.findall(self.output)[-1:])

    @property
    def skipped(self) -> int:
        return sum(int(n) for n in _SKIPPED.findall(self.output[self.output.rfind('\nRan '):])[-1:])


def unit_modules(root: Path = ROOT) -> list[str]:
    """Every harness/test_*.py unittest can collect from, the slow ones first."""
    found = test_modules(root)
    slow = [m for m in SLOW_FIRST if m in found]
    return slow + [m for m in found if m not in slow]


def default_workers() -> int:
    return (os.cpu_count() or 1) * (1 if os.name == 'nt' else 2)


def run_module(module: str, timeout: float = MODULE_TIMEOUT_SECONDS) -> ModuleResult:
    started = time.monotonic()
    try:
        done = subprocess.run([sys.executable, *suite_skips.unittest_command([module])], cwd=ROOT,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              stdin=subprocess.DEVNULL, timeout=timeout,
                              env={**os.environ, suite_skips.STACKS_AFTER_ENV: str(timeout * 0.95)})
        code, raw = done.returncode, done.stdout
    except subprocess.TimeoutExpired as error:
        code = 124
        raw = (error.output or b'') + f'\nstopped after {timeout:g} s\n'.encode()
    return ModuleResult(module, code, time.monotonic() - started,
                        raw.decode('utf-8', errors='replace').replace('\r\n', '\n'))


def run_all(modules: list[str], workers: int, run=run_module) -> list[ModuleResult]:
    """Run every module, printing each failure's output as it ends. Never stops early."""
    results = []
    together = [m for m in modules if m not in RUN_ALONE]
    alone = [m for m in modules if m in RUN_ALONE]
    for batch, size in ((together, workers), (alone, 1)):
        with ThreadPoolExecutor(max_workers=size) as pool:
            for future in as_completed([pool.submit(run, m) for m in batch]):
                result = future.result()
                results.append(result)
                if result.returncode:
                    print(f'\n===== FAILED {result.module} (exit {result.returncode}, '
                          f'{result.seconds:.0f} s)\n{result.output}', flush=True)
    return results


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split('\n', 1)[0])
    parser.add_argument('--workers', type=int, default=default_workers(),
                        help='modules run at once (default: twice the CPUs; on Windows, the CPUs)')
    parser.add_argument('--part', type=part_named, default=(1, 1), metavar='K/N', help='only the K-th of N parts of the modules')
    args = parser.parse_args(argv)
    if args.workers < 1:
        parser.error('--workers must be at least 1')
    # A target's own text may be in a failing module's output; a Windows console code page
    # must not turn printing it into a crash.
    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(errors='replace')
    modules = part_of(unit_modules(), args.part)
    if not modules:
        print('no test modules found', file=sys.stderr)
        return 1
    started = time.monotonic()
    results = run_all(modules, args.workers)
    failed = sorted(r.module for r in results if r.returncode)
    slowest = sorted(results, key=lambda r: -r.seconds)[:10]
    print('slowest: ' + ', '.join(f'{r.module.removeprefix("harness.")} {r.seconds:.0f} s'
                                  for r in slowest))
    print(f'{len(results)} modules, {sum(r.tests for r in results)} tests, '
          f'{sum(r.skipped for r in results)} skipped, {len(failed)} modules failed, '
          f'{time.monotonic() - started:.0f} s with {args.workers} workers')
    if failed:
        print('failed: ' + ', '.join(failed))
    return int(bool(failed) or len(results) != len(modules))


if __name__ == '__main__':
    raise SystemExit(main())
