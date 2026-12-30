# Testing: commands and evidence boundaries

Run from the repository root. `harness/suite.py` is the single selection source
for local runs and CI; inspect a tier with `python -m harness.suite full --list`.

| Command | What runs | What a pass establishes |
|---|---|---|
| `python -m harness.suite smoke` | Pipeline smoke, real discovery gate, confirmation-leg fixtures, discovery/async guards and evidence gate | Selected caller paths still work under controlled inputs |
| `python -m harness.suite unit` | Every harness unittest module, one process per module, twice as many at once as there are CPUs (as many as CPUs on Windows), then the few that measure overlap in real time on their own (`harness/suite_parallel.py`; `python -m harness.suite_parallel --workers N` to change it) | Each module passes on its own; state one module leaves for the next cannot show |
| `python -m harness.suite native` | pytest-native plugin, execution protocol and hardening tests | Regressions that unittest cannot collect are executed |
| `python -m harness.suite evaluation` | `testing/test_*.py` and `evaluation_integrity/tests/test_*.py` | Score math, stubbed corpus plumbing and standalone evaluation contracts |
| `python -m harness.suite discover` | The same modules in one process (nightly in CI) | No module leaves state that breaks a later one |
| `python -m harness.suite full` | The `unit` tier, evidence gate, native and evaluation tiers in separate processes | Current regression suites pass, subject to reported skips |
| `python -m unittest harness.test_NAME` | One module | Only that module's assertions |

Each command prints every skipped test with its reason. `--strict-skips` (CI) makes a skip a failure unless
`harness/skip_allowlist.toml` holds that test, for this platform and with that reason; an entry whose test
no longer exists fails too. A browser test skips only when Chromium is not installed: a Chromium that is
installed and does not start fails (`harness/testing_fixtures/chromium.py`).

The runner returns nonzero if any subprocess fails and still attempts subsequent
suites for diagnostics. unittest counts methods, not table-driven subtest cases.
Fewer methods after consolidation do not mean fewer checked behaviors.
Smoke/full enforce the requirement-evidence gate as well as test results. Local
runs get a unique coverage run ID unless explicitly supplied, so an unchanged Git
HEAD cannot silently reuse a previous run's evidence.

## Dependencies

CI installs the lock on Windows/Python 3.14. Reproduce that environment with:

```sh
python -m pip install -r harness/requirements.lock
python -m pip install -e . --no-deps
python -m playwright install chromium   # real-browser tests
python -m harness.lock_preflight        # warns when installed versions differ from the lock
```

The server runs the same lock check at startup (warning log) and serves it in the
authenticated `GET /health/details` as `dependency_lock`. It only warns: a package that
is not installed is reported as missing, an installed package at another version as a
mismatch.

For a smaller local environment the `dev` extra declares everything the suite imports
beyond the core dependencies (pytest, Flask, cryptography, brotli, mitmproxy, Playwright):

```sh
python -m venv .venv
# Activate the environment, then:
python -m pip install -e ".[dev]" -c harness/requirements.lock
python -m playwright install chromium
```

`-c harness/requirements.lock` holds the packages the extra pulls in (anyio, for one) at the
versions the tests run with; without it pip takes the newest.

`test_dev_extra_and_testing_doc` scans the test files' imports and fails when a third-party module
is not provided by the core dependencies or the `dev` extra, and when an exact pin in
`pyproject.toml` differs from the lock. That is a static check: a clean-virtualenv install
of the extra followed by `harness.suite full` has not been run.

Full discovery imports the proxy tests, which need `mitmproxy==12.3.2`, and
`test_browser_experiments` fails without Playwright and Chromium (the guarded browser
tests skip on a machine that does not have them). Missing dependencies must be reported as errors/skips; never stub them
merely to turn the suite green.

Python 3.12 is the oldest version the lock installs on. Its caveat: mitmproxy 12.2.3 declares typing-extensions <=4.14, while the
current core requires newer versions. The 2026-09-19 local audit restored
`typing-extensions==4.16.0` in its isolated environment to execute the tests;
that is an explicitly reported metadata conflict, not a supported dependency
resolution. Prefer the CI Python version for lockfile reproduction. Hosted CI
and a clean lockfile installation still need their own verification.

## Which tests answer which question?

| Question | Start here | Boundary deliberately replaced / limitation |
|---|---|---|
| Does a model finding survive captured analysis? | `test_smoke_detection` | Canned model output; no model accuracy claim |
| Does shape-driven XXE confirmation run? | `test_smoke_shape_precondition` | Silent model, XXE-only registry, stubbed transport/callback; unexpected shared collaborator is forbidden |
| Does shape-driven JWT confirmation run? | `test_smoke_investigate` | Discovery and HTTP responders are supplied |
| Does discovery actually feed confirmation? | `test_pipeline_gate` | Silent model; local advertised fixture, not arbitrary websites; ffuf disabled |
| Does a safe look-alike stay unconfirmed when the model claims every flaw? | `test_clean_twin*` (one module per page group; register and instructions in `testing_fixtures/clean_twin.py`) | Over-claiming model; a loopback shop of our own, not arbitrary websites. A small stand-in renders pages outside the browser group |
| Can the pipeline gate detect a broken pipeline? | Defect-injection cases in `test_pipeline_gate` | Deliberately starved discovery, dropped methods, suppressed leg must fail the gate |
| Are scope/budget enforced on validator transport? | `test_validator_transport`, `test_offscope_host_lock`, `test_run_context` | Loopback/denied sends; does not establish oracle soundness |
| Does a leg distinguish vulnerable and secure behavior? | `test_leg_live_verification`, class-specific validator tests | Owned loopback fixture; optional browser/tool dependencies |
| Are weak verdicts prevented from overconfirming? | `test_oracle_retirements`, `test_confirmation_gate`, `test_oracle_framework` | Unit/fixture evidence; inspect caller integration separately |
| Does state survive persistence/export? | `test_verification_state_consistency`, `test_issues`, `test_serialization_roundtrip` | Python round trips do not prove Java display or every export path |
| Are the run's own 5xx answers followed up? | `test_target_errors` | Loopback search route; sqlmap / nosql legs stubbed; also covers the NoSQL-to-nosql-leg routing |
| Do retry rounds spend a time-boxed run's budget? | `test_retry_rounds`, `RefreshAfterRetryRoundsTests` in `test_coverage_tracker` | Stubbed worklist and review; no live model |
| Are tests silently uncollected? | `test_no_orphan_test_files`, `test_async_test_hygiene` | Static guards plus CI wiring; runtime collection remains authoritative |
| Did a module regrow, take a star import, or get a patch that no longer reaches its code? | `test_orchestrator_split_guard` | Static: no `import *`, orchestrator modules at most 1,200 lines, a size ratchet for the other oversized modules, and each `orchestrator*` patch target must be read by its module (`chain_patch` reaches every `orchestrator_chain*` stage) |

The `test_score_provenance`, `test_evidence_audit`, `test_coverage_summary`, and
`test_eval_health` modules are component regressions. The 2026-09-19 review found
missing production enforcement at its base revision; subsequent fixes through
`57bcc02` added consumers and caller checks. Inspect `testing/test_score.py`,
`test_issues`, `test_coverage_tracker` and the actual entry points as well as the
helper tests before declaring an integration requirement met. The separate
`evaluation_integrity/` contract suite does not itself prove every score/export
path enforces that contract.

## Import isolation (`sitecustomize.py`)

The tracked `sitecustomize.py` at the repository root is a test-environment hook, not part of the
product: `pyproject.toml` packages only `harness*`, so an installed harness has none. Python
imports it at startup when the root is on `PYTHONPATH`, which `python -m harness.suite` arranges
for every child process it starts and `PYTHONPATH=<worktree>` does by hand. It removes the
editable-install finders, so a module missing from the checkout under test raises `ImportError`
instead of loading from another checkout that a venv's `pip install -e .` points at. Tests run
through it therefore see a stricter import environment than an installed package, or than
`python -m harness.server` in a shell without `PYTHONPATH`; a passing run does not show that the
installed package imports. `harness/test_sitecustomize_header.py` pins the header and the
behaviour. A verification snapshot (`docs/VERIFICATION_SNAPSHOTS.md`) generates its own, stricter
`sitecustomize.py`; that is a different file.

## CI and live evidence

Read from `.github/workflows/ci.yml` and, for `scored`, `.github/workflows/scored.yml`.
The scored tier runs only when started by hand.
Smoke is a local fast subset; CI does not run it.
Triggers: pull requests (every commit; a newer commit on the same PR cancels the run judging
the older one), pushes to `main` and `v*` tags, the nightly schedule and manual dispatch. A
pushed branch without a pull request is not run.
No job below has been run by the change that wrote this section: a workflow is only
verified by its own runs.

| Job | Runs on | What it runs | What a pass establishes |
|---|---|---|---|
| `unit` | every pull request and push to `main`, the nightly schedule (07:00 UTC) and manual dispatch; four windows-latest machines side by side, Python 3.14 | `pip install -r harness/requirements.lock`, setuptools (so `test_wheel_contents` builds a real wheel), Playwright 1.63.0 and Chromium; a quarter of the unittest modules each (`harness.suite unit --part K/4`) with `--strict-skips`; the coverage evidence is uploaded | Together the four parts run every unittest module on a clean checkout |
| `full` | after `unit`, on the same triggers, also when a part failed; windows-latest, Python 3.14 | The evidence of all parts in one folder; `harness.suite native`, the requirement-coverage gate (`harness.coverage_manifest --check`), then `harness.suite evaluation`; it fails when a part of `unit` did not pass | Every commit is judged by the whole suite, not a subset: this job is green only when all of it is |
| `linux-process-tests` | every pull request and push to `main`, the nightly schedule and manual dispatch; ubuntu-latest, Python 3.14 | The modules that start, stop and cancel real tool processes and investigation jobs | Stopping a tool works on Linux, where the code differs from the Windows path `unit` runs; nothing else is judged on Linux |
| `static-checks` | every pull request and push to `main`; windows-latest, Python 3.14 | The lock plus `requirements-lint.txt`; `ruff check .` (`ruff.toml`), `python -m mypy` (`mypy.ini`: lenient on `harness/` source, strict on run_queue, store_writer, events, events_audit_chain, config_model and `testing_fixtures/`), and `python tools/import_rules.py` (layer rules plus import-cycle and `harness.validators.base` load-count ceilings) | No new lint, type or import-layer violation: violations that existed when the checks were added are recorded as baselines in those files, so a pass does not mean the code is clean |
| `burp-extension-build` | every pull request and push to `main`; ubuntu-latest, JDK 17 | `./gradlew test shadowJar` from `burp-extension/` (Gradle 8.7 wrapper, distribution checksum pinned, Java 17 toolchain), after validating the wrapper jar | The Java sources compile and their unit tests pass; loading the jar into Burp is not exercised |
| `dependency-audit` | every trigger; ubuntu-latest | CycloneDX SBOM, base-image digest report, ffuf wordlist hashes, and `pip-audit` on the lock | Advisory only: the `pip-audit` step has `continue-on-error`, so a published CVE never fails a pull request |
| `dependency-audit-blocking` | pushes to `main` and `v*` tags only | `python -m harness.audit_allowlist check`, then `pip-audit` on the lock ignoring only the ids in `.github/pip-audit-allowlist.toml`; on a tag it also emits the SBOM artifact | Fails on any known vulnerability that is not allowlisted, and on an allowlist entry that is expired or lacks an owner, reason or expiry date |
| `nightly-precision` | schedule and manual dispatch only; windows-latest | Score-math self-test and a CPU-only, model-stubbed corpus run that writes `SCORECARD.md` | The scoring plumbing is wired end to end; it says nothing about model accuracy |
| `scored` | started by hand only; needs a `[self-hosted, gpu]` runner | `testing/score.py --from-cache` with recall >= 0.80 and precision >= 0.50 | A re-score of a cached fixture (historical), not a fresh run. It needs two local, git-ignored files, names them at the start and stops when one is missing |

A skipped or unavailable job is not a pass. The allowlist file has one `[[ignore]]` table
per accepted vulnerability, each with `id`, `owner`, `reason` and an `expires` date;
`python -m harness.audit_allowlist check` validates it locally.

On the nightly schedule each part of `unit` runs `harness.suite discover --part K/4` in place of `harness.suite unit`:
one process for all its modules can show state a module leaves for a later one of the same part.
A job has 30 minutes, a part of `unit` 90.

For real-model/target evaluation, record the checkout and dirty state, config,
corpus, fresh cache, model, run ID, completion/health and supporting artifacts.
Do not read blind answer keys or target implementations. Do not infer improvement
from a helper unit test or compare different corpora as a model-only effect.

## Maintenance rules

- Keep positive, negative and failure-path cases that detect different defects.
  Consolidate repeated setup/assertions only with an explicit old-to-new mapping.
- Shared transport cases live in `test_validator_transport`; validator-specific
  verdict tests stay with their class. Each table case checks observed requests
  and budget, plus its adapter's result contract.
- New module-level pytest tests belong in `suite.PYTEST_NATIVE`; guards fail for
  mixed files whose free functions unittest would silently omit, empty main-only
  modules, and shadowed definitions. Preserve async-capable test bases.
- Requirement declarations must use runner-resolvable packaged test IDs;
  `test_coverage_manifest.DeclaredIdentityTests` guards this binding. The exact
  evidence identity check remains strict; do not normalize away mismatches.
- Requirement evidence for the confirmation legs is declared once, in
  `coverage_manifest._CALLER_EVIDENCE`, and bound with
  `@evidence_for(**cm.caller_evidence(key))` on the exact caller test.
  `DeclaredIdentityTests` pins declaration, decorator and test ID together. A bound
  pair is a confirmation on the vulnerable fixture plus a control that must be a real
  negative from a leg that reached the fixture. Each bound class also carries a
  `*_when_the_leg_is_disconnected` test (`testing_fixtures.leg_fault`) that cuts the
  async egress and requires every bound test to fail. A test with an optional
  prerequisite (Playwright, curl) cannot honestly be bound unless CI provides it:
  a skip leaves the declared aspect unproven and fails the evidence gate.
- Harness safety properties (`HS-*`: the rebinding pin, caller `Host`, environment proxies,
  redirect re-checks, cleanup after a mutating leg) are a separate section of the same
  ledger, `coverage_manifest.SAFETY_PROPERTIES`, bound the same way (`_SAFETY_EVIDENCE`) to
  the real-socket tests in `harness/test_live_safety_loopback.py`. They are not WSTG rows
  and not in the requirement totals; `coverage_manifest --check` blocks on them like on any
  declared automated aspect, so a failing `HS-*` test fails the smoke and full tiers.
  `LIMITATIONS.md` says what the ledger does and does not claim.
- A failing old assertion is not automatically obsolete. Check the intended
  contract and caller before updating it. Do not hide known defects by deletion,
  broad skips, weakened assertions or a lower expected count.
- Log the command, runtime, result and skips. Keep the latest summary in
  CURRENT_STATE.md and detailed audit evidence outside mandatory onboarding.
