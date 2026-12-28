# R5b handoff: CI shows every result, and the docs match the product

Branch `claude/r5b-ci-docs`, base `de797215`. No check of a target changed. Every test runs on 127.0.0.1.

## What changed, by requirement
1. **CI.** In `full` the native tests, the coverage gate and the evaluation tier run with `if: ${{ !cancelled() }}`.
   Time limits: 150 minutes for `full`, 30 for every other job. The scored tier runs only when started by hand. Its job
   first prints one line that names the two local files it needs, and stops when one is missing; its checkout keeps files
   git does not track, or it would delete them. `scored-status` is gone. `harness/test_ci_provenance_status.py` holds each
   rule as a function over the parsed YAML of every workflow file, plus a copy with the rule taken out.
2. **Skips.** `harness/suite_skips.py` runs unittest and pytest with a report of every skip; `harness.suite` prints them.
   `--strict-skips` compares them with `harness/skip_allowlist.toml` (test id, platform, reason). CI uses it in `full`
   and in `linux-process-tests`. New tier `harness.suite discover`: the nightly one-process run, so that it reports too.
   One `chromium_available()` (`testing_fixtures/chromium.py`) replaces six; a Chromium that is installed but does not
   start raises, so its test module fails.
3. **Tests that could never run.** Three, all in `testing/test_corpus_sanitize.py`; two tests on made-up corpus files
   replace them. No longer covered: whether the recorded PixelMart, DVWA and WebGoat captures themselves carry answer notes.
4. **Unused modules.** `harness/test_experimental_modules.py` derives its list from the files and from the loaders
   (validator table, agent scan, router list, mitmproxy `addons`). `burp_sitemap.py` is marked. `experiment_semantic.py`
   moved to `testing_fixtures/`: only one test module used it.
5. **Python 3.12** in `pyproject.toml`, README, USER_MANUAL 1 and 8, TESTING, LIMITATIONS and the unsafe mode guide.
   `.[dev]` is documented with `-c harness/requirements.lock` (without it pip resolves anyio 4.16.0, not 4.14.2).
6. **First start.** `harness/start_lines.py`: page, token place, active checks, scope, manual; then, from a daemon
   thread, the model server's state (at most 5 s). `/health/details` uses the same rule for "model not pulled".
7. **Rules of engagement.** USER_MANUAL section 2, commented entries in `config.yaml`, values unchanged.
   `harness/test_rules_of_engagement_doc.py` runs the example and the table's statements against the code.

## What the module guard found
- `burp_sitemap`: no importer (marked). `experiment_semantic`: tests only (moved).
- `coverage_evidence_case`: a base class for tests that was shipped in the wheel. Added to `setup.py` `TEST_ONLY_MODULES`,
  the list that already holds such helpers. Nothing else. Two modules that import only each other would not be found.
- `EngagementState.apply_semantic_model(experiments=...)` has no caller in the product; left as it is.

## Requests and writes
To a target: none, on or off. New: one GET of the model server's own model list at each `python -m harness.server`
(the request `/health/details` makes), refused like it when the model is off this machine and not allowed.

## Deviations
- `harness.suite discover`, `clean: false` in `scored.yml`, `--strict-skips` in the Linux job and the `TEST_ONLY_MODULES`
  entry are not in the brief; reasons above.
- An allowlist entry is judged stale when its file is gone, or when its module ran without that test. A run of a few
  modules does not judge the others.
- A test class whose `setUpClass` skips cannot be put on the allowlist; there is none today.

## Allowlist: observed and not observed
Observed on Linux: 10 skips (Windows ACL 3, Job Objects 6, the live agent shell 1). **Read from the code, not observed**
(Windows): the live agent shell, `test_tool_run_tag` (setsid grandchild), `test_store_persistence` (open database) and the
three `CommandEndTests`. If the Windows runner lacks node, curl or git, the first strict run fails and names the test.

## Changelog lines
- The server says at start, in six lines, where the page and the token file are, whether active checks are on, what is in scope, and whether the model server answers.
- User manual: one section on rules of engagement (time window, excluded hosts and paths, tools, phase) with what each setting stops and what it does not.
- Python 3.12 is the oldest supported version; `pip install -e ".[dev]"` is used with `-c harness/requirements.lock`.
- CI: a failed unit test no longer hides the other results; an unexpected skip fails; every job has a time limit; the scored tier runs only when started by hand.

## Verification (Linux, Python 3.14.6, harness/requirements.lock, Playwright 1.63.0)
- First `python -m harness.suite full --strict-skips`, clean worktree at `c00f96e`: exit 1. One of 682 modules failed:
  `test_browser_interception_gate`, because the new Chromium check started a browser itself. The guard is unchanged;
  the check now goes through `PlaywrightDriver`.
- Second run at `df1ca33`: 682 modules, 10,585 tests, 10 skipped, none failed; native 38; evaluation 445 and 60; coverage
  gate passed; no skip complaint. **Exit 1**, for one reason: the evaluation tier created `harness/harness_state.db`
  (`test_benchmark_truth`). The base commit does the same; `9ffee9ea` on `claude/tender-darwin-8xspa9` fixes it.
- Smoke with `--strict-skips` exit 0 (on the commit before the Chromium fix); precondition test 74 OK.
- ruff, mypy, import rules, settings stub, error policy, history references: clean.
- 48 deliberate breaks, one at a time: 46 made a test fail. One survived because the model client already removes a login
  from its address, so the extra removal in `start_lines.py` was dropped. One was a mistake that changed nothing; its
  corrected form is among the 46.
- Not run: Windows, a workflow run on GitHub, the scored job, a real model server.
