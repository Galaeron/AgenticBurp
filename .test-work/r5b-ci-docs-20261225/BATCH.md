# R5b: CI shows every result, and the docs match the product

Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md). No check of a target changes. A part of item 1 comes by message.

## Requirements
1. **CI, `ci.yml` job `full`.** One failing unit test hides the native tests, the coverage gate and the evaluation tier. Those
   steps run with `if: ${{ !cancelled() }}`; the job stays red. `timeout-minutes`: 150 for `full` (a normal run takes
   70 to 110), 30 for every other job. `scored.yml`: see the message; adjust `harness/test_ci_provenance_status.py`,
   `harness/test_dev_extra_and_testing_doc.py` and `docs/TESTING.md` with it. Guard the wiring with tests that read the workflow as YAML.
2. **A new skip is noticed.** `harness.suite` prints each skipped test with its reason and, with `--strict-skips`, fails on
   one that its allowlist (test id, platform, reason) does not hold, and on an allowlist entry whose test no longer exists.
   CI uses it. Local runs only print. Six test modules carry their own "is Chromium there" check that swallows every
   error: one shared `chromium_available()` in `harness/testing_fixtures/`, which tells "not installed" from "failed to start".
   In CI Chromium is installed, so a skip there is a failure.
3. **Tests that can never run.** Evaluation tests that need git-ignored files skip on every clean checkout. For each: a small
   made-up fixture, or delete the test and say in HANDOFF.md what is no longer covered. Never commit recorded traffic.
4. **The unused-module guard.** `harness/test_experimental_modules.py` checks an empty list. Derive it: every production module has a
   production importer, a loader entry or a `__main__`, or carries the EXPERIMENTAL marker. Mark `burp_sitemap.py`
   (P10 wires it in). `experiment_semantic.py`: move it to the fixtures or delete it if only tests use it.
   List whatever else the guard finds; delete nothing else.
5. **Python version.** `requires-python` and the documents say 3.11, the lock needs 3.12. Say 3.12 everywhere
   (`pyproject.toml`, README, USER_MANUAL sections 1 and 8, TESTING.md). `.[dev]` is installed with
   `-c harness/requirements.lock`, so that the tested anyio is used; say so where the command stands.
6. **First start.** `python -m harness.server` prints at most six plain lines: address of the page, where the token file is (never the
   token), model reachable or not and what to do, active checks on or off, scope, where the manual is. A slow or dead model
   server must not delay the start.
7. **Rules of engagement.** USER_MANUAL gets one section with one example: `engagement_terms` (start, end, daily hours, time
   zone, excluded hosts, forbidden tool categories, highest phase), `transport.excluded_path_prefixes`,
   `transport.captured_only`. What each stops and what it does not. Commented entries in `config.yaml`, defaults unchanged.
   Check every sentence against the code; a wrong promise here is worse than none.

## Tests
- each CI rule: remove it from a copy of the workflow and the guard fails;
- an unlisted skip fails in strict mode and names the test; a listed one passes; a stale entry fails;
- a Chromium that is installed but does not start is a failure, not a skip;
- a new module without importer or marker fails the guard;
- the start lines with a dead, a slow and a working model server, with no scope, and with a token set by environment.

Not in this batch: one data directory for config, token and databases (needs its own migration plan).
