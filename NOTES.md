# Session handoff (overwrite at the end of each session; 40 lines at most)

## 2026-12-24: the owner's answers and the approved list, on `claude/practical-volta-vn0xcu`
- This branch holds `main` at `1dd89fe6` (PRs #42, #43 and #44). The owner asked the orchestrating session to merge it into
  `main` once its Windows run passes; nothing is pushed here after that run's commit.
- After `9f95e54a`: the 16 answers; BN-1, BN-2, BN-3, BN-5, BN-6, BN-7; WG-4; government and military hosts refused; a saved
  report can be checked for being out of date; four checks taken as ideas from a third project. Detail: CHANGELOG.md.
- New settings, all off: `crawler.lazy_chunks`, `crawler.well_known_links`, `transport.form_prerequisites`,
  `reporting.passive_hygiene`, and under `validators`: `filter_bypass.retry_blocked_siblings`,
  `access_bypass.older_api_versions`, `access_bypass.duplicate_parameters`, `csrf.other_session_token`, `prompt_canary`.
- BN-4 (follow a proven flaw to its impact) is approved but not built.

## Verification
- Cloud container, this branch with `main` merged in: `harness.suite unit` 624 modules, 9,803 tests, 10 skipped, none failed;
  native, coverage gate and evaluation pass. The five modules that failed only in the container pass since PR #42.
- Each change: its own tests, the size, complexity, import, type and error-policy gates. None of the new checks has
  run against a live target.
- The "Scored tier" CI job needs the owner's GPU runner and stays queued.

## Next (exact)
1. Read the newest manual Windows CI run on this branch. Red: fix first. Green: the orchestrating session merges that commit.
2. After the merge, read the next nightly run on `main`: only it runs all modules in one process, where one can break another.
3. Owner: stop the harness, copy `harness/harness_state.db` somewhere safe, then start the new version (one-way upgrade), with
   the new jar (`gradle shadowJar` in `burp-extension/`).
4. The `sequence` write limit is 2 by default (owner, 2026-12-24), so a privilege test is written back.
5. `function_level` stays off until a live trial. WG-5 waits for a test mailbox.
6. `blind-target-2` is no longer blind: make a new target before the next blind benchmark.
