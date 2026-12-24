# Session handoff (overwrite at the end of each session; 40 lines at most)

## 2026-12-24: the owner's answers and the approved list, on `claude/practical-volta-vn0xcu`
- `main` is `cd33d578` (PR #42 merged). This branch does not hold it yet. Nothing here goes to `main` without the owner's word.
- After `9f95e54a`: the 16 answers; BN-1, BN-2, BN-3, BN-5, BN-6, BN-7; WG-4; government and military hosts refused; a saved
  report can be checked for being out of date; four checks taken as ideas from a third project. Detail: CHANGELOG.md.
- New settings, all off: `crawler.lazy_chunks`, `crawler.well_known_links`, `transport.form_prerequisites`,
  `reporting.passive_hygiene`, and under `validators`: `filter_bypass.retry_blocked_siblings`,
  `access_bypass.older_api_versions`, `access_bypass.duplicate_parameters`, `csrf.other_session_token`, `prompt_canary`.
- BN-4 (follow a proven flaw to its impact) is approved but not built.

## Verification
- Cloud container, all 624 modules at `0803106a` (three hold no tests), then every module that touches writes at `87945cc4`: only
  the five below fail.
- Windows CI run 51569831000 at `5e91cfed`: 9,747 tests, one failure, so its later steps were skipped. It is timing noise:
  `test_transport_rate_ceiling` measured 1.0003 against a limit of 1.0 (24 local repeats: at most 0.36; its control: about 6).
- `5e91cfed` + `cd33d578` + #44 (`1a173183`) + #43 (`2c582a8e`), local Linux copy: 9,800 tests and the other tiers pass, also
  the five below, so PR #42 fixes those.
- Each change: its own tests, the size, complexity, import, type and error-policy gates. None of the new checks has
  run against a live target.
- Fail only in the cloud container, one test each: `test_cancelled_instrumentation`, `test_destination_cancel_guards`,
  `test_tool_broker`, `test_tool_run_tag`, `test_tool_process_lifecycle`.
- The "Scored tier" CI job needs the owner's GPU runner and stays queued.

## Next (exact)
1. When PR #44 (parallel test runner) and PR #43 (cancellable analysis) are settled: merge `main` into this branch, run Windows CI.
2. Green: ask the owner before `main` moves to it.
3. Owner: stop the harness, copy `harness/harness_state.db` somewhere safe, then start the new version (one-way upgrade), with
   the new jar (`gradle shadowJar` in `burp-extension/`).
4. The `sequence` write limit is 2 by default (owner, 2026-12-24), so a privilege test is written back.
5. `function_level` stays off until a live trial. WG-5 waits for a test mailbox.
6. `blind-target-2` is no longer blind: make a new target before the next blind benchmark.
