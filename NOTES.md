# Session handoff (overwrite at the end of each session; 40 lines at most)

## 2026-12-24: the owner's answers and the approved list, on `claude/practical-volta-vn0xcu`
- `main` is `f729e268`. The owner agreed to move it to `9f95e54a` (the merge of `ccr-66c758a5-7lmduz`) once CI run
  51527735541 passes. Everything after that commit still needs the owner's word before it goes to `main`.
- After `9f95e54a`: the 16 answers; BN-1, BN-2, BN-3, BN-5, BN-6, BN-7; WG-4; government and military hosts refused; a saved
  report can be checked for being out of date; four checks taken as ideas from a third project. Detail: CHANGELOG.md.
- New settings, all off: `crawler.lazy_chunks`, `crawler.well_known_links`, `transport.form_prerequisites`,
  `reporting.passive_hygiene`, and under `validators`: `filter_bypass.retry_blocked_siblings`,
  `access_bypass.older_api_versions`, `access_bypass.duplicate_parameters`, `csrf.other_session_token`, `prompt_canary`.
- BN-4 (follow a proven flaw to its impact) is approved but not built.

## Verification
- Each change: its own tests, the size, complexity, import, type and error-policy gates. None of the new checks has
  run against a live target.
- Fail only in the cloud container, one test each: `test_cancelled_instrumentation`, `test_destination_cancel_guards`,
  `test_tool_broker`, `test_tool_run_tag`, `test_tool_process_lifecycle`.
- The "Scored tier" CI job needs the owner's GPU runner and stays queued.

## Next (exact)
1. Read CI run 51527735541 (every job but "Scored tier"). Green: fast-forward `main` to `9f95e54a`. Red: fix first.
2. Run CI on this branch's tip; if green, ask the owner before `main` moves to it.
3. Owner: stop the harness, copy `harness/harness_state.db` somewhere safe, then start the new version (one-way upgrade), with
   the new jar (`gradle shadowJar` in `burp-extension/`).
4. Owner: raise the `sequence` write limit to 2? At 1, a privilege test leaves the changed field and says `LEFT CHANGED`.
5. `function_level` stays off until a live trial. WG-5 waits for a test mailbox.
6. `blind-target-2` is no longer blind: make a new target before the next blind benchmark.
