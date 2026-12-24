# Session handoff (overwrite at the end of each session; 40 lines at most)

## 2026-12-24: `main` updated twice, follow-up changes included
- `main` is `f729e268`. Its first step, `97d45ad0`: every live branch merged (#37 to #41, the backlog batches, the autonomous unsafe
  agent), the owner's PC snapshot compared with nothing missing in code. Windows CI run 51451184157 is green on it.
- Its second step, Windows CI run 51472860490 green: embedded-key JWT forgery, the two-client web cache deception proof (off
  by default), two 403 spellings, the pre-downgrade severity (side table, schema version 5), run history in issue
  exports, engagement ID and captured principal in the Burp panel. Detail: CHANGELOG.md.
- Left out on purpose: the `%09` and `/./` spellings (the path policy refuses control characters; the
  HTTP client resolves `/./` before sending).

## Verification
- CURRENT_STATE.md, "Verification". Fail only in the cloud container, one test each: `test_cancelled_instrumentation`,
  `test_destination_cancel_guards`, `test_tool_broker`, `test_tool_run_tag`, `test_tool_process_lifecycle`.
- The "Scored tier" CI job needs the owner's GPU runner and stays queued.

## Next (exact)
1. `ccr-66c758a5-7lmduz` (owner answers O6: structured impact facts, a proven boolean-blind SQL injection scores High) is
   merged into this branch; one stored row carries both `original_severity` and `proof_impact_facts`. If CI is green on the
   tip, `main` moves to it (owner agreed). Its 16 follow-up questions wait for the owner in that session's last message.
2. Owner: stop the harness, copy `harness/harness_state.db` somewhere safe, then start the new version: the
   database upgrade is one-way.
3. Build and load the new jar together with the new harness (`gradle shadowJar` in `burp-extension/`).
4. `blind-target-2` is no longer blind (its key and source are public): make a new target before the next
   blind benchmark.
