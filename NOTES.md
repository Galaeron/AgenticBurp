# Session handoff (overwrite at the end of each session; 40 lines at most)

## 2026-12-23: every live branch merged, autonomous unsafe agent finished
- Merged into `claude/practical-volta-vn0xcu`: `refactor/integration` (#40), `claude/web-ui-runs` (#41),
  `claude/happy-johnson-24h3g8`, `claude/unsafe-mode-unfinished`. No test of these branches was lost; the
  346 names `main` had and the tip has not are #40's owner-approved trim (item 13).
- Unsafe agent, mode `auto`: page reads by sub-agents hold to scope, budget and approvals; both UIs start it.
- `pc-snapshot-20261223` compared line by line and by test name: nothing missing in code. Its five November
  features are here in a later form; `fcb96d62` stays rejected.
- Two CI failures inherited from `refactor/integration` fixed in `cc7f5e40` (SBOM job, a test on the real store).

## Verification
- CURRENT_STATE.md, "Verification". Fail only in the cloud container, one test each: `test_cancelled_instrumentation`,
  `test_destination_cancel_guards`, `test_tool_broker`, `test_tool_run_tag` (process and cancel timing).
- The "Scored tier" CI job needs the owner's GPU runner and stays queued.

## Next (exact)
1. Owner: stop the harness, copy `harness/harness_state.db` somewhere safe, then start the new version: the
   database upgrade is one-way.
2. Build and load the new jar together with the new harness (`gradle shadowJar` in `burp-extension/`).
3. Step 4 of the same request, on this branch after `main`: embedded-key JWT forgery, two-client cache
   deception proof, two 403 spellings, stored pre-downgrade severity, run history in exports, engagement
   ID in the Burp panel.
4. `blind-target-2` is no longer blind (its key and source are public): make a new target before the next
   blind benchmark.
