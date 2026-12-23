# Session handoff (overwrite at the end of each session; 40 lines at most)

## 2026-12-23: reconciliation of every live branch, on `claude/happy-johnson-24h3g8` (pushed, no PR)
In it: `main`, PRs #37, #38, #39, #40 (`17c38b59`) and #41 (`95a42b4f`), and the detection legs taken from
OpenHack, ARTEX, Strix and RedAmon. Merge `cf31b873` brought in the last 49 upstream commits (16 files
in conflict); the commits after it are test and doc fixes. Both sides' step splits, guardrails, 429/503
handling and burst sync are kept. Modules over 1,200 lines were split (`role_crawl_candidates`,
`auth_sequence_checks`, `business_flow_mfa`, `exposure_listing`), so no ceiling was raised.
Left out: `main-checkout-snapshot-20261101` (1,267 lines found nowhere else), `WorkingSunday` (1 commit),
`fix/cross-request-main-issues` (7, docs and older fixes), `vibe/*`, `feat/scoreboard-scorer`.

Verification (cloud container, Python 3.14.6): 614 `harness/test_*.py` modules, one process each, 9,608 tests.
- 603 pass; execution_protocol, hardening and plugin_system are pytest-only and pass there (38 tests).
- Fixed after the run, rerun alone, OK: safety_gate, external_lookup_privacy (it failed on
  `web-ui-runs` too when run alone).
- Timing: coverage_drive_pool's late-count control failed once while Gradle shared the CPUs, then 8 of 8 OK.
- Open, one test each, the same failure on plain `web-ui-runs` in this container:
  cancelled_instrumentation, destination_cancel_guards, tool_broker, tool_process_lifecycle, tool_run_tag
  (cancel and process-tree tests). Run them on the Windows host and in CI before trusting them.
- `suite smoke` exits 0 (290 tests). It failed at first: 16 modules from #37 to #39 and the new legs wrote the
  real `harness_state.db`; they use a temporary store now. All 614 were scanned for this.
- `suite full` was not run in one process; its parts were, as above. Let CI run it.
- testing/ 453, evaluation 60, precondition 74, ruff, mypy (477 files), import rules, error policy: OK.
- Java, JDK 17: `gradle clean test shadowJar`, 278 tests OK. (417 before: #40 moved the Burp verdicts to Python.)
Not run: a live target, a real model, the Docker shell image and its egress proof, the jar inside Burp.

Not taken up: the unfinished unsafe-mode patch from the 2026-12-23 handover. It is not in this branch; the
unsafe agent here is the one #40 and #41 ship.

Owner decisions:
1. Which branch receives this. `main`, `reconciliation-integration` and `reconciliation-backlog` all
   fast-forward to it. PRs #37 to #41 are contained in it and can be closed once it lands.
2. #40's database migration is one-way: an older build refuses a migrated database. Back up
   `harness/harness_state.db` first.
3. The relaxed denied-user rule in `test_principal_matrix_readers`.
4. What to keep from `main-checkout-snapshot-20261101`.
5. The R13 decisions: `git show f707d727:NOTES.md`.

Exact next step: decide 1, let CI run on the branch, then the next live 24 h run with the R13-5 fragment.
