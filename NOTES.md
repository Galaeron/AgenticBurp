# Session handoff (overwrite at the end of each session; 40 lines at most)

## 2026-12-08: VG-0 to VG-4 of docs/VALIDATION_IMPROVEMENT_GUIDE.md, all done
Branch `ccr-3f14da8e-f0sg8f` (pushed, no PR), base main `c1d0db3` + the guide (`2fb4afe`).
Orchestrated: one subagent per task in its own worktree (VG-1, VG-3, VG-4 in parallel, then VG-2),
each commit reviewed and cherry-picked here. Per-task HANDOFFs (untracked):
`.test-work/vg{1,2,3,4}-*-20261207/HANDOFF.md`; integration run in `.test-work/vg-integration-20261208/`.

Done (CHANGELOG, Unreleased, by VG id):
- VG-0 `bfe7d73`: LIMITATIONS and USER_MANUAL point to `<run_id>.changes.json`.
- VG-3 `bb42385`: `harness/test_leg_cross_negatives.py`; 0 false positives (17 executed refutations,
  67 skipped, 12 inconclusive); a planted SSTI defect was caught (10 false positives named).
- VG-4 `48b84b7`: `harness/adaptive_pacing.py`, wired in `run_context._execute`; `throttle.adaptive`
  off in config.yaml; documented in USER_MANUAL section 3.
- VG-1 `d0534d4`: `harness/intermediary_block.py`; IDOR/logout/token classifiers treat a WAF/CDN page as
  "not a denial" (inconclusive, never control_held); 3 caller tests failed before, pass after.
- VG-2 `d3ac9fc`: `validators/effects.py`, `effects` on all 50 validator classes, `test_validator_effects`
  (1 of 5 exceptions: CORS). `cb085ba`: owner-approved ARC-9 ceiling raises (api_security 1206,
  cross_identity 1383, exposure_leads 1205), declarations only.

Verification (`cb085ba`, Python 3.13, PYTHONPATH=checkout): smoke 242 OK; precondition 74 OK; full:
unittest 7625, failures=20, all `harness.test_browser_experiments` (pre-existing: 20/28 also fail on
`2fb4afe`; the headless browser sends no request in this container); pytest 38; testing/ 452; eval 60 OK.
`4dc43bf` (docs only after that run): the four doc-test modules OK. Java not built (no Java change).

Owner questions:
1. Why `test_browser_experiments` fails in a cloud container (environment, not investigated).
2. VG-2: crypto's TLS-handshake-only probe is declared `reads`; keep, or add a label?
3. VG-4: the config-schema safe-default guard does not list `throttle.adaptive` (only reduces traffic).
4. The guide's "Owner decisions" list (12 items): none built, by design.

Exact next step (owner): review the branch and say whether to open a PR to main.
Then: CI on main for #36's merge commit; the tornado allowlist before 2027-01-31.

Edit the backlog through `docs/IMPROVEMENT_BACKLOG_ARCHIVE.md`, then `python tools/backlog_index.py --write`.
