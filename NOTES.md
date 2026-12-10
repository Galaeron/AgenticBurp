# Session handoff (overwrite at the end of each session; 40 lines at most)

## 2026-12-10: VG-0 to VG-9 plus four fixes, all on PR #38 (open to main)
Branch `ccr-3f14da8e-f0sg8f`, base main `c1d0db3` + the guide. One subagent per task in its own
worktree; each commit reviewed and cherry-picked here. Evidence (main checkout, untracked):
`.test-work/vg*-2026120[78]/`, `.test-work/vg-live-*`, `.test-work/fixes-live-20261210/`.

Done (CHANGELOG, Unreleased): VG-0 docs; VG-1 WAF page is not a denial; VG-2 `effects` on every
validator; VG-3 cross-leg negatives; VG-4 adaptive pacing (off); VG-5 SPA "blocked by <vendor>"; VG-6
takeover sends nothing outside a run; VG-7 callback-only SSRF/XXE capped at medium; VG-8 read-only
oracle, now ON by default; VG-9 one resend after a park (needs `throttle.adaptive.enabled`).
Fixes the owner approved 2026-12-09: no target client keeps a server-set cookie (`target_cookies.py`);
429/503 gives inconclusive (`intermediary_block.throttled`, 22 files); the 8 CSP/CORS count tests pin
`read_only_default: False`; Luhn ignores digits inside decimal/exponent numbers.

Verification on `aea0ec6` (Python 3.13, Playwright 1.63.0 venv with --system-site-packages): smoke 242
OK; precondition 74 OK; full exit 0 (unittest 7727 OK, 8 skipped; pytest 38; testing/ 452 OK; eval 60 OK).
CI on `aea0ec6` green. Live on owned Juice Shop 20.5.0 (:3002, docker) and stand-in targets: every
task and fix compared with base (PR #38 lists the cases).
Regression (model-free `investigate`, runs.max_requests 100000):
3bdf01a vs aea0ec6: same 167 findings, 153 confirmed; only change the 3 /metrics Luhn cells.
Fresh stores (`clean/`): 65 vs 65 proof-bound cases; 33/72/23 vs 33/71/22 issues/records/root causes;
the one row gone is the /metrics "Credit-card number" false positive.
Lesson: compare stores only from fresh databases; the store does not re-save a finding whose
fingerprint is already stored, so a reused `harness_state.db` shows fewer rows and issue groups.

Owner questions:
1. Cookie design: per-session cookie jars are gone. `test_run_context::test_cookies_do_not_cross_sessions`
   now expects no carried cookie. A session sends only the credentials it was registered with.
2. 429 still reads as not_confirmed in the injection legs; `cross_identity._blocked` matches strings.
3. VG-8: should the oracle re-run only the first applicable read-only check, or each of them?

Exact next step: owner reviews and merges PR #38. A real-model 24 h run (r12) on the owner's machine
should start from the PR tip. No model can run in the cloud container (no GPU; model hosts are blocked).
Edit the backlog through `docs/IMPROVEMENT_BACKLOG_ARCHIVE.md`, then `python tools/backlog_index.py --write`.
