# Session handoff (overwrite at the end of each session; 40 lines at most)

## 2026-12-08: VG-0 to VG-9 of docs/VALIDATION_IMPROVEMENT_GUIDE.md, all done and live-verified
Branch `ccr-3f14da8e-f0sg8f` (pushed, no PR yet), base main `c1d0db3` + the guide. One subagent per
task in its own worktree; each commit reviewed and cherry-picked here. Per-task HANDOFFs and live
evidence (main checkout, untracked): `.test-work/vg*-2026120[78]/`, `.test-work/vg-live-*`.

Done (CHANGELOG, Unreleased, by VG id): VG-0 docs; VG-1 WAF page is not a denial; VG-2 `effects`
on every validator; VG-3 cross-leg negatives; VG-4 adaptive pacing (off); VG-5 SPA "blocked by
<vendor>"; VG-6 takeover sends nothing outside a run; VG-7 callback-only SSRF/XXE capped at medium;
VG-8 read-only oracle (`oracle.read_only_default`, shipped OFF); VG-9 one resend after a park for
16 opted-in read-only checks (needs `throttle.adaptive.enabled`).

Live checks (owned Juice Shop 20.5.0 on :3002 in docker, real `harness.server`, a stand-in model for
`/analyze`; no Ollama here): each task compared with base, WAF/flag on and off. Not exercised live:
model-driven agent paths, VG-7's split-off finding path, VG-8 on a check with no effects, loading the jar in Burp.

Verification on `4935e54` (Python 3.13, Playwright 1.63.0 venv with --system-site-packages):
smoke 242 OK; precondition 74 OK; full exit 0 (unittest 7645 OK, 8 skipped; pytest 38; testing/ 452 OK; eval 60 OK).
The earlier 20 `test_browser_experiments` failures were the missing Python `playwright` package only.

Owner questions:
1. VG-8: shipping `read_only_default: true` breaks 8 existing tests that count CSP/CORS requests
   (test_evidence_only_verdicts x2, test_host_level_reuse.HeaderAuditReuseTests x4,
   test_owner_decisions_rvr.CorsReflectionNoteTests x2). Pin them off, recount, or keep it off?
2. sensitive_file reads a 429 as "no longer served" (not_confirmed); idor_read counts a 429 as a held
   control. Make 429/503 inconclusive (new task)?
3. Pre-existing bugs found, not fixed: the shared cookie jar in `run_context._target_client` sends a
   login's cookies on "anonymous" controls (reproduced on c1d0db3); Luhn matches `/metrics` floats.

Exact next step: owner answers 1-3 and says whether to open the PR to main.
Edit the backlog through `docs/IMPROVEMENT_BACKLOG_ARCHIVE.md`, then `python tools/backlog_index.py --write`.
