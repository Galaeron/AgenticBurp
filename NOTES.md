# Session handoff (overwrite at the end of each session; 40 lines at most)

## 2026-12-21: OpenHack comparison review (no code changes)
Branch `claude/busy-lovelace-gzkhy6` at `c1d0db3` (main after #36). Nothing committed or pushed.

Done:
- Reviewed openhackai/OpenHack `2789ead` against this checkout for detection and cleanliness.
  Write-up: `reviews/2026-12-21-openhack-comparison/REVIEW.md` (untracked; the owner decides whether
  to commit it).
- Headline: OpenHack gives a frontier model a free `bash` tool in a Docker sandbox (sqlmap, ffuf,
  jwt_tool, Playwright). AgenticBurp's model never runs a tool or picks a URL. It chooses values on
  captured requests (iterative_agent) or one of 3 experiment kinds; the harness runs every tool.
- Ran here: `test_iterative_agent`, `test_iterative_typed_actions`, `test_iterative_header_policy`,
  `test_safety_gate`, `test_sqlmap_validator`: 196 passed (Python 3.13 scratch venv). OpenHack's
  tests were read, not run (running third-party code was refused).

Next (owner):
1. Decide which review section 4 items to schedule: a sandboxed exploit leg proven by a harness-run
   PoC with a control, gray-box route extraction, wiring in or deleting `fix_verifier.py`, dedupe as
   findings arrive, a mail sink.
2. Readability: split `_analyze_inner` (886 lines) and the `_engagement_stage_*` functions into named
   steps (review section 6).
3. For a numeric detection comparison, run OpenHack on the owned Juice Shop (:3002) with the
   scoreboard as oracle.

Still open from 2026-11-26 (carried):
1. Check main's CI on #36's merge commit (full suite and `dependency-audit-blocking`).
2. The owner decisions #33, #34 and #35 list (CURRENT_STATE.md open work 0 and 1).
3. Before 2027-01-31: drop or renew the tornado entries in `.github/pip-audit-allowlist.toml`.

Not verified: the full suite and the Java tests (not run this session); the clean-machine first run (DOC-3).

Edit the backlog through `docs/IMPROVEMENT_BACKLOG_ARCHIVE.md`, then `python tools/backlog_index.py --write`.
