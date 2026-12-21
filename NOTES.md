# Session handoff (overwrite at the end of each session; 40 lines at most)

## 2026-12-21: OpenHack, RedAmon and ARTEX comparison reviews and a combined plan (no code changes)
Branch `claude/busy-lovelace-gzkhy6`. Commit `5e3c5fc` (the OpenHack review) is pushed. The four-way
review below is untracked; the owner decides whether to commit it.

Done:
- `reviews/2026-12-21-openhack-comparison/REVIEW.md`: OpenHack `2789ead` against this checkout.
- `reviews/2026-12-21-four-way-comparison/REVIEW_AND_PLAN.md`: RedAmon `c0dc5f8` (MIT) and ARTEX
  `1f3d0d5` (AGPL) added. Section 1 lists exactly what was read; neither was read line by line, and
  nothing third-party was run.
- Headline: OpenHack, RedAmon and ARTEX give the model real tools; only AgenticBurp and OpenHack
  re-run the proof against a control. RedAmon records the model's own claim (confidence 80 or more),
  and its Kali network is a NAT bridge with no per-call host check. ARTEX checks receipts (bound
  traffic, verbatim quotes, no control needed) and denies sandbox egress by default.
- Plan: add an opt-in exploratory mode in which the model drives tools inside a sandbox with egress
  denied by default. Its output is leads, which reach a finding only through a harness proof with a
  harness control (or a lower tier, exploratory-reproduced). Phases 0 to 5 are in section 7.
- Tests run earlier this session: 196 passed (iterative, safety_gate and sqlmap suites).

Next (owner):
1. Decide on the plan's Phase 0 and Phase 1 (the per-run egress proxy on ToolBroker).
2. Readability: split `_analyze_inner` (886 lines).
3. Do not run ARTEX: its provenance is unverified (review section 5).

Still open from 2026-11-26 (carried):
1. Check main's CI on #36's merge commit (full suite and `dependency-audit-blocking`).
2. The owner decisions #33, #34 and #35 list (CURRENT_STATE.md open work 0 and 1).
3. Before 2027-01-31: drop or renew the tornado entries in `.github/pip-audit-allowlist.toml`.

Not verified: the full suite and the Java tests (not run this session); the clean-machine first run (DOC-3).

Edit the backlog through `docs/IMPROVEMENT_BACKLOG_ARCHIVE.md`, then `python tools/backlog_index.py --write`.
