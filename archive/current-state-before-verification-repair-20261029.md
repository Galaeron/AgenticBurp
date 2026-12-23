# Current state — 2026-10-25

## Active integration batch
- Worktree `.test-work/wt-assessment-integration`, branch `codex/assessment-integration`.
- Base PR #1 `9866784`; assessment-only repairs ported as `b4bf1fb`, then RV-T,
  RV-U and Ticket 5 integrated through `4234506`. Additional repairs are uncommitted.
- Tickets 1/7 focused callers pass; Ticket 2 snapshot controls pass. Tickets 3/4
  capture/coverage callers pass; Ticket 6 accounting/SQL audit is finishing.
- First integrated full failed; snapshot, fixture and shutdown repairs are staged.
- Combined full: Python3.14 passes; Python3.12 has two tool-cancellation failures.
- Cancellation repair is active. No live assessment or push.
- Batch brief and per-ticket handoffs: `.test-work/assessment-integration-20261023/`.
- Main checkout WIP remains untouched. The isolated batch results below are
  historical inputs, not verification of the current combined source.

## Checkout and integration boundary
- Main checkout: `reconciliation-backlog` at `f563730`, base `474ad511`; extensive
  pre-existing WIP is preserved. This is NOT the current PR #1 tip.
- PR #1 tip verified through GitHub: `9866784`; CI passed at that commit.
  RV-O through RV-S and the cross-request fix batch are already on that tip.
- Do not reset, merge over, or stage the dirty main checkout wholesale. W1–W4
  disposition: docs/I01_CANDIDATE_MANIFEST_2026-10-17.md.
- Main's uncommitted assessment repairs overlap newer PR validators. Separate
  them from older WIP and reconcile onto the approved catch-up branch first.
- Safe config.yaml remains unchanged. Live settings belong only in ignored local
  config. Preserve unrelated worktrees, runtime artifacts and the prior server.

## Completed isolated batches (now integrated locally; not pushed)
- RV-U: branch `rv-u-swallowed-sends-2`, `.test-work/wt-rvu`, commit `d74889c`.
  Both Python 3.14 and 3.12: focused 46, precondition 74, smoke 147, full exit 0.
  Full: 3977 harness, 38 pytest, 381 evaluation (17 skips), 59 integrity.
  Six reverted-validator controls and a redaction mutant were detected; restored
  focused tests passed. Handoff: .test-work/rv-u-swallowedsends-20261021/HANDOFF.md.
- Ticket 5 callbacks: branch `repair-t5-callbacks`, `.test-work/wt-t5`, `9dd4531`.
  Python 3.12: focused 75, precondition 74, smoke 147, full exit 0 (3942 harness,
  38 pytest, 381 evaluation/17 skips, 59 integrity). Nine extra command-injection
  controls passed. Final full on 3.14 NOT run; no Java changes/build claim.
  Container callback controls passed with synthetic target responses and real
  callbacks from the owned container; this was not a vulnerability assessment.
  Handoff: .test-work/repair-t5-callbacks-20261021/HANDOFF.md.
- RV-T: branch `rv-t-cross-request-decisions`, `.test-work/wt-rvt`, commits
  `c0c8787` + `ad2466d`. Final focused 90 and borrowed-driver control passed.
  Final Python 3.14 and 3.12: precondition 74, smoke 147, full exit 0; 3980 harness,
  38 pytest, 381 evaluation (17 skips), 59 integrity. Source hashes unchanged.
  Handoff: .test-work/rv-t-crossrequestdecisions-20261021/HANDOFF.md.
- Branch-specific green results do not establish integration of these branches
  with each other or with main-checkout repairs. No release/live-recall claim.

## Agreed next order
- docs/ACTIVE_ASSESSMENT_REPAIR_PLAN_2026-10-21.md owns the eight repair tickets.
- After catch-up: Tickets 1–2 first; Ticket 3 also waits for RV-T, then Ticket 4;
  Ticket 6 follows 4; Ticket 7 follows 1. Ticket 5 is independently prepared.
- Ticket 1 retains the owner's shared unnamed site-history default; an optional
  engagement_id names an isolated pile. Do not restore analyze:<uuid> partitions.
- Ticket 8 is last: integrated offline green source, current service/reachability
  checks and fresh owned server/cache. Owner authorized the full local Juice Shop
  run, including discovery and variation, after repairs; use owned port 3002.
- Latest historical assessment was incomplete (169/4433 executed), oversized
  polling result unavailable, and its full gate failed. See repair-plan evidence.
- User's Windows CI traceback is already fixed by `c4435fc`: close RunContext
  in the same asyncio.run lifecycle. Old main at `4386e47` lacks it; PR #1 has it.
  Owner chose to keep that fix in PR #1, not prepare a standalone main patch.

## Verification and handoff discipline
- Read bounded summaries and failure blocks, never full suite logs. Verify exact
  process ownership before restarting/stopping a run; interrupted is not green.
- Use in-repo isolated worktrees and untracked sitecustomize.py + PYTHONPATH to
  prevent editable-install leakage. Sandbox loopback tests required escalation.
- Keep source unchanged during verification. Preserve caller tests, adjacent
  negative controls and defect injections; skips are not proof.
- Current batch locations and resume pointers: NOTES.md. Start a new task/session
  for subsequent batches; leave a precise BATCH.md/HANDOFF.md per batch.

## Other open work and retained decisions
- Implementation guide: docs/I01_I17_IMPLEMENTATION_GUIDE_2026-10-17.md.
  Remaining plan: docs/REMAINING_IMPLEMENTATION_PLAN_2026-10-17.md.
  Review triage: docs/CODE_REVIEW_02_TRIAGE_2026-10-19.md (PR-tip version is newer).
- WIP separation still gates RV-K/UI work and some persistence fixes; I16 operator
  configuration/report integration remains separate from these backend batches.
- I03 approved bounded writes; I04 real-target CSRF remains manual-check only;
  I09 is evidence-only. Stored SSTI remains opt-in with explicit write allowance.
- Legacy efficacy, release, live Burp and remaining owner-decision details are
  preserved in archive/current-state-before-rv-tu-20261022.md. That snapshot is
  historical/reported, not current verification; read only for a relevant ticket.


