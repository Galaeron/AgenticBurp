# Latest session — 2026-10-28

Integration worktree: `.test-work/wt-assessment-integration`, branch
`codex/assessment-integration`. HEAD is `1370b6f`. Main-checkout WIP is preserved.
Nothing has been pushed or merged.

Done this session:
- `7203a44` sqlmap login repair (v8 missed login SQLi). The 2xx auth baseline gets
  `--code`, because the per-request token made sqlmap's stability check
  timing-dependent. The secondary differential's false probe no longer matches an
  empty-email account. Caller tests run over a real SQLite login, with a
  parameterized control.
- `1370b6f` coverage capability reconciliation (drafted by a parallel agent):
  - registered validators are wired into the drive;
  - unsupported_or_manual is split into named reasons;
  - host-level checks are counted once.
  Fixed here: cross_identity is exempt from the registry arming flag, which had
  dropped IDOR/BOLA.
- Pre-commit gates in an isolated copy passed on 3.12 (precondition 74, smoke 147,
  full 4840).
- prepare_live.py now has RUN_TAG v10, gate labels integrated-v10c and
  `--no-request-cap`.

Attestation passed: integrated-v10c on 3.12 and 3.14 (precondition, smoke, full 4840;
sources unchanged). integrated-v10-* is an invalid run, kept as evidence.
CURRENT_STATE.md is updated in 305c6e7. The temp worktree wt-sqlmap-gate is removed.

Exact next step: run the full live shape
for 8 hours with no request cap by following
`.test-work/assessment-integration-20261023/RUN_INSTRUCTIONS-v10-full.md`. Then write
the outcome to live-v10-gemma4-full/RUN_STATUS.md. The key check is whether sqlmap
confirms the login SQLi.

Later: proof dedup (one proof per vulnerability), coverage accounting (validator
declines count as not applicable), and the redaction false positive on "csrf"/"auth"
metric keys.

Files: HANDOFF.md, RUN_INSTRUCTIONS-v10-full.md, prepare_live.py and live_health.py
in the ticket dir.

2026-10-28 v10 analysis: completed read-only retrospective of the run and frozen source. Details and exact next step: .test-work/assessment-integration-20261023/HANDOFF.md and live-v10-gemma4-full/RETROSPECTIVE.md. No production changes, live rerun, or new gate claim. Main WIP preserved.

Follow-up v10 behavior analysis added to the same retrospective/handoff: concrete XSS route/render and basket ownership gaps; NoSQL adapter narrower than its category. Read-only source review, no new test claims.

Deeper v10 review: CORS compression reconstruction reproduced with synthetic transport, plus cached-inconclusive reuse identified. Evidence and limitations in batch RETROSPECTIVE.md/HANDOFF.md. No live target traffic or production changes.

Architectural v10 diagnosis saved with integration batch handoff: fragmented execution lifecycle, class-based dispatch, restricted action language, inactive narrow experiment loop, overlapping result semantics and cache equivalence assumptions. See live-v10-gemma4-full/ARCHITECTURAL_DIAGNOSIS.md for evidence, migration order and acceptance checks.

2026-10-28 implementation package: .test-work/assessment-integration-20261023/architecture-repair/START_HERE.md. Weak-model runbook plus architectural reviewer brief, with evidence mapping and staged acceptance. Details/next step in integration HANDOFF.md. Documents only; no new chat/model/run launched.

Implementation package revision 2 incorporates independent scope/sequencing review. Start with R1 CORS caller repair; see architecture-repair/START_HERE.md and integration HANDOFF.md. Diagnostics and bounded milestone replace mandatory broad migration.

2026-10-28 R1 implementation: isolated `.test-work/wt-cors-r1`, branch `codex/experiment-lifecycle-repair`, baseline `305c6e7`. CORS decoded-response reconstruction and real HTTP caller controls implemented; finalized baseline negative control fails as expected. Final Python 3.14.7 and 3.12.14 focused/precondition/smoke/full gates pass (full: 4845 harness, 38 native, 440 evaluation/17 skips, 59 integrity each); source hashes unchanged; diff check passes. Handoff/status: `.test-work/wt-cors-r1/.test-work/r1-cors-20261028/HANDOFF.md` and `SUMMARY.json`. R2 remains the next separate-session batch. Main WIP and frozen run artifacts preserved.

## 2026-10-29 — architecture repair continuation
- Continued in existing .test-work/wt-cors-r1, codex/experiment-lifecycle-repair, base 305c6e7; main WIP preserved.
- Independent sub-agent identified residual R1 standalone terminal-event ordering bug; corrected with real HTTP caller failure/secure controls.
- Detailed handoff and exact gate results: .test-work/wt-cors-r1/.test-work/r1-event-followup-20261029/HANDOFF.md and SUMMARY.json.
- Existing final integration freeze predates this edit. Smoke finds imported test bases unrecognized by discovery guard; broader architecture acceptance remains pending. No live assessment.
- Final checks for that follow-up: both runtimes focused 9/precondition 74 pass; both smoke fail discovery guard; 3.14 full exits 1 (15 failures, 4 errors); 3.12 full interrupted/unverified. Exact failure inventory and next command are in the linked handoff.

## 2026-10-29 — remaining verification failures resolved
- Implementation remains .test-work/wt-cors-r1 / codex/experiment-lifecycle-repair, base 305c6e7; all existing WIP preserved.
- Handoff: .test-work/wt-cors-r1/.test-work/verification-repair-20261029/HANDOFF.md. Exact final evidence is SUMMARY.json/FREEZE.json; independent-review scope is REVIEW.md.
- Both Python 3.14.7/3.12.14: focused 158, precondition 74, smoke 149, full exit 0 (4930 unittest, 38 native, 440 evaluation with 17 skips, 59 integrity).
- Corrected test discovery/doubles and storage-test isolation; retained safety/deadline/cache/missing-principal controls. Real HTTP execution is now retained in reporting when a later step is unavailable or denied, without changing verdicts or execution permissions.
- Source hashes and isolated snapshot inventory unchanged; whole diff check passes. Main CURRENT_STATE was refreshed after preserving its previous content in archive/. No live assessment or commit/push.

## 2026-10-29 — acceptance-record reconciliation
- Handoff/status: .test-work/wt-cors-r1/.test-work/acceptance-reconciliation-20261029/HANDOFF.md and STATUS.md.
- A-U matrix,06/07 gate status and missing handoffs now distinguish final green verification from unresolved architecture acceptance.
- Original D0 v2 inventory5/8 and v3 results8/8 preserved separately; no fresh final-freeze D0 claimed. Independent document audit and root source-hash checks passed; no harness changes or workflow execution.
- Overall milestone remains unaccepted. Requirements depending on autonomous exploitation validation remain outside this defensive scope; no repeated authorization is requested.

## 2026-10-30 — saved-run capture/report diagnosis
- Run 7d6b115acbec: 74 missing_template labels are an unchecked fallback in its saved source; six cookie-bearing seed captures match none of the supplied identities (anonymous or Authorization-based users).
- Read-only diagnosis; no runtime/code changes or new test claims. Details and next step: .test-work/capture-report-diagnosis-20261030/HANDOFF.md.
- Follow-up instructions: docs/FIXED_SOURCE_VERIFICATION_2026-10-30.md. Current implementation HEAD observed as bcc2b95; verify source inventory/import paths and rerun offline gates before a passive trial. Documentation only; no new suite results.

## 2026-11-01 — Brotli security dependency update
- Patched main and existing implementation dependency declarations for CVE-2026-111497.
- Brotli 1.2.1 requires mitmproxy 12.3.1 plus minimal compatible companion updates.
- Fresh install / dependency check / benign decoding pass; proxy addon 22 tests pass.
- Smoke/full/precondition did not complete and were stopped; deployed runtimes not updated.
- Details and exact next command: .test-work/brotli-security-20261101/HANDOFF.md.

## 2026-11-01 — cleanup inventory and narrow ignore rules
- 744 existing generated/dependency entries excluded from status; files remain in place.
- Inventoried 71 worktrees; 9 with tracked edits, 62 with untracked entries, 4 inaccessible.
- No moves/deletes. User approval required for each move/delete command in a shown batch.
- Handoff and first exact move proposal: .test-work/cleanup-inventory-20261101/HANDOFF.md and PROPOSED_MOVES.md.

## 2026-11-01 — approved cleanup Batch 1 complete
- Four historical database backups archived; all pre/post SHA256 hashes match.
- Index: archive/local-cleanup-20261101/INDEX.md; local database files ignored.
- No deletions. Restoration mapping and evidence: .test-work/cleanup-inventory-20261101/RESTORE.md and completed-moves.jsonl.
- Any further move/delete batch requires separate user approval.

## 2026-11-01 — worktree archive Batch 2 proposed
- Read-only review of three baseline worktrees found no tracked edits/ignored files;
  each retains one import-isolation helper, and commits are contained in active implementation.
- Git-aware moves proposed to preserve files/branches; no disk or worktree-count reduction claimed.
- No moves/deletes performed. Approval pending: .test-work/cleanup-inventory-20261101/BATCH2_PROPOSAL.md.

## 2026-11-01 — approved cleanup Batch 2 complete
- Git-moved wt-agent-dupes, wt-e1-review and wt-e6-model into archive/local-cleanup-20261101/worktrees/.
- All three verified: same HEAD/branches, 992 files each, unchanged tracked status and helper hashes.
- No deletions; registration count and disk usage unchanged. Future moves require fresh approval.
- Evidence/restoration: .test-work/cleanup-inventory-20261101/batch2-completed.jsonl and BATCH2_PROPOSAL.md.

## 2026-11-01 — Batch 3 snapshot archive proposed
- Two historical X02/X03/X08 review exports inventoried and hashed; 1,677 files,
  1,348 visible untracked entries. Product findings remain unresolved in the review.
- Historical path references will get a relocation note if approved; no moves yet.
- Exact proposal: .test-work/cleanup-inventory-20261101/BATCH3_PROPOSAL.md.

## 2026-11-01 — approved cleanup Batch 3 complete
- Two historical xverify exports archived; all 1,677 SHA256 hashes matched.
- 1,348 former untracked entries now archived/ignored; nothing deleted.
- Historical review has ARCHIVE_LOCATION.md; original evidence unchanged.
- Handoff/evidence: .test-work/cleanup-inventory-20261101/HANDOFF.md and batch3-completed.jsonl.
- Further moves/deletes require separately approved command batches.

## 2026-11-01 — Batch 4 proposed
- Largest remaining areas contain live evidence and repeated exports, not mostly caches.
- Only two explicitly invalidated v10 snapshots proposed for archive; 1,894 files
  hashed, 1,816 visible untracked entries. v10c/live/remediation evidence remains in place.
- No moves/deletes. Exact commands and safeguards: .test-work/cleanup-inventory-20261101/BATCH4_PROPOSAL.md.
