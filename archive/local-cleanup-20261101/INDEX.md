# Local cleanup archive — 2026-11-01

Batch 1: four database backups moved with explicit user approval.
All destination SHA256 hashes match the pre-move inventory. No files deleted.
Database files remain local and ignored; do not commit captured data.

| Original path | Archived path | SHA256 |
|---|---|---|
| harness/harness_cache.db.bak-pre-step5 | database-backups/harness_cache.db.bak-pre-step5 | 30BAEC079BFC239C511B8D415FF1A52DAE8B6833AC34FB07F89796E233B26781 |
| harness/harness_cache.db.bak-pre-step5b | database-backups/harness_cache.db.bak-pre-step5b | 10178F419C39341EB55458ADAC56447462898C779F60F1D4D1B259D68CF88475 |
| harness/harness_state.db.bak-pre-step5 | database-backups/harness_state.db.bak-pre-step5 | 0696CCDBBAF6439B4C30BCE457AF090F3170FEC831E01E56BA9B37010D139018 |
| harness/harness_state.db.bak-pre-step5b | database-backups/harness_state.db.bak-pre-step5b | 6938DD2CFA2E73B34376446A114E276BF04A59ADBFAC78E05E647F5E4C7BA1A0 |

Historical references to the original harness/*.db.bak-pre-step5* files
remain unchanged; the table above resolves them to their archived locations.

Evidence and restoration commands:
../../.test-work/cleanup-inventory-20261101/RESTORE.md
../../.test-work/cleanup-inventory-20261101/completed-moves.jsonl

## Batch 2 — archived registered worktrees

Approved and completed 2026-11-01 using git worktree move. Branches and files
remain intact. Worktrees remain registered; this is relocation, not deletion.

| Original directory | Current directory | Branch |
|---|---|---|
| .test-work/wt-agent-dupes | archive/local-cleanup-20261101/worktrees/wt-agent-dupes | codex/assessment-agent-dupes |
| .test-work/wt-e1-review | archive/local-cleanup-20261101/worktrees/wt-e1-review | codex/assessment-e1-review |
| .test-work/wt-e6-model | archive/local-cleanup-20261101/worktrees/wt-e6-model | codex/assessment-e6-model |

Each retains HEAD e8855e3bc4c95b9086a05dc598d88791a2d4fe14 and 992 files.
Tracked status is unchanged; the sole untracked sitecustomize.py hash matches.
File paths, sizes and modification times match the inventory except the Git
administrative pointer, which Git updates during relocation. No protected
file contents were read for verification.

Evidence: ../../.test-work/cleanup-inventory-20261101/batch2-completed.jsonl.
Reverse commands: ../../.test-work/cleanup-inventory-20261101/BATCH2_PROPOSAL.md.
Restoration moves require separate approval. Never move these folders manually;
use Git so registration stays valid.

## Batch 3 — historical verification snapshots

Approved and completed 2026-11-01. All 1,677 files (21,427,190 bytes) retained;
every archived SHA256 matches its pre-move manifest. No deletions.

| Original directory | Current directory |
|---|---|
| .test-work/xverify-b9b2b377 | archive/local-cleanup-20261101/verification-snapshots/xverify-b9b2b377 |
| .test-work/xverify-d6c42483 | archive/local-cleanup-20261101/verification-snapshots/xverify-d6c42483 |

Historical review paths are explained in
reviews/2026-10-17-x02-x03-x08-verification-01/ARCHIVE_LOCATION.md (from repo root).
Evidence and restoration: .test-work/cleanup-inventory-20261101/batch3-completed.jsonl
and BATCH3_PROPOSAL.md. Restoration moves require separate approval.
