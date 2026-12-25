# Session handoff (overwrite at the end of each session; 40 lines at most)

## 2026-12-25: round 1 of the full borrow plan, on `claude/tender-darwin-8xspa9`
- `main` is `93080c70`: the five fix groups A to E, merged after Windows CI run 51779768189 passed.
- This branch adds round 1: P01 clean twin (`claude/p01-clean-twin`), P02 hosted models (`claude/p02-model-access`) and
  R2a fewer false confirmations (`claude/r2a-false-confirms`). Detail: CHANGELOG.md, "Hosted models, and fewer false
  "confirmed" results", and each batch's HANDOFF.md under `.test-work/`.
- The plan: [PLAN.md](.test-work/full-borrow-20261225/PLAN.md), 53 batches; rules in its CONTRACT.md. In progress on
  their own branches: P03, R2c (`claude/r2c-report-truth`), R3 (`claude/r3-agent-gate`). Done and verified, for round 2:
  R2b and P04.

## Verification
- Each batch: its own full suite, conditions removed on purpose, and pages its author did not write. The combined
  commit: full suite on Linux and on Windows; read the newest manual CI run on this branch.
- Not run: a live target, a real hosted model or key, the Burp jar loaded in Burp, a clean-machine install.

## Next (exact)
1. Windows run 51789723386 (`ffad8650`) was red: queued evidence writes were too slow there (one connection each), and two
   tests held or waited wrongly for a file. Fixed on this branch; read the newest run. Red: fix
   first. Green: ask the owner to approve merging round 1. An approval covers one round.
2. The CI run of `main` at `93080c70` was red for one of those two tests only (`test_engagement_stores`). Read the next
   nightly run: only it runs all modules in one process.
3. Owner: stop the harness, copy `harness/harness_state.db` somewhere safe, `pip install -r harness/requirements.lock`,
   rebuild and reload the Burp jar (the jar and harness upgrade together), then start. A wrong name or a repeated
   section in `config.local.yaml` stops the start with a message.
4. Verify P03, R2c and R3 per CONTRACT.md (3 sessions at once at most), then combine round 2.
5. Follow-ups: an engagement run over the clean twin, nightly; a page for each off-by-default leg in the batch that
   switches it on; enumeration can still agree by chance when a page varies among very few texts.
6. `function_level` stays off until a live trial. WG-5 waits for a test mailbox. `blind-target-2` is no longer blind:
   make a new target before the next blind benchmark.
