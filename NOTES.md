# Session handoff (overwrite at the end of each session; 40 lines at most)

## 2026-12-25: round 1 of the full borrow plan, on `claude/tender-darwin-8xspa9`
- `main` is `93080c70`: the five fix groups A to E, merged after Windows CI run 51779768189 passed.
- This branch adds round 1: P01 clean twin (`claude/p01-clean-twin`), P02 hosted models (`claude/p02-model-access`) and
  R2a fewer false confirmations (`claude/r2a-false-confirms`). Detail: CHANGELOG.md, "Hosted models, and fewer false
  "confirmed" results", and each batch's HANDOFF.md under `.test-work/`.
- The plan: [PLAN.md](.test-work/full-borrow-20261225/PLAN.md), 53 batches; rules in its CONTRACT.md. In progress on their own
  branches: R2b (`claude/r2b-false-clean`) and P04 (`claude/p04-graphql-suggest`). P03 has a brief and is not started.

## Verification
- Each batch: its own full suite, conditions removed on purpose, and pages its author did not write. The combined
  commit: full suite on Linux and on Windows; read the newest manual CI run on this branch.
- Not run: a live target, a real hosted model or key, the Burp jar loaded in Burp, a clean-machine install.

## Next (exact)
1. Read that Windows run. Red: fix first. Green: ask the owner to approve merging round 1. An approval covers one round.
2. Read the CI run of `main` at `93080c70`, then the next nightly run: only it runs all modules in one process.
3. Owner: stop the harness, copy `harness/harness_state.db` somewhere safe, `pip install -r harness/requirements.lock`,
   rebuild and reload the Burp jar (the jar and harness upgrade together), then start. A wrong name or a repeated
   section in `config.local.yaml` stops the start with a message.
4. Verify R2b and P04 per CONTRACT.md; start P03 when one of them is done (3 sessions at once at most).
5. Follow-ups: an engagement run over the clean twin, nightly; a page for each off-by-default leg in the batch that
   switches it on; enumeration can still agree by chance when a page varies among very few texts.
6. `function_level` stays off until a live trial. WG-5 waits for a test mailbox. `blind-target-2` is no longer blind:
   make a new target before the next blind benchmark.
