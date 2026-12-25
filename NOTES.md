# Session handoff (overwrite at the end of each session; 40 lines at most)

## 2026-12-25: round 2 of the full borrow plan, on `claude/tender-darwin-8xspa9`
- `main` is `f8d79904`: round 1 (P01, P02, R2a), merged after Windows CI run 51818172927 passed.
- This branch adds round 2: R2b, R2c, R3, R4, R5, P03, P04, P06. Detail: CHANGELOG.md, from "Checks and reports that say what
  was not tested" to "Benchmarks", and "Unsafe agent"; each batch's HANDOFF.md under `.test-work/`.
- The plan: [PLAN.md](.test-work/full-borrow-20261225/PLAN.md), 53 batches; rules in its CONTRACT.md. On their own branches,
  not in this round: P07 (`claude/p07-hidden-inputs`), R5b (`claude/r5b-ci-docs`). Next: P08, brief in
  `.test-work/p08-timing-proof-20261225/BATCH.md`. P05 is stopped; the owner decides about it.

## Verification
- Each batch: its own suite, conditions removed on purpose, and tries its author did not write. The combined commit: full
  suite on Linux and Windows; read the newest manual CI run on this branch.
- Not run: a live target, a real hosted model or key, real Docker with the rebuilt egress proxy, the Burp jar in Burp,
  P06's advice with a real model, a clean-machine install.

## Next (exact)
1. Windows run 51858323608 of `0074c556` (round 2 ends there; later commits belong to round 3). Red: fix first. Green: ask the owner to approve merging round 2. An approval covers
   one round.
2. Owner, after the merge: stop the harness; copy `harness/harness_state.db` and `harness/harness_jobs.db` somewhere safe (the
   first moves to schema 6, one way); `pip install -r harness/requirements.lock`; rebuild and reload the Burp jar; rebuild
   the egress proxy image (`python tools/egress_proxy_live_proof.py --build`); start.
3. Owner: set `transport.session_probe.path` to a page only a logged-in user gets. Without it, fixed access-control issues
   and recorded writes answer "could not test" on a retest, and two identical refusals leave a check undecided.
4. Old evaluation code: the owner agreed to delete what is unused. Done for eleven files and their tests (round 2 and the
   first commit of round 3). The web-objective drivers are in use (OWNER_RUNBOOK Priority 1) and stay.
5. Verify P07 and R5b per CONTRACT.md (3 sessions at once at most), then start P08.
6. Follow-ups: an engagement run over the clean twin, nightly; a page for each off-by-default leg in the batch that
   switches it on; enumeration can still agree by chance when a page varies among very few texts; one data
   directory for config, token and databases.
7. `function_level` stays off until a live trial. WG-5 waits for a test mailbox. `blind-target-2` is no longer blind:
   make a new target before the next blind benchmark.
