# Session handoff (overwrite at the end of each session; 40 lines at most)

## 2026-12-28: rounds 3 and 4 of the full borrow plan, on `claude/tender-darwin-8xspa9`
- `main` is `be57535c`: round 2 (R2b, R2c, R3, R4, R5, P03, P04, P06), merged after Windows CI run 51858323608 passed.
- Round 3 is `fc07a870`: P07, P08, P10, R5b, R6 and the repair of confirmations on pages that answer at random. Its Windows runs
  (52302615360, twice) failed on speed limits and on a test that fails by chance in 3 % of runs; both repaired later.
  It goes into main with round 4, which contains it: `5c915f63`, Windows run 52369994445, approved if that passes.
- Round 4, on top of it: P09 (token keys), P11 (browser messages), P12 (public backends), `jwt_forge` proven by order, and
  the two speed tests measured against the machine. Running on own branches: P13, P15, P16 (wave 7).
- The plan: [PLAN.md](.test-work/full-borrow-20261225/PLAN.md), 53 batches; rules in its CONTRACT.md. P05 is stopped; the
  owner decides about it.

## Verification
- Each batch: its own suite, conditions removed on purpose, and tries its author did not write. The combined commit: full
  suite on Linux and Windows; read the newest manual CI run on this branch.
- Not run: a live target, a real hosted model or key, real Docker with the rebuilt egress proxy, the Burp jar in Burp,
  P06's advice with a real model, a clean-machine install.

## Next (exact)
1. When run 52369994445 passes, merge `5c915f63` into main. After it: rebuild and prove the egress proxy image, load the
   new jar (R6), archive the sessions of P09, P11 and P12. Round 5 (P13, P15, P16, the ffuf block; not P17 or later) is approved too, once its own Windows run passes;
   then archive the sessions of P13, P15 and P16 (idle, nothing unpushed, tip in main).
2. Owner, to upgrade to round 2: stop the harness; copy `harness/harness_state.db` and `harness/harness_jobs.db` somewhere safe (the
   first moves to schema 6, one way); `pip install -r harness/requirements.lock`; rebuild and reload the Burp jar; rebuild
   the egress proxy image (`python tools/egress_proxy_live_proof.py --build`); start.
3. Owner: set `transport.session_probe.path` to a page only a logged-in user gets. Without it, fixed access-control issues
   and recorded writes answer "could not test" on a retest, and two identical refusals leave a check undecided.
4. Old evaluation code: the owner agreed to delete what is unused. Done for eleven files and their tests (round 2 and the
   first commit of round 3). The web-objective drivers are in use (OWNER_RUNBOOK Priority 1) and stay.
5. Verify P13, P15 and P16 per CONTRACT.md; then wave 8 of PLAN.md, a brief first (3 sessions at most).
   Round 5 starts at the commit that stops `ffuf` outside a run (owner's decision, 2026-12-28).
   The owner also wants a comparison with Strix once the fixes are merged: same fresh target, same model, same budget.
6. Follow-ups: an engagement run over the clean twin, nightly; a page for each off-by-default leg in the batch that
   switches it on; enumeration can still agree by chance when a page varies among very few texts; one data
   directory for config, token and databases.
7. `function_level` stays off until a live trial. WG-5 waits for a test mailbox. `blind-target-2` is no longer blind:
   make a new target before the next blind benchmark.
