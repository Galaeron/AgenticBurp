# Session handoff (overwrite at the end of each session; 40 lines at most)

## 2026-12-29: rounds 3, 4 and 5 of the full borrow plan are in `main`
- `main` is `7bbcc19f`: rounds 3 and 4 (tested as `5c915f63`, Windows CI run 52369994445) and round 5 (`923d5e9a`, run 52393663193).
- Round 5: P13 (code, options, page directives; controls for calls to our listener), P15 (query languages, wrong types, repeated
  names), P16 (templates and Java objects that run code), `ffuf` stopped outside a run, tests that no longer fail by chance.
- Running on own branches: P17, P18 (first half), P19 (wave 8).
- The plan: [PLAN.md](.test-work/full-borrow-20261225/PLAN.md), 53 batches; rules in its CONTRACT.md. P05 is stopped; the
  owner decides about it.

## Verification
- Each batch: its own suite, conditions removed on purpose, and tries its author did not write. The combined commit: full
  suite on Linux and Windows; read the newest manual CI run on this branch.
- Not run: a live target, a real hosted model or key, real Docker with the rebuilt egress proxy, the Burp jar in Burp,
  P06's advice with a real model, a clean-machine install.

## Next (exact)
1. Verify P17, P18 and P19 per CONTRACT.md. The owner approved round 6 (these three) for `main` once its own Windows run passes.
   The rest is grouped (PLAN.md, "From 2026-12-29"): 36 batches in 13 groups, rounds 7 to 11, 3 sessions at most. Round 7: small repairs with
   P20 and P14; P21 with P22; P18b with P27. The owner decided D1 to D8 as recommended in PLAN.md (2026-12-29); the briefs of round 7 are in `.test-work`.
2. Owner, to upgrade: stop the harness; copy `harness/harness_state.db` and `harness/harness_jobs.db` somewhere safe (the
   first moves to schema 6, one way); `pip install -r harness/requirements.lock`; rebuild and reload the Burp jar; rebuild
   the egress proxy image (`python tools/egress_proxy_live_proof.py --build`); start.
3. Owner: set `transport.session_probe.path` to a page only a logged-in user gets. Without it, fixed access-control issues
   and recorded writes answer "could not test" on a retest, and two identical refusals leave a check undecided.
4. Old evaluation code: the owner agreed to delete what is unused. Done for eleven files and their tests (round 2 and the
   first commit of round 3). The web-objective drivers are in use (OWNER_RUNBOOK Priority 1) and stay.
5. The owner also wants a comparison with Strix now that the fixes are merged: same fresh target, same model, same budget.
6. Follow-ups: an engagement run over the clean twin, nightly; a page for each off-by-default leg in the batch that
   switches it on; enumeration can still agree by chance when a page varies among very few texts; one data
   directory for config, token and databases.
7. `function_level` stays off until a live trial. WG-5 waits for a test mailbox. `blind-target-2` is no longer blind:
   make a new target before the next blind benchmark.
