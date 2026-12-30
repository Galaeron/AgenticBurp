# Session handoff (overwrite at the end of each session; 40 lines at most)

## 2026-12-30: all eleven rounds of the full borrow plan are built
- Rounds 1 to 9 are in `main`. On this branch: round 10 is commit `43ae041b` (P31, P32, P38 to P42, P44), and round 11 on top
  of it: P50 and P51 (report formats, alerts, pictures of proofs), P52 and P53 (answers for programs, accounts per client).
  Each merge needs the owner's approval once Windows CI passes.
- P43 was dropped by the owner on 2026-12-30: do not build it. No batch is left but P05.
- The plan: [PLAN.md](.test-work/full-borrow-20261225/PLAN.md), 53 batches; rules in its CONTRACT.md. P05 is stopped; the
  owner decides about it.

## Verification
- Each batch: its own suite, conditions removed on purpose, and tries its author did not write. The combined commit: full
  suite on Linux and Windows; read the newest manual CI run on this branch.
- Not run: a live target, a real hosted model or key, real Docker with the rebuilt egress proxy, the Burp jar in Burp,
  P06's advice with a real model, a clean-machine install.

## Next (exact)
1. The full suite on Linux and one Windows run for round 11, then the owner's word for the merge. The owner decided D1 to D8
   as recommended in PLAN.md. Team accounts, alerts and pictures are off by default: docs/USER_MANUAL.md says how to start.
2. Owner, to upgrade: stop the harness; copy `harness/harness_state.db` and `harness/harness_jobs.db` somewhere safe (the
   first moves to schema 6, one way); `pip install -r harness/requirements.lock`; rebuild and reload the Burp jar; rebuild
   the egress proxy image (`python tools/egress_proxy_live_proof.py --build`) and the agent-shell image; start.
3. Owner: set `transport.session_probe.path` to a page only a logged-in user gets. Without it, fixed access-control issues
   and recorded writes answer "could not test" on a retest, and two identical refusals leave a check undecided.
4. Old evaluation code: the owner agreed to delete what is unused. Done for eleven files and their tests (round 2 and the
   first commit of round 3). The web-objective drivers are in use (OWNER_RUNBOOK Priority 1) and stay.
5. The owner runs the comparison with Strix by hand; no session spends money on it.
6. Follow-ups: an engagement run over the clean twin, nightly; a page for each off-by-default leg in the batch that
   switches it on; enumeration can still agree by chance when a page varies among very few texts; the images of the outside
   tools were never built: build them on a Docker host and look at what they write; an option that hides internal addresses
   from models outside; one data directory for config, token and databases.
7. `function_level` stays off until a live trial. WG-5 waits for a test mailbox. `blind-target-2` is no longer blind:
   make a new target before the next blind benchmark.
