# Session handoff (overwrite at the end of each session; 40 lines at most)

## 2026-12-30: rounds 1 to 9 of the full borrow plan
- Rounds 1 to 8 are in `main`. Round 9 is this content: P34 to P37 (outside tools, ports and keys, names seen from outside),
  P46 to P49 (several agents, memory, steering, scripts and a function fuzzer), P33 and P45 (files read offline). Its merge
  needs the owner's approval once Windows CI passes.
- Next is round 10: P31 and P32 | P38 to P40 | P41 to P44; then round 11: P50 to P53.
- The plan: [PLAN.md](.test-work/full-borrow-20261225/PLAN.md), 53 batches; rules in its CONTRACT.md. P05 is stopped; the
  owner decides about it.

## Verification
- Each batch: its own suite, conditions removed on purpose, and tries its author did not write. The combined commit: full
  suite on Linux and Windows; read the newest manual CI run on this branch.
- Not run: a live target, a real hosted model or key, real Docker with the rebuilt egress proxy, the Burp jar in Burp,
  P06's advice with a real model, a clean-machine install.

## Next (exact)
1. Round 10: three briefs in `.test-work/`, three sessions, each verified by CONTRACT.md and merged here; then the full suite
   on Linux and one Windows run. The owner decided D1 to D8 as recommended in PLAN.md. Checkpoint 2 may run beside it.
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
