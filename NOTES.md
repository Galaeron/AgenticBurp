# Session handoff (overwrite at the end of each session; 40 lines at most)

## 2026-12-29: rounds 1 to 6 of the full borrow plan are in `main`
- `main` is `a5ccb5dc`: round 6 (`cb6badb8`, Windows CI run 52545588903): P17 (injection the browser runs), P18 (frames,
  cross-site leaks), P19 (OAuth flows).
- Round 7 on this branch, each verified: write ceilings per check and per finding, addresses in results, P20 (reset flow),
  P21 (sessions and ids), P14 (mail, exports, formats), P18b (browser storage), P22 (passwords of listed accounts), and a
  browser without a network of its own (`routed_context_options`). In work for round 8: P27 (`claude/r7c-upload-depth`,
  `claude/r8-upload-practice`), the owner's follow-ups (`claude/r8-owner-followups`), listed logins in outside tools.
- The plan: [PLAN.md](.test-work/full-borrow-20261225/PLAN.md), 53 batches; rules in its CONTRACT.md. P05 is stopped; the
  owner decides about it.

## Verification
- Each batch: its own suite, conditions removed on purpose, and tries its author did not write. The combined commit: full
  suite on Linux and Windows; read the newest manual CI run on this branch.
- Not run: a live target, a real hosted model or key, real Docker with the rebuilt egress proxy, the Burp jar in Burp,
  P06's advice with a real model, a clean-machine install.

## Next (exact)
1. The owner approved round 7 for `main` once its Windows run passes, and starting round 8 (briefs in `.test-work/p23-*`,
   `p24-*`, `p28-*`) after it. The owner decided D1 to D8 as recommended in PLAN.md. Round 8 needs a new approval for `main`.
2. Owner, to upgrade: stop the harness; copy `harness/harness_state.db` and `harness/harness_jobs.db` somewhere safe (the
   first moves to schema 6, one way); `pip install -r harness/requirements.lock`; rebuild and reload the Burp jar; rebuild
   the egress proxy image (`python tools/egress_proxy_live_proof.py --build`); start.
3. Owner: set `transport.session_probe.path` to a page only a logged-in user gets. Without it, fixed access-control issues
   and recorded writes answer "could not test" on a retest, and two identical refusals leave a check undecided.
4. Old evaluation code: the owner agreed to delete what is unused. Done for eleven files and their tests (round 2 and the
   first commit of round 3). The web-objective drivers are in use (OWNER_RUNBOOK Priority 1) and stay.
5. The owner runs the comparison with Strix by hand; no session spends money on it.
6. Follow-ups: an engagement run over the clean twin, nightly; a page for each off-by-default leg in the batch that
   switches it on; enumeration can still agree by chance when a page varies among very few texts; one data
   directory for config, token and databases.
7. `function_level` stays off until a live trial. WG-5 waits for a test mailbox. `blind-target-2` is no longer blind:
   make a new target before the next blind benchmark.
