# P01: clean-twin false-positive test

Base: `main` once the 2026-12-25 fix groups are merged. Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md).

## Problem
`harness/test_pipeline_gate.py` runs discovery to confirmation with a silent model
(`_SilentModel`), so it cannot show what happens when the model claims flaws that are not there. In the
D13 benchmark 11 of 43 reported findings were false, all from one coded check that confirmed whichever
finding it was handed (BN-1, fixed). No test would catch the next check that does the same.

## Requirements
1. **A look-alike app** in `harness/testing_fixtures/clean_twin.py`, on 127.0.0.1, standard library only,
   two user accounts. At least one page per class the harness can confirm by default or with
   `active_enabled`, each one looking vulnerable and being safe. Examples: a search that escapes its echo, a
   sequential id that refuses other users, a public list with ids, an error page with a fixed stack-like
   text, a redirect that accepts only its own host, a slow page, a login that answers alike for all users.
2. **A twin switch.** Each page has a vulnerable form, chosen per page at start. Default: all safe.
3. **An over-claiming model** in `testing_fixtures/fake_model.py`: for each exchange it returns a high-confidence
   finding for every class the asking agent may report, with believable evidence text. Deterministic.
4. **The test**, `harness/test_clean_twin.py`, through the real orchestrator; only the model is replaced:
   - all safe: no finding is confirmed and none is exported as proven, at passive defaults and with active checks;
   - per page: its vulnerable form confirms, and no other page does;
   - the over-claims did reach confirmation (count them), so an empty pass cannot look like success.
5. **A register** beside the app: class, page, and which check should stay quiet. A guard test fails when a
   check in `validators/registry.py` has neither a page nor a written reason. List today's gaps with reasons.
6. Wire it into the full tier. Aim for two minutes; split by class group if it needs more.

## If the safe app produces a confirmed finding
That is a real defect. Do not change the app or the assertion to hide it. Leave the test out of the
pushed branch, send the verifier the class and the reproduction by message, and carry on.

## Tests that must keep passing
`test_pipeline_gate`, `test_bm2_secure_twin_callers`, `test_onboarding_state`, plus the contract's list.
