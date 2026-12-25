# R5: the benchmark measures what it says

Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md). Product behaviour does not change, except where item 6 says so.
Never open an answer key or a blind target's `app.py`.

## Requirements
1. **No model, no certificate.** `testing/blind-target-2/run_blind_eval.py` drops `degraded`, `agent_errors` and
   `partial_inference` from each analysis, so `testing/strict_benchmark.py` calls a run with a dead model complete and
   eligible. Carry them; any such exchange makes the run not eligible, with the reason; never cache a report with an error.
   `harness/review_outcome.py` may arrive from a parallel batch: do not depend on it.
2. **Every false finding counts.** `testing/strict_score.py` drops findings outside its 13 class names, so precision is
   overstated. Use `harness/categories.py`, count the rest as false positives on negatives, report `n_unmapped`.
3. **One class table.** `testing/score.py`, `strict_score.py` and the product disagree (CSRF is SSRF in one; an XSS finding
   satisfies an SQLi label). Use the product's.
4. **A confirmation counts as one.** `testing/web_objective_benchmark.py` must read `confirmed: true` as the harness writes it; build
   the test data from a real check result.
5. **A rule that can decide.** `evaluation/ar10_acceptance.py` returns "unknown" for seed binding on every path, so no comparison
   finishes, and three runs against three gives a verdict 40 to 48 % of the time between equal models. Replace the rule with a
   paired one over cases, with an interval; "no difference shown" is a valid answer. Show by simulation that two equal
   models get a verdict at most 5 % of the time, and state how many cases a 25-point gain needs.
6. **Recorded context.** The benchmark loads the same configuration layers as a run and records the model digest and token
   counts, or "unknown", never 0 or a guess.
7. **Say what is not known.** LIMITATIONS: recall was measured on traffic that already held the attack; the recorded
   figures cannot be recomputed from the repository. Do not change historic reports.
8. **Delete superseded evaluation code, last and in its own commit.** The owner agreed to about 3,700 lines. First write the list in
   HANDOFF.md: file, lines, what replaces it, who imports it. Candidates: code that only reconciles past runs, the
   web-objective driver and manifest (it is told the expected class), the AR-10 parts item 5 replaces. Keep
   `ar10_freeze.py` if its seal is reused, and anything a workflow, a document in use or another module needs.
   Nothing on the list may hold results or data that exist nowhere else. If in doubt, list it and keep it.

## Tests
- a dead model, a model that dies half way, one that answers prose: not eligible, reason named;
- 96 invented findings of unknown classes on clean pages lower precision;
- the same result file scored twice gives the same bytes;
- the orphan-test and import guards still pass after the deletion commit.
