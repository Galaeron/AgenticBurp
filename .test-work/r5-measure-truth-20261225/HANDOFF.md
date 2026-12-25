# R5 handoff: the benchmark measures what it says

Branch `claude/r5-measure-truth`, base `6c4c493`. One product module changed, on the verifier's word:
`harness/categories.py` (last section of "What changed"). No live model, no live target; every test runs on scripted models and 127.0.0.1.

## What changed, by requirement
1. **No model, no certificate.** `run_blind_eval.py` carries `degraded`, `partial_inference` and `agent_errors` per
   exchange. One such exchange makes the run not eligible, with the reason and the first error, in the driver's
   scorecard and in `strict_benchmark.py` (which now exits with 2). Its numbers stay visible on the run and enter
   no mean. An exchange the effort budget stopped (no flag says so) and a run without one model call count the
   same way. `test-target/detection_fixture.py` cached a failed agent's empty answer as "no findings"; it now refuses
   and never caches it, runs an old entry with an error again, and `score.py` gives no score (exit 2).
2. **Every false finding counts.** On a negative page every finding is a false positive, unknown class texts included
   (row `unmapped`, count `n_unmapped`). On a positive page a finding the 13 label names cannot express is counted
   in `n_unjudged_on_positives`, not judged. Scorer version 2.0.0.
3. **One class table.** `testing/class_table.py` reads classes through `categories.finding_class`; both scorers,
   `evidence_grade.py` and `web_objective_benchmark.py` use it. Label files are unchanged (their hash covers them).
4. **A confirmation counts as one.** `confirmed: true` counts; the test data is the stored result of the real
   open redirect check against the clean twin's vulnerable and safe page.
5. **A rule that can decide.** `evaluation/paired_comparison.py`; `ar10_scorer.py` uses it. Details below.
6. **Recorded context.** The benchmark reads `config.yaml` + `config.local.yaml` with the harness's own loader, then
   forces `active_enabled`, `allow_mutating_replay` and `autonomous_discovery` off. Digest per model from the
   server's model list, calls and tokens from the call ledger, else `unknown`. Repeats whose digest changed are
   not repeats (`same_inputs`).
7. **LIMITATIONS**, `testing/README.md` and the acceptance spec section 4.5 say it. No historic report changed.

**"Authentication bypass" is a class.** `categories.py` reads "authentication bypass" and "auth bypass" as `auth`.
Beside a named class the phrase is a qualifier: "Authentication Bypass / SQL Injection" (a label real runs filed)
stays `sqli`; adding the phrase alone would have made it two classes, so none. "JWT authentication bypass" stays `jwt`.
"Authentication bypass via SQL injection" had no class before and has none now (exact matching). The stored fingerprint
does not change (pinned in a test). **The issue id does** for a finding labelled with the bare phrase: its key held
the raw label and a per-finding part, now `auth` and neither, so several such findings on one endpoint become one issue.
**Routing moves with the class:** with active checks on, a finding with the bare phrase now also reaches `jwt_forge` and
`auth_sequence`, as "broken authentication" does. No route is lost, and nothing moves in the default configuration. The
30 entries in `validator_routing_golden.json` were updated for that; no other label moved.

**What the web-objective result shows** is said in one sentence in `docs/OWNER_RUNBOOK.md` Priority 1, in the
driver's `summary.md` and in `scorecard.json` (`scope`).

Three faults found on the way and fixed: the driver subtracted the previous exchange's tokens from a count that is per
call, so equal exchanges recorded 0 tokens; a rescore stamped its own clock time and a hash-dependent order into the
result, so one file scored twice never gave the same bytes (`rescore_run.py --json` writes the full scorecard). The
rescore command also opened, and would have created or migrated, the operator's `harness_state.db`; it now uses an
empty temporary store.

## The comparison rule
A case the candidate solves in more of its runs than the baseline is a win, in fewer a loss. Exact two-sided sign test
at 4 %; the 95 % interval joins the exact intervals of the win share (96 %) and of the untied share (99 %), so it
excludes 0 exactly when there is a verdict.

| Two equal models, 3 runs each, simulated (4,000 comparisons a row) | 22 cases | 60 | 200 |
|---|---|---|---|
| old rule: verdict | 49 % | 46 % | 43 % |
| sign test at 5 % (the draft) | 2.5 % | 3.2 % | 4.0 % |

The shipped 4 % level is stricter; its bound is checked exactly for every number of untied cases up to 199 and by
simulation in `harness/test_paired_comparison.py`.

Cases for a 25-point gain, verdict four times in five, one run per case: **31** if the better model loses no case,
**47** if it loses 5 %, **75** at worst (independent outcomes, 40 % against 65 %). Three runs per case bring the
last to 32 only if every case is a coin toss; where outcomes are fixed, repeats add nothing.

Seed binding (L9): no export states it, so it is reported and decides nothing. A failed or unknown other hard
criterion, in either arm, gives `not_eligible` with the reason. Before, only the winner's counted, so a crashed baseline
made the candidate "better".

## Requests and writes
The benchmark sends no target traffic. With active checks on, a finding labelled "authentication bypass" can now start the
two checks named above, within their own gates; off, nothing changes. New: one GET of the model server's own model list per run.

## Breaks tried
44 conditions broken one at a time: 43 made a test fail. The other (a set instead of a dict for `predictions` in
`eval_adapter.attribute_findings`) changes no output. One test first passed for the wrong reason (changed digest) and
was rewritten.

## Item 8: the deletion list
A commit of its own, `a2753c6`: reverting it leaves everything else as it is (later commits touch
none of these files). Tracked files only.

| Deleted | Lines | Replaced by | Imported by |
|---|---|---|---|
| `testing/reconcile_benchmark.py` | 786 | nothing: it only recomputed the 2026-09-23 reports, whose run files are not in the repository; its output is committed in `reviews/2026-09-23/benchmark/` | `config_manifest.py` (two constants, moved there), its test |
| `testing/test_reconcile_benchmark.py` | 427 | - (14 of its tests skip for want of those files) | - |
| `testing/pool_strict_runs.py` | 207 | `strict_benchmark.py`'s mean over eligible runs; `evaluation/paired_comparison.py` for a comparison | its test |
| `testing/test_pool_strict_runs.py` | 221 | - | - |
| **Total** | **1,641** | | |

Whoever still has the local-only `*_default_3x.json` or `*_strict_3x.json` files can recompute them with the last
version in git history.

Listed and **kept**, because the brief's keep rules apply:

| Kept | Lines | Why |
|---|---|---|
| `testing/run_web_objective_smoke.py`, `run_web_objective_efficacy.py`, `test_run_web_objective_{auth,efficacy,profile}.py` | 1,888 | `docs/OWNER_RUNBOOK.md` Priority 1 is running them; the smoke driver is the only caller outside tests that gives a run an `objective_task` (`harness/objective_completion.py`); nothing replaces them for a lab URL. The efficacy driver does pass each case's expected class to the runner: its scores are not blind |
| `testing/web-objective-benchmark/` | 146 | the selection of 50 cases exists nowhere else; `web_objective_benchmark.py` reads the format |
| `evaluation/ar10_{acceptance,freeze,scorer}.py` | 875 | the freeze and its seal are reused; the rule on medians inside the scorer is gone |
| `testing/passive_study_summary.py` | 135 | `harness/verification_snapshot.py` requires it; it reconciles no past run |

With the first two rows the total is 3,675, the "about 3,700" the owner agreed to. Deleting the drivers as well also
needs: the runbook section, the `verification_snapshot.py` list, `EfficacyCallerTests` and one test of
`test_web_objective_benchmark.py`, and a decision on `objective_completion.py`.

## Deviations
- Base: the container was checked out at `2ee3f95`, without this brief; the branch starts at the remote tip `6c4c493`.
- `score.py` states `n_unmapped` but its precision still leaves those findings out: the brief names `strict_score.py`
  only, and the floors in `scored.yml` were set on the old figure.
- The new sentinel is `unknown`; `eval_adapter.py` still writes `unavailable` where a caller passes nothing.
- Existing tests changed because the rule or a name changed: the class names in the pinned scorer reports (every
  figure is as pinned), the `unavailable` digest, the AR-10 decision tests.
- `ablation_harness.py` keeps `config.yaml` + `--overlay`: its overlay is explicit and recorded.

## Not tested
A real model server's model list, a real benchmark run, Windows.

## Question for the owner
Delete the web-objective drivers too (table above)? The verifier brings it to the owner; until then they stay.

Settled by the verifier: "authentication bypass" reads as `auth`; NoSQL injection and DOM XSS stay classes of their own,
because a label names the exact class (stated in `class_table.py` and `testing/README.md`).

## Changelog lines
- Benchmark: a run in which a model call failed is not eligible and says why; failed answers are never cached or scored.
- Benchmark: findings of unknown classes count as false positives on clean pages (`n_unmapped`); both scorers read
  classes with the product's table. Precision is lower than, and not comparable with, earlier scores.
- Benchmark: the web-objective scorer counts `confirmed: true`.
- Evaluation: two models are compared case by case with an exact test and a 95 % interval
  (`evaluation/paired_comparison.py`); equal models get a verdict at most 4 % of the time, before 43 to 49 %.
- Benchmark: runs use `config.local.yaml` as a normal run does (target traffic stays off) and record the model digest and
  token counts, or `unknown`.
- Docs: LIMITATIONS says recall was measured on traffic that already held the attack and cannot be recomputed here.
- Removed: `testing/reconcile_benchmark.py` and `testing/pool_strict_runs.py`.
- Classes: "authentication bypass" and "auth bypass" read as `auth`; such findings on one endpoint now form one issue, so
  their issue ids change once. With active checks on they also reach the JWT and session checks.
- Evaluation: the web-objective report says that it shows whether a named flaw can be proven, not whether it would be found.
