# HANDOFF O3: burst cancellation, workflow misuse, optimistic lock

Branch `owner-o3` (worktree `.claude/worktrees/owner-o3`), base `40b70b9`. Implementation
commit `42fd5e1`. Not pushed. No default changes: every new path needs an opt-in that was
already off (a synchronised `burst_sync`, `validators.workflow_misuse.enabled`,
`validators.optimistic_lock.enabled`).

## 1. Abandon a burst cancelled after priming (q9)
- `harness/transport_burst.py`: `_abandon_if_cancelled` runs after every copy is primed and
  before the release, in `_last_byte` and in `_single_packet` (after the HEADERS/partial
  DATA write, before the final frames). If `ctx.cancel.cancelled` (and the burst is not an
  `allow_cancelled_cleanup` one), each primed copy is marked abandoned and its connection
  closed with the final byte/frame unwritten. Each abandoned copy's outcome is
  `call.refuse(..., "cancelled", ..., "burst_abandoned", <reason>)` (not executed, so the
  legs' SendFailures count it as refused, never a negative); `dispatch["abandoned"]` holds
  the reason ("burst abandoned: ... nothing was released (the request budget reserved at
  admission stays spent)"); `sent` stays 0, `spread_ms` None. The key is added only when
  abandoned, so the dispatch shape is otherwise unchanged. Copies refused at admission keep
  their own refusals. `gather` untouched.
- Tests (`harness/test_transport_burst.py`, `CancelAfterPrimingTests`, 6): last_byte cancel
  landing on the last prime write (fixture sees 4 connections, 0 completed requests, budget
  used 4, all `cancelled`/`burst_abandoned`); negative control, same hook without cancel
  (4 released); cleanup burst still released; single_packet over h2 abandoned (h2 present
  here, test skips without it); gather with a cancel is unchanged (no `abandoned`);
  caller level, the race leg's result is not confirmed, not held, and its summary names
  `burst_abandoned` and "not a negative result", the shop saw 0 POSTs.

## 2. Skipped payment scores I:H when declared (q13)
- No declared-impact field existed, so a small one was added: misuse block
  `impact: {<step id>: payment}` (`payment` the only value accepted; the step must exist).
  `harness/workflow_engine.py` (`MISUSE_IMPACTS`, `WorkflowMisuse.impact` + `impact_of`,
  parse and checks) and `harness/workflow_packs.py` (`impact` in `_MISUSE_FIELDS`).
- `workflow_misuse_validator.py`: a confirmed skip of a declared payment step adds the
  clause "The operator declares the skipped step '<step>' a payment (misuse impact:
  payment)." `harness/cvss_profiles.py`: new fact `workflow_payment_skipped` (pattern on that
  clause, `i="H"`, `impact=True`).
- **Deviation:** the brief says "I:H (7.1)". 7.1 is the class's if-confirmed vector, which is
  C:L/I:H. The leg proves no read, so C stays N and the proof vector is
  AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N = **6.5**. See owner question 1 if 7.1 is wanted.
- Tests (`harness/test_workflow_misuse.py`, `DeclaredImpactTests`, 4): the declared skip
  derives facts (skipped, payment_skipped) and the I:H 6.5 vector from the leg's own output
  via `finding_records`; without the declaration the facts and vector are unchanged (I:L 4.3);
  a held skip files nothing; schema (bad value, unknown step, non-mapping, pack strict schema).

## 3. Read end_state twice (q14)
- `workflow_misuse_validator.py`: skip and switch shapes add `__end_state_reread`, the same
  GET with prerequisite `__end_state`, so it is sent only when the first read held. Confirm
  needs both; otherwise `inconclusive` with "end_state held on the first read but was gone on
  a second read" (or "the second read gave no answer"). Confirmed summaries add "A second
  end-state read held too." Its artifact joins the control artifacts. The repeat variant is
  judged on its counter and does not read end_state, so it is unchanged. The switch's skip
  control also gets the re-read.
- Budget: one more GET per skip/switch case whose first read held (no extra write, so the
  ceiling is unchanged; it counts in `runs.max_requests`). The module docstring,
  `config.yaml` and `docs/WRITE_CHECKS.md` say so. The vulnerable-shop pin changed from
  26 to 28 sends (skip 4 to 5, switch 5 to 6); the writes stay at 19.
- Tests (`SecondReadTests`, 4): both reads hold, so confirmed (2 order reads); the
  `revert_unpaid` shop flaw makes the state gone on the second read, so inconclusive, no
  finding; a switch whose re-read flips is inconclusive; negative control: a held skip sends
  no re-read (still 4 sends).

## 4. No-token write confirmable on a 428 (q23)
- `optimistic_lock_validator.py`: `advertised_by_428(run_context, exchange)` scans the
  engagement capture (`experiment_context["captured"]`, as jwt_forge and others do; up to
  2000 items, nothing sent) for a non-read write on the same origin, with no `If-Match` or
  `If-Unmodified-Since`, that was answered 428. When the held stale write is followed by an
  accepted no-token write, and that 428 exists, the result is confirmed, in If-Match mode
  only, with the summary "the version token is declared required by the API itself (the
  capture shows it answering 428 Precondition Required to a token-less PUT /x) ...". That
  wording matches the existing `required_token_omitted` fact, so cvss_profiles needed no
  change here. raw: `token_advertised_by_428`. `token_required_paths` still takes
  precedence. The held control is unchanged.
- Field mode is excluded: a 428 is about conditional headers, not a body field.
- Tests (`harness/test_optimistic_lock.py`, 3): a 428 elsewhere confirms (the stale ETag was
  still refused first, the writes are the same, the fact is `required_token_omitted`). The
  negative controls stay a lead: no 428; a 428 to a write that carried If-Match; a 428 from
  another origin; a 428 to a GET; field mode with a 428.

## Shared-file edits (minimal)
`harness/workflow_engine.py` (+16), `harness/workflow_packs.py` (1 line),
`harness/cvss_profiles.py` (+6, one Fact), `docs/WRITE_CHECKS.md`, `docs/SEVERITY.md` (one
row), `docs/USER_MANUAL.md` (burst paragraph), `harness/config.yaml` (comments only in the
`transport.burst_sync`, `workflow_misuse` and `optimistic_lock` blocks). There are no
catalog/plane pin changes. The workflow_misuse guardrail export spot (O1's) was not touched.
Sizes: transport_burst 529, workflow_misuse_validator 733, optimistic_lock_validator 597,
cvss_profiles 511, workflow_engine 582 lines.

## Tests run (worktree root, `/home/user/.venv-agb/bin/python`, `PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers`)
- One unittest process per module, 3 in parallel, for 112 modules. These were every
  `harness/test_*.py` naming transport_burst, workflow_misuse, optimistic_lock,
  cvss_profiles, workflow_engine, workflow_packs, severity_calibration,
  race_condition_validator, config.yaml, WRITE_CHECKS, SEVERITY.md or USER_MANUAL, plus
  test_guardrails, test_guardrail_legs, test_safety_gate, test_validator_split,
  test_orchestrator_split_guard, test_coverage_split and test_wstg_catalog_ids. All 112
  exited 0, 2,119 tests. That includes test_transport_burst 31, test_workflow_misuse 25,
  test_optimistic_lock 19 and test_severity_calibration 42.
- `python -m harness.suite smoke`: exit 0 (252 tests OK).
- Not run: `harness.suite full` (rules), any live target.

## Owner questions
1. Payment skip: keep the proof vector at C:N/I:H (6.5), or also set C:L to match the
   class's 7.1 "if confirmed" vector, which the brief quoted?
2. Should `impact` grow more values (e.g. `refund`, `privilege`), or apply to repeat and
   switch variants too? Today only a skip of a `payment` step is scored.
3. 428 evidence is the same origin. Should it be narrowed to the same API prefix (e.g.
   `/api/`), or widened to the run's own sends (RunContext.observations)?
