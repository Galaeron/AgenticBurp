# R2c: reports, exports and stored evidence say what happened

Branch `claude/r2c-report-truth`, from `claude/r2b-false-clean` at `44a35cec`. Not merged, no pull request.

## What the code does now
1. **Coverage.** Each validation run keeps the inputs it tested and what each control said (new side table
   `validation_run_legs`, schema version 6). A category is `tested_clean` when every planned check ran and its newest
   result is a negative with a held control; `partly_tested` when only some are, with `tested` and `not_tested` lists;
   `blocked` when every attempt failed. Rules: `harness/coverage_status.py`. Reports gain "Not Fully Tested"; the web UI
   shows the same. A report names a URL only when one of its own findings lies on it (plans carry no engagement).
2. **Run state.** `run_handoff.run_state_line`: never run, stopped after N of M phases, no request sent, no answer.
   The handoff file gains `requests_sent` and `requests_answered`.
3. **Severity.** `Issue.deciding_members`: harness-proven members, else tool-reported, else all. Higher unproven claims are
   in `unconfirmed_claims` (SARIF `unconfirmedClaims`), the limitations and the Markdown finding.
4. **Headings.** `finding_triage.proof_kind`: live attack, observation, tool, or no linked exchange. Exports carry
   `proof_kind`. A leg that decides from what it reads belongs in `finding_triage.OBSERVING_LEGS` (a test checks
   the passive ones).
5. **Issues.** `harness/issues_mechanism.py` reads the proven flaw from the leg's own proof text. A new proof sentence
   for a class with several flaws needs a row in `_PROOFS`.
6. **Fast path.** CORS needs `Access-Control-Allow-Origin` in the response; XML needs an XML body or response.
7. **Secrets.** `security.withheld_value` keeps null and "" and marks stand-ins. `harness/placeholder_values.py` holds
   `is_placeholder`, copied unchanged from the GraphQL branch: models see the ordinary marker for both. When the branches meet, let
   `validators/graphql_credentials.py` import it from there.
8. **Wipe.** `store.wipe_engagement(host, run_ids)` plus `harness/host_wipe.py`.
9. **Models.** `security.is_secret_header_name`; multipart parts by field name. `SECRET_HEADER_NAMES` is unchanged,
   because `store_layout.captured_principal_id` keys identities on it.

## Issue ids
Only a confirmed finding that names no input and proves a flaw other than its class's usual one gets a new id
(version 3). Its earlier id is `previous_issue_id`. Stored merges and `issue_retest --issue` accept the earlier id while
exactly one issue had it; as a merge source it applies to all of them. Every other id is unchanged.

## Migration
Schema 5 to 6 is one new table; an earlier build then refuses the database, as after any migration. Validation runs
stored before it have no recorded control and read as `partly_tested`. The exchange cache gains a `host` column.

## Existing tests changed
- `test_header_policy_issues`: severity "high" to "medium" (the owner's rule).
- `test_coverage`: a rejected run is clean only with a held control.
- `test_report_generator`: the exploit/observation split is given proofs; it no longer follows the class alone.
- `test_fast_path`: the XML case has a body; a content type alone is no signal.
- `confirmed_golden.json` re-recorded: a CORS proof is an observation, a proof with no exchange has its own heading.
- `test_proof_identity_migration`, `test_i16_persist`, `test_observation_migration`: the new table joins their lists.

## Changelog lines
- Reports: "tested clean" needs a check whose control held; partly tested categories list what was and was not tested.
- Reports: a run that never started, was stopped, or sent nothing says so instead of claiming a clean result.
- Exports: an issue's severity and confidence come from its proven findings; higher unproven claims are listed apart.
- Reports: confirmed findings are grouped by their proof: live attack, observation, or no linked exchange.
- Issues: two proven flaws of one class on one route are two issues. Their ids change once; see `previous_issue_id`.
- Routing: ordinary browser headers no longer select the CORS and XML agents.
- Write-ups: null, empty and masked secrets are no longer listed as disclosed.
- `DELETE /engagement/{host}/evidence` also removes cases without findings, run files and cached analyses, and lists what
  it removed and kept. It now deletes the model-call recordings of the host's finished runs too, which it used to leave.
- Models: more token headers and multipart passwords are withheld.
- The store moves to schema version 6: back it up before upgrading.

## Verification
Python 3.14.6 with `harness/requirements.lock`, Playwright 1.63.0, Linux, a clean worktree of `3333bff3`:
`python -m harness.suite full` exits 1: 659 modules, 10168 tests, 10 skipped, 2 modules failed; pytest 38 passed.
The two: `test_clean_twin_flows` (voucher, known) and `test_write_integrity_update`
(`test_checked_put_stays_not_confirmed_through_the_caller`), which fails the same way at `44a35cec` and is fixed on the integration branch.
After that run the multipart redaction became one forward pass; its touched modules were run on their own.
`ruff`, `mypy`, the import rules and the API contract check pass. 68 deliberate breaks, one at a time: each failed a test.

## Not tested
A live target, a real model, the Burp jar, Windows.
