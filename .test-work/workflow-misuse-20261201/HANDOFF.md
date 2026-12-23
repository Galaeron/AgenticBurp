# HANDOFF: workflow misuse on declared workflows (workflow-misuse-20261201)

Branch `strix-workflow` (worktree `.claude/worktrees/strix-workflow`), base `a2cdf1d`.
Not pushed. Off by default: nothing changes for a run unless
`validators.workflow_misuse.enabled`, `active_enabled`, `allow_mutating_replay` and
`mutating_ceiling_by_check.workflow_misuse` are all set and a declared workflow carries
a `misuse` block.

## What changed, file by file

- `harness/workflow_engine.py`: `CounterRead`, `OnceStep`, `WorkflowMisuse` (end_state,
  skippable, once, owner_bound, alternate_session_ref, with reference checks: named steps
  exist and are not cleanup, the final step is not skippable, end_state is a GET with at
  least one assertion, the alternate is not the step's own session, a block names at
  least one variant); `Workflow.misuse` (optional, last field); `misuse_from_dict`;
  `workflow_from_dict` parses `misuse`. `ENGINE_VERSION` unchanged (additive field; a
  bump would refuse every shipped pack). `misuse_variants` docstring points to the leg.
- `harness/workflow_packs.py`: strict schema accepts `misuse` and rejects unknown fields
  in the block, its end_state (and its assertions), each once entry and its counter.
- `harness/validators/workflow_misuse_validator.py` (new): the leg. `run_workflow_misuse`
  / `run_declared_misuse` (gates, positive control, prefix control, skip, repeat, switch,
  cleanup residue), `finding_records` (finding dict, ValidationResult, exchange), and the
  registry stub `WorkflowMisuseValidator` (`applies()` is always False: the leg runs only
  from declared workflows).
- `harness/orchestrator_chain_legs.py`: at the end of the legs stage (after the declared
  workflows ran and `_apply` exists) runs `run_declared_misuse`, attaches each report to
  `workflows[*].misuse`, files confirmed and lead verdicts through `_apply` (proof +
  ledger, `confirmed_by_leg`) and `state._ep(...).add_finding`. 772 lines (limit 1200).
- `harness/validators/registry.py`: registers `workflow_misuse` when
  `validators.workflow_misuse.enabled` is true (as identity_drift).
- `harness/config.yaml`: `validators.workflow_misuse.enabled: false`, with the gate note.
- Class and catalog: `categories.py` (`workflow_circumvention` + synonyms), `cwe_ids.py`
  (CWE-841, A04), `confirmation_gate.py` (confirmable + provisional markers),
  `coverage_model_catalog.py` (row `AV-BUSL-WORKFLOW-01`, external refs CWE-841,
  WSTG-BUSL-06, WSTG-BUSL-05), `coverage_model_checks.py` (`_declared_workflow_only`:
  applies to no endpoint cell), `coverage_tracker_tables.py` (`workflow_misuse` in
  `UNDRIVEN_ROW_CONFIRMATIONS` with the reason), `execution_planes.py` (Python-only
  entry), `issues.py` (`ROOT_CAUSE_MECHANISMS`, same line; still 1226 lines),
  `report_generator.py` (remediation hint), `cvss_profiles.py` (profile L/H/N, base
  N/L/N, PR L; facts `workflow_step_skipped`, `workflow_step_repeated`,
  `workflow_principal_switched`, each I:L).
- `harness/coverage_model.py`: the facade re-exports `_declared_workflow_only`.
- Docs: `docs/WRITE_CHECKS.md` (new section), `docs/SEVERITY.md` (class row, facts row),
  `docs/CONTROL_OUTCOME_INVENTORY.md` (outcome note).
- Tests: `harness/test_workflow_misuse.py` (new, 17 tests); pins updated in
  `test_wstg_catalog_ids` (75 requirements, INTERNAL_ROWS entry), `test_execution_planes`
  (32 Python-only), `test_catalog_validator_rows` (arms workflow_misuse; undriven set),
  `test_chaining` (no chain rule); `test_severity_calibration` gets
  `WorkflowMisuseFactTests` (phrases pinned to the leg source) and its `__main__` block
  moved to the end of the file (it sat before two test classes).

## Sends and writes per workflow and variant

Fixture workflow `order` (create POST, pay POST, confirm POST; cleanup cancel POST;
end_state GET order; counter GET points; principals alice and bob), asserted in
`test_vulnerable_shop_confirms_each_variant_on_its_own_object`:

| Case | Sends | Writes |
|---|---|---|
| control_normal: create, pay, confirm, end_state, cancel | 5 | 4 |
| control_prefix: create, pay, end_state, cancel | 4 | 3 |
| skip_pay: create, confirm, end_state, cancel | 4 | 3 |
| repeat_confirm: create, pay, counter, confirm, counter, confirm, counter, cancel | 8 | 5 |
| switch_confirm: create, pay, confirm as bob, end_state, cancel | 5 | 4 |
| total | 26 | 19 |

The ceiling is per case (its own case_ref), so `mutating_ceiling_by_check.workflow_misuse: 5`
pays for this workflow. A non-final owner_bound step adds a skip-shaped control case unless
that step is also skippable (then the skip verdict is reused). The declared workflow's own
run by `execute_declared_workflows` (4 sends, 4 writes here) is unchanged and not counted.

## Deviations from the brief

- Catalog: an internal row `AV-BUSL-WORKFLOW-01` with WSTG-BUSL-06 and WSTG-BUSL-05 (the
  repeat: function-use limits) and CWE-841 as external refs, because the id `WSTG-BUSL-06`
  is the 2FA-disable row's and catalog ids are unique. The row applies to no endpoint
  cell and is undriven (the leg needs a declaration, not a capture).
- Registry: the leg is registered (opt-in) only so the execution-plane matrix and the
  row's confirmation kind name a real validator; it never runs on an exchange.
- Gates: with any gate closed nothing at all is sent (controls write too), stricter than
  "no variant is sent".
- Verdict details beyond the brief: a switch also needs the alternate's attempt accepted
  (2xx) for a confirmation; a refused step with the end state reached anyway, or a refused
  repeat whose counter moved, is inconclusive/lead, never confirmed or held. The repeat
  also requires the first send to move the counter (else inconclusive). A skip finding is
  filed on the final step (the transition that let the flow through).
- `workflow_from_dict` still does not parse a step's `content_type` or `observe` (not in
  scope); the fixture reads bodies regardless of content type.

## Tests run (worktree root, /home/user/.venv-agb/bin/python, one process per module)

- `python -m harness.suite smoke`: exit 0, 252 tests OK.
- One unittest process per module for 204 modules: every module that imports a changed
  file (workflow_engine, workflow_packs, engagement_builder, the chain stages and
  chain_stage_patch, cvss_profiles, cwe_ids, issues, report_generator, execution_planes,
  confirmation_gate, coverage_model*, coverage_tracker*, the registry, categories) plus
  `test_orchestrator_precondition` (74 OK), `test_wstg_catalog_ids`, `test_execution_planes`,
  `test_safety_gate`, `test_chaining`, `test_orchestrator_split_guard`, `test_cvss`,
  `test_severity_calibration`, `test_run_handoff`, `test_coverage_split` and the new
  `test_workflow_misuse` (17 OK): all 204 exit 0, 3,697 tests, no skips reported.
  (A first run of the batch found `test_coverage_split` failing: the facade
  `coverage_model.py` did not re-export the new predicate `_declared_workflow_only`; fixed.)
- Not run: `harness.suite full` (per the brief), any live target, the Java plane.
- Note for the next batch: the scratchpad is shared with sibling agents; an earlier run's
  per-module logs here were overwritten by another worktree's run. Use a batch-named
  subdirectory.

## Questions for the owner

1. Keep the internal row id `AV-BUSL-WORKFLOW-01`, or move BUSL-06 to a shared-class pair
   of rows (2FA and workflow) under one WSTG id?
2. CVSS: proof vector is AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N (4.3 medium) for every
   variant; the "if confirmed" default I:H (7.1 high). Should a skipped payment step earn
   I:H (an operator-declared impact field in the misuse block)?
3. Should a confirmed variant also re-read end_state a second time (Strix's "still present
   on a later read") before confirming? Today one read after the variant step decides.
4. No live run: fixture-verified only (provisional tier).
