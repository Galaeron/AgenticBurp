# HANDOFF: unenforced optimistic locking (optimistic-lock-20261201, R4)

Branch `strix-optimistic-lock` (worktree `.claude/worktrees/strix-optimistic-lock`), base
`3ec22ec` (the wave-2 merge minus race-sync). Not pushed. Off by default: nothing changes
for a run unless `validators.optimistic_lock.enabled`, `active_enabled`,
`allow_mutating_replay` and `mutating_ceiling_by_check.optimistic_lock >= 3` are all set
and a captured PUT/PATCH of one object carries a version token.

## What changed, file by file

- `harness/validators/optimistic_lock_validator.py` (new, 545 lines): the leg.
  `version_shape` (capture recognition: PUT/PATCH, path ends in an id, `If-Match` other
  than `*` -> etag mode, else a top-level JSON body field `version` / `lock_version` /
  `revision` / `_rev` / `updatedAt` / `row_version` / `object_version` with a scalar
  value -> field mode), `OptimisticLockValidator` (gates, run-owned actor, one attempt
  per object per run, per-object lock) and `_Attempt` (snapshot, positive, attack,
  optional no-token, restore, verdict).
- `harness/validators/registry.py`: registers `optimistic_lock` only when
  `validators.optimistic_lock.enabled is True` (passes `token_required_paths`);
  `capability_for_check` family `optimistic_lock`: no token on the capture ->
  `unsupported/protocol_inapplicable` (cell NOT_APPLICABLE); gates -> `policy_denied`;
  else ready with mechanism `optimistic_lock.stale_etag` / `.stale_field`. 1065 lines.
- `harness/config.yaml`: `validators.optimistic_lock: {enabled: false, token_required_paths: []}`
  with the gate note (no ceiling entry added: defaults stay safe).
- Class and catalog: `categories.py` (`lost_update` + synonyms incl.
  `optimistic_lock_bypass`), `cwe_ids.py` (CWE-362, A04), `confirmation_gate.py`
  (confirmable + provisional markers), `coverage_model_checks.py` (`_is_object_update`:
  PUT/PATCH on an object-scoped path), `coverage_model.py` (facade re-export),
  `coverage_model_catalog.py` (row `AV-BUSL-LOCK-01`, refs CWE-362 and RFC 9110 If-Match),
  `coverage_tracker_tables.py` (`optimistic_lock` in `_LEG_CONFIRMATIONS`: a drive leg),
  `coverage_tracker_drive.py` (exclusive lane), `orchestrator_chain_coverage.py` (bound to
  the run in the drive), `execution_planes.py` (Python-only entry), `issues.py`
  (`ROOT_CAUSE_MECHANISMS`, same line; still 1226 lines), `report_generator.py`
  (remediation hint), `cvss_profiles.py` (profile N/L/N, base N/L/N, PR:L, AC:H; facts
  `stale_etag_accepted`, `stale_version_field_accepted`, `required_token_omitted`, each I:L).
- Docs: `docs/WRITE_CHECKS.md` (new section), `docs/SEVERITY.md` (class row 3.1 low,
  AC:H list, facts row), `docs/CONTROL_OUTCOME_INVENTORY.md` (outcome note).
- Tests: `harness/test_optimistic_lock.py` (new, 16 tests); pins updated in
  `test_wstg_catalog_ids` (77 requirements, INTERNAL_ROWS entry), `test_execution_planes`
  (34 Python-only), `test_catalog_validator_rows` (arms optimistic_lock), `test_chaining`
  (no chain rule for `lost_update`), `test_safety_gate` (inert-usage exception: the
  captured method is resent only through the gate-routed executor);
  `test_severity_calibration` gets `OptimisticLockFactTests` (phrases pinned to the source).

## Class, CWE, row (justification)

- Class `lost_update` (synonym `optimistic_lock_bypass`): the proof is the observed effect,
  a later write silently overwritten by one carrying a superseded version.
- CWE-362 (concurrent use of a shared resource without proper synchronization): the
  stale-token write is the unsynchronized access; CWE-367 (TOCTOU) is the `toctou` leg's
  privilege-check race and fits less.
- Internal row `AV-BUSL-LOCK-01`: WSTG has no optimistic-concurrency sub-test, and the
  catalog's `WSTG-BUSL-05` row is the generic race leg's (catalog ids are unique).
- CVSS: AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:L/A:N (3.1 low) for proof and "if confirmed". AC:H
  because a lost update needs another writer's edit between read and stale write.

## Sends and writes per object

| Case (fixture) | Sends | Writes |
|---|---|---|
| confirmed (stale accepted): snapshot GET; positive PUT+GET; attack PUT+GET; restore GET+PUT+GET | 8 | 3 |
| held, ceiling 4: + no-token PUT+GET | 10 | 4 |
| held/lead with ceiling 3 (no-token not tried) | 8 | 3 |
| not applicable (version unchanged): snapshot; positive PUT+GET; restore GET+PUT+GET | 6 | 2 |
| not applicable (no ETag on the read) | 1 | 0 |
| no token on the capture, or any gate closed | 0 | 0 |

## Deviations from the brief

- "a version field whose value equals the one on the object's read": the leg reads the
  object itself and sends back that read's value; the capture's own value is not
  compared (after the captured write it is stale by construction). Field presence on the
  capture plus the positive control (the version must change) is the conservative test.
- "an object the run identity owns": the capture's credentials must belong to a
  registered, non-anonymous run session (business_flow's rule); `self_ownership` is not
  consulted.
- Not applicable: a capture with no token is NOT_APPLICABLE in coverage (readiness); a
  token missing from the live read, or one that does not change on a write, is a
  `skipped` result naming "not applicable" (a SKIPPED cell, never a negative).
- The no-token write needs a ceiling of 4 and runs only after a held stale write; with 3
  the held verdict says it was not tried. A no-token acceptance is a lead
  (`not_confirmed`, raw `lead`, no control outcome) unless the path is in
  `validators.optimistic_lock.token_required_paths` (path or `{id}` template), which is
  the "operator's declaration" the brief names; then it confirms.
- A failed restore keeps the verdict and appends `LEFT CHANGED: ...` to the summary,
  limitation and change log (as prototype_pollution), rather than turning it into an error.
- Only JSON bodies (or no body); a form-encoded capture is not applicable.

## Tests run (worktree root, /home/user/.venv-agb/bin/python, one process per module)

- `python -m harness.suite smoke`: exit 0, 252 tests OK (run twice, before and after a
  container restart).
- One unittest process per module for 330 modules: every test module that names a changed
  module (categories, config.yaml, confirmation_gate, coverage_model*, coverage_tracker*,
  cvss_profiles, cwe_ids, execution_planes, issues, orchestrator*, report_generator, the
  registry) plus `test_orchestrator_precondition` (74 OK), `test_wstg_catalog_ids` (21),
  `test_execution_planes` (26), `test_safety_gate` (70), `test_chaining` (27),
  `test_orchestrator_split_guard` (16), `test_cvss` (4), `test_severity_calibration` (38),
  `test_coverage_split` (44), `test_catalog_validator_rows` (15), `test_cvss_profiles`,
  `test_cwe_ids` and the new `test_optimistic_lock` (16 OK): 329 exit 0, 5,668 tests,
  6 skips (all in `test_tool_process_lifecycle`). `test_hardening` is pytest-native
  (unittest finds 0 tests): `pytest harness/test_hardening.py` 8 passed.
- Not run: `harness.suite full` (per the brief), any live target, the Java plane.

## Questions for the owner

1. CVSS 3.1 low (AC:H, I:L) for a confirmed lost update: keep, or AC:L (any concurrent
   honest editor triggers it, no attacker timing) for 4.3 medium?
2. Should a no-token acceptance (the check is optional) be confirmable by default for
   APIs that advertise the token (e.g. answer 428 elsewhere), instead of needing
   `token_required_paths`?
3. Keep `AV-BUSL-LOCK-01`, or file it as a second BUSL-05 row once shared-class rows exist?
4. No live run: fixture-verified only (provisional tier). Few captures carry ETags.
