# Handoff: email and account identity drift (identity-drift-20261130)

Branch `strix-identity` (worktree `.claude/worktrees/strix-identity`), base `b58dcc6`.
Not pushed. Fixture-verified only; no live run.

## What changed, file by file
- `harness/validators/identity_drift_validator.py` (new, 745 lines): the leg. Variant
  derivation, registration-capture recognition, readiness, phase A (login lookup) and
  phase B (registration collision with a positive control, verdicts (i)-(iii), LEAD,
  restore, residue). Module docstring is the spec.
- `harness/validators/registry.py`: registers `identity_drift` only when
  `validators.identity_drift.enabled` is `true`; `capability_for_check` readiness for the
  `identity_drift` family (registration capture, allow_mutating_replay, explicit ceiling
  >= 2, a declared email login for the captured address, the domain in `mail_domains`).
- `harness/config.yaml`: `validators.identity_drift: {enabled: false, max_variants: 4,
  mail_domains: []}` (safe defaults).
- `harness/coverage_model_checks.py`: `_is_registration` applicability predicate.
- `harness/coverage_model_catalog.py`: row `WSTG-IDNT-02` (class
  `account_identity_confusion`, leg `identity_drift`, CWE-289 ref). Identity-bound (not
  caller-independent).
- `harness/categories.py`, `harness/cwe_ids.py` (CWE-289, A07), `harness/confirmation_gate.py`
  (confirmable + provisional markers), `harness/coverage_tracker_tables.py`
  (`_LEG_CONFIRMATIONS`), `harness/coverage_tracker_drive.py` (exclusive leg),
  `harness/execution_planes.py` (Python-only), `harness/issues.py` (root-cause mechanism,
  same line count), `harness/orchestrator_chain_coverage.py` (bound for the drive),
  `harness/report_generator.py` (remediation hint).
- `harness/security.py`: `SECRET_FIELD_NAMES` gains the repeat/confirm/new/current
  password spellings (`passwordrepeat`, `password_repeat`, `confirm_password`,
  `password_confirmation`, `password2`, `new_password`, `current_password`,
  `old_password`, ...). Before this, the evidence store kept `passwordRepeat` values in
  clear (checked: `redact_secrets_in_body` left it).
- Tests: `harness/test_identity_drift.py` (new, 19 tests); pins updated in
  `test_wstg_catalog_ids` (71 requirements, ADDED_ROWS), `test_execution_planes`
  (30 Python-only), `test_chaining` (no chain rule), `test_catalog_validator_rows`
  (arms the opt-in leg like cross_identity).
- `docs/WRITE_CHECKS.md`: new section.

## Sends and writes per identity (one dispatch, n variants, default n = 4)
- Reads (GET): one self-read per login (up to 6 candidate reads once, to find the
  whoami-style read).
- Logins (POST, not charged to the ceiling, gated by allow_mutating_replay): baseline 1,
  phase A n, baseline 1; phase B positive control 1, per variant up to 3 ((ii), (i),
  (iii)), final baseline 1, restore verification 1. Logins that fail are bounded for the
  whole leg by `authorize_burst` (`validators.max_burst_size`, requested 4n).
- Writes (charged to `mutating_ceiling_by_check.identity_drift`): 1 positive-control
  registration + up to min(n, ceiling - 1 - restore reserve) variant registrations + at
  most 1 password-change restore. Stops at the first confirmation.
- Left behind: every accepted registration (`LEFT IN PLACE`, run change log
  `restore_failed`); a password not restorable or a shadowed original (`LEFT CHANGED`).

## Deviations from the brief
- Phase A needs `allow_mutating_replay` as well: the declared login is a POST and the
  gate refuses every POST without it. Without the flag the leg sends nothing.
- No IDNT-05 row: the procedure is the same as IDNT-02, a second row would make the drive
  run the registrations twice, and the leg does not test the rest of a username policy.
- Restore uses only a change-password capture with the passwords in its body. A capture
  with them in the URL (Juice Shop's GET change-password) is not used, because the safety
  gate's audit line and httpx log URLs; the identity is named `LEFT CHANGED`. (The
  existing `password_change_session` leg has that leak; not changed here.)
- `needs_follow_up` has no coverage cell status; it is recorded in the result's raw
  output and evidence (recovery, magic links, invitations), never as a negative.
- A LEAD is status `supported`, confirmed false (as cross_identity's LEAD).
- `security.SECRET_FIELD_NAMES` extended (see above): outside the leg, but needed for
  "never stores a password".

## Tests run (worktree, `/home/user/.venv-agb/bin/python`, `PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers`)
- `python -m unittest harness.test_identity_drift`: 19 tests OK (5 confirm/LEAD/negative
  dispatch cases, missing inputs, gates off, failed-login budget, a URL-password change
  capture, log capture of every password the fixture saw, variant/shape/readiness units).
- Every test module that imports a changed file (grep over `harness/test_*.py` for the 14
  changed modules plus the registry; 147 modules incl. the five named in the brief), one
  `python -m unittest harness.<module>` process each: first pass 145 OK, 2,766 tests
  (one module with 2 skips, `test_token_file_permissions`). Two failed and were fixed,
  then rerun OK: `test_catalog_validator_rows` (now arms the opt-in leg) and
  `test_coverage_split` (the facade `coverage_model` re-exports `_is_registration`).
- After the last edits: `python -m harness.suite smoke` exit 0 (241 tests OK; a first run
  failed `test_no_orphan_test_files` until the dispatch class also named
  `unittest.TestCase`); `test_orchestrator_precondition` 74 OK, `test_wstg_catalog_ids` 21,
  `test_execution_planes` 26, `test_safety_gate` 70, `test_chaining` 27,
  `test_orchestrator_split_guard` 16, `test_credential_header_class` 23,
  `test_data_handling_docs` 13, `test_cwe_ids` 18, `test_no_orphan_test_files` and
  `test_identity_drift` OK.
- Not run: `harness.suite full` (per the brief), any live target.
- Requirement manifest: `WSTG-IDNT-02` reports `gap_unimplemented` (no `REQUIREMENT_TESTS`
  spec), as INJT-22 and ATHN-12 do.

## Questions for the owner
1. Should phase A run without `allow_mutating_replay` (logins are POSTs but not writes)?
   That needs a gate exemption for a declared login; today it does not.
2. Is extending `SECRET_FIELD_NAMES` acceptable (it also widens LLM-prompt redaction and
   the credential-header classifier for those names)?
3. Should `password_change_session` stop sending query-string passwords (they reach the
   gate's audit log and httpx's INFO log)?
4. Is CWE-289 (Authentication Bypass by Alternate Name) the right mapping, or CWE-178
   (Improper Handling of Case Sensitivity) / CWE-180 for the case-only causes?
5. A variant that logs in as a *different* existing account in phase A is skipped in
   phase B and recorded only as an observation. Should it be a LEAD of its own?
