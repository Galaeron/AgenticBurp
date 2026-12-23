# HANDOFF O4: read-only authorization (owner answers 15, 16, 17)

Branch `owner-o4`, worktree `.claude/worktrees/owner-o4`, base `40b70b9`. Code commit `b8f8853`.
Fixture-verified only (127.0.0.1); no live target run.

## 15. Learn B's own record
- `harness/validators/authz_reads_validator.py`: `_run` calls the new `_learn_b` when no
  other identity has a known account id and the header or owner-filter check needs one.
  It finds B's self-scoped read on the capture's origin (`_self_read_url`: the capture when it
  is a self-read, else B's session probe, else a captured self-read in
  `experiment_context["captured"]`), sends ONE GET as B through `_send(..., bound=True)`
  (run transport, counted in the endpoint budget), and binds B from the answer by
  self_ownership's rule (`response_account_keys`, first `id`). Learned ids/keys are kept on
  the run (`run._authz_reads_learned`, also read by `_keys_of`), so each identity is asked at
  most once per run, and the binding works with self_ownership off.
- Not bound (today's path, `unavailable`, never a negative): no self-read known (no send), the
  GET not sent, refused, answering no account id, or answering with A's account. The existing
  summary is kept; a clause names the reason (`...; bob's own GET /api/me was refused (HTTP 403)`).
- Module docstring updated (this replaces deviation 6 of the authz-reads HANDOFF).
- Tests (`harness/test_authz_reads.py`): `test_no_account_id_for_b_is_learned_from_bobs_own_self_read`
  (one plain GET as bob first, then the header check confirms; control with self_ownership off),
  `test_no_account_id_for_b_and_its_self_read_refused_is_unavailable` (the old
  `..._is_unavailable_with_no_sends`, adapted: exactly the one refused GET is sent),
  `test_learned_binding_that_answers_as_a_is_refused`, and the unchanged
  `OwnerFilterTests.test_no_b_id_is_unavailable_with_no_sends` (no self-read known: zero sends).
  Fixture `_App` gains `bob_me="refuse"` and a `callers` log.

## 16. Catalog rows
- `harness/coverage_model_catalog.py`: `AV-ATHZ-FILTER-01` "Hidden owner filter on a collection
  read" (`_is_authed_collection_read`, leg_class `authz_reads_owner_filters`) and
  `AV-ATHZ-EXPAND-01` "Expansion parameter on a read" (`_is_authed_read`, leg_class
  `authz_reads_expansion`). Both class `idor`, kind `authz_reads`, with specific_classes;
  external refs WSTG-ATHZ-04 + CWE-639 (+ CWE-200 for expansion).
- `harness/coverage_model_checks.py`: the two predicates; `coverage_model.py` (facade)
  re-exports them.
- `authz_reads_validator.py`: `ROW_CHECKS` maps each leg class to its one check
  (`_checks_for`); the classes join `finding_classes`.
- `validators/registry.py` (shared, 1 line changed): `capability_for_check` names
  `authz_reads.owner_filters` / `authz_reads.expansion` as the mechanism for the two rows.
- `harness/execution_planes.py`: Python-only planes `hidden_owner_filter` and
  `expansion_parameter` (python_name `authz_reads`).
- **Pins updated**: `test_wstg_catalog_ids` requirements 81 -> 83 (+ both rows in
  INTERNAL_ROWS); `test_execution_planes` plane counts (27, 2, 37) -> (27, 2, 39).
- Tests (`harness/test_owner_o4_authz.py`): `CatalogRowTests` (row fields; the tracker marks
  FILTER applicable only on the authenticated collection GET, EXPAND on authenticated GETs,
  neither on an unauthenticated read, and a driver without authz_reads is offered neither;
  readiness `ready` with the row's leg class and mechanism, `disabled` with the leg off);
  `RowDispatchTests` (the filter row confirms the owner filter and sends no expansion
  parameter; negative control: the expansion row on the same honouring fixture sends no
  owner parameter and does not confirm).

## 17. Role-header variant
- New `harness/validators/cross_identity_role_header.py`: `after_bfla` runs `_confirm_bfla`,
  then, when that is `not_confirmed` (not confirmed, not a skip/block), the variant: per
  non-privileged identity (up to max_identities) the plain GET (must be 4xx: held control),
  then each of X-Role, X-User-Role, X-Roles, X-Forwarded-Role (`admin`) and X-Admin (`true`);
  on a substantive 2xx, the same header with a made-up value (must be 4xx). Confirms BFLA
  (summary "Broken function-level authorization via a role header: ..."). Otherwise the plain
  result stands with a clause (`Role headers: held: none of ... opened the function.`).
  X-Auth-Role is left out: the transport treats any `auth` header as a credential.
- `cross_identity_validator.py`: net 0 lines (1381): the import line gains the module, and the
  function-level `return` calls `_role_header.after_bfla`.
- Switch `validators.cross_identity.role_header_variant: false` in `config.yaml`, after
  `max_identities`, wired in `registry._build_cross_identity` and (shared, 1 line)
  `orchestrator_chain_legs.py` for the drive's own cross_identity.
- Off: no role header is sent; the summary gains `Role headers (...) were not tried:
  validators.cross_identity.role_header_variant is off.`; `guardrails.OWNER_FLAGS["cross_identity"]`;
  preflight group `cross_identity (role headers)` (`harness/guardrails.py`, the entry and the
  preflight lines only).
- **Deviation**: the `owner_flag` guardrail goes on `result.guardrail` only when the result is
  not a held control and carries no other guardrail. On a `control_held` result (the usual
  shape: every non-admin denied) it goes to the run handoff instead (`run_handoff.note_guardrail`,
  as verb_tamper does when a gate refusal holds its result), because a guardrail is never
  control_held and the existing verdict must not change.
- Tests (`test_owner_o4_authz.RoleHeaderTests`): on + header-trusting fixture confirms (both
  controls sent and denied, GET only); on + strict fixture: control_held kept, held clause, 5
  role sends; on + any-value fixture: not confirmed (negative control for the second control);
  off (default and explicit false): zero role-header sends, verdict unchanged, summary clause,
  flag in the handoff, preflight group listed and the leg not held; shipped config off and
  preflight on lists nothing.

## Shared-file edits
`validators/registry.py` (mechanism name; role_header_variant attribute),
`orchestrator_chain_legs.py` (role_header_variant on the drive's cross_identity),
`coverage_model.py` (facade re-export), `execution_planes.py`, `test_execution_planes.py`,
`test_wstg_catalog_ids.py`.

## Tests run (worktree root, `/home/user/.venv-agb/bin/python`, PLAYWRIGHT_BROWSERS_PATH set)
- `python -m harness.suite smoke`: exit 0, 252 tests OK (a first run failed only
  `test_no_orphan_test_files` on the new file's imported base; fixed, re-run OK).
- One unittest process per module, 4 at a time, every `harness/test_*.py` importing a changed
  module (grep for authz_reads_validator, cross_identity_validator, cross_identity_role_header,
  guardrails, validators.registry, coverage_model, execution_planes, orchestrator_chain_legs,
  authz_id_variants) plus test_guardrails, test_guardrail_legs, test_safety_gate,
  test_validator_split, test_orchestrator_split_guard, test_coverage_split,
  test_wstg_catalog_ids, test_orchestrator_precondition and the new tests: 113 modules,
  2270 tests, all exit 0. Among them: test_authz_reads 22, test_owner_o4_authz 10,
  test_guardrails 21, test_guardrail_legs 6, test_safety_gate 70, test_validator_split 24,
  test_orchestrator_split_guard 16, test_coverage_split 44, test_wstg_catalog_ids 21,
  test_execution_planes 26, test_catalog_validator_rows 15, test_cross_identity_validator 25,
  test_orchestrator_precondition 74. After the orphan fix: test_no_orphan_test_files +
  test_owner_o4_authz re-run, 22 OK.
- Not run: `harness.suite full` (per RULES), any live target, the Java build.

## Owner questions
1. The role-header variant confirms on the two controls alone (no admin baseline, no
   entitlement declaration), since the same identity is denied without the header. Keep that,
   or also require the admin-baseline match the plain BFLA path needs?
2. The new rows only run where a run identity's capture exists; the owner-filter row still
   needs A's own account id (declared or self-observed). Learn A's the same way as B's?
