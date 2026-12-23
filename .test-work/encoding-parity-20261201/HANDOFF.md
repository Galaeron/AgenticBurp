# HANDOFF: retry a refused write in another encoding (D), encoding-parity-20261201

Branch `strix-encoding` (worktree `.claude/worktrees/strix-encoding`), base `3ec22ec`. Off by
default: `validators.encoding_parity.enabled: false`.

## What changed, file by file
- `harness/validators/body_encoding.py` (new): the shared encoder. `encode(tree, kind)` ->
  `Encoded(kind, body, content_type)` for `json`, `form` (bracket notation: `a[b]=1`, `a[]=1`) and
  `multipart` (text parts, fresh random boundary that occurs in no part, `multipart/form-data;
  boundary=...`). `fidelity(tree, kind)` names what an encoding would lose (null, boolean, empty
  object/array, array of objects/arrays, a key holding brackets; numbers are sent as decimal text and
  left to the parity control). `with_content_type`, `kind_of`, `others`, and a reader
  (`parse`, `tree_of`, `parse_multipart`) for the inverse. A flat dict of strings encodes byte for
  byte as `json.dumps` / `urlencode` did.
- `harness/validators/encoding_parity.py` (new): the retry logic (ARC-9: only call sites in the
  checks). `kinds_for` (fidelity + gate preflight of every extra body, at most two encodings),
  `signature` / `parity_failure` (the parity control: for every leaf the benign body sent, whether the
  read-back stores it, compared with the captured encoding's benign write), and one adapter per check:
  `update_kinds` + `retry_update_tamper` + `update_tamper_result`, `retry_creates` (write_integrity),
  `state_retry_applies` + `retry_state` + `state_result` (client_trust), `retry_read_write` (sequence).
  Sends only through the owning check's send (run executor, `write()`, the check's GatedAsyncClient).
- `write_integrity_validator.py` (+14 lines, 1177): constructor flag; `_update_tamper` preflights the
  extra bodies with the rest and retries after the attack's read-back (its existing `restore()` then
  writes the snapshot back and verifies); `_run_creates` retries after the judge returns
  not_confirmed/control_held (business_rule_tamper and mass_assignment_create creates only).
- `client_trust_validator.py` (+11, 981): `_encode` on the shared encoder; `write()` takes an
  optional encoding; `_validate_state` retries after every tamper was refused or not shown stored,
  only where its restore exists (an item it writes back, or a non-stateful create it deletes); the
  write-back now also runs after a retry wrote. The verdict is `_state_verdict` over the other
  encoding's control and tamper.
- `sequence_validator.py`: `_encode` on the shared encoder; `_flipped` (the existing judge, factored);
  `validate_from_read` retries after the JSON write was refused or flipped nothing, before its
  snapshot restore.
- `registry.py`: passes `validators.encoding_parity.enabled` (true only when literally true) to the
  three checks. `config.yaml`: the switch, off. `docs/WRITE_CHECKS.md`: a section.
- `test_safety_gate.py`: `encoding_parity.py` added to `_GATE_ROUTED_EXCEPTIONS` (its preflight
  carries a literal `method="POST"`), with a routing assertion (holds `gate.authorize(`, sends through
  `v._send(`, no httpx, opens no GatedAsyncClient).
- `harness/test_encoding_parity.py` (new, 22 tests): loopback store with its own JSON, form
  (parse_qsl + bracket decoder) and multipart (stdlib email parser) binders.

## Extra sends and writes per input (switch on, captured attack refused)
| check / path | per other encoding (max 2) | gate needed |
|---|---|---|
| write_integrity update tamper (PATCH/PUT) | 2 writes + 2 reads; restore unchanged | headroom >= 3 before each encoding |
| write_integrity create (tamper, mass assignment) | 2 creates + 2 deletes (4 writes) + reads | headroom >= 4 before each (the captured case spends 3 or 4: a ceiling of 8 pays for one encoding, 12 always for two) |
| client_trust state, item update | 1 + tampers writes + reads; one write-back | explicit `mutating_ceiling_by_check.client_trust` >= used + per encoding (role on an item: 5 for one, 7 for two) |
| client_trust state, deleted create | 2 x (1 + tampers) writes | as above |
| sequence read-built update | 2 writes + 2 reads | `mutating_ceiling_by_check.sequence` >= 4 (one), 6 (two) |
Same gates as the owning check (active_enabled, allow_mutating_replay); every extra body preflighted.

## Deviations
1. `sequence`'s main path (captured body, no restore) is NOT retried: rule 4 needs the owner's restore
   path and it has none. Only `validate_from_read` (snapshot + verified write-back) is.
2. `client_trust`'s price path (`_validate_value`, no restore) and stateful families on a non-item
   POST (no undo route) are not retried; payment is never retried (its control must be refused).
3. write_integrity retries only business_rule_tamper and mass_assignment_create (not cross-identity,
   forged authorship or create validation).
4. Fidelity: numbers ARE sent as form text (the parity control decides if the binder types them);
   booleans and nulls are not. A mass-assignment create carries only its privileged fields with a
   single form spelling (role/roles/account_type/privilege = "admin"), not the boolean ones.
5. client_trust had no per-check ceiling; the retry requires an explicit one (default 1 => no retry).
6. No CVSS fact added: summaries keep each check's opening wording and append "Encoding parity:
   refused as JSON (...), stored as form (...)", so existing facts still match.
7. auth_sequence and business_flow keep their own `_encode` (untouched).

## Tests run (worktree root, /home/user/.venv-agb/bin/python, one process per module)
- `python -m harness.suite smoke`: exit 0.
- `harness.test_encoding_parity`: 22 OK.
- Every module importing a changed file, plus the brief's list and the config tests (80 modules):
  see the result line below.

Result: 80 of 80 modules exit 0, 1,592 tests, no failures. Modules: test_agent_routing_caller, test_arc11_escalation_gate, test_auth_logout_invalidation, test_b1_write_authz, test_business_context_agent, test_business_flows, test_cache_hypothesis_reuse, test_callback_configuration, test_catalog_validator_rows, test_chaining, test_class_and_principal_grouping, test_click_explore, test_confirmation_class_binding_caller, test_confirmation_soundness_rve, test_control_outcome, test_coverage_blocked_leg_rvf, test_coverage_capabilities, test_coverage_drive_pool, test_coverage_manifest, test_coverage_replay_dedupe, test_coverage_shared_class_attribution, test_cross_identity_autoarm, test_cvss, test_deferred_legs, test_dom_xss_validator, test_encoding_parity, test_execution_planes, test_identity_drift, test_jndi_injection_oob, test_jndi_ldap_detection, test_leg_live_verification, test_live_safety_loopback, test_mass_assignment_slice, test_missing_legs, test_nosql_own_request, test_offscope_host_lock, test_oob_oracle, test_open_redirect_slice, test_oracle_gaps_api_security, test_oracle_gaps_auth_tokens, test_oracle_gaps_client_trust, test_oracle_gaps_sequence, test_oracle_gaps_write_integrity, test_oracle_wiring, test_orchestrator_precondition, test_orchestrator_split_guard, test_owner_decisions_rvr, test_param_dispatch_caller, test_parameter_binding_caller, test_proof_artifacts, test_prototype_pollution, test_query_injection, test_r11_10_identity_credit, test_r11_6_identities_bodies, test_r11_8b_session_legs, test_r11_detection_legs, test_r5_leg_routing, test_r7_write_authz, test_race_condition_transport, test_readme_inventory, test_safety_gate, test_sequence_validator, test_session_fixation_probes, test_severity_calibration, test_source_form, test_stored_xss_spa_views, test_stored_xss_validator, test_toctou_validator, test_unsent_not_negative_rvl, test_unsent_not_negative_rvp, test_validator_split, test_validators, test_verb_tamper_override_creates, test_volatile_dedupe, test_write_integrity, test_write_integrity_update, test_wstg_catalog_ids, test_callback_configuration, test_concurrency_config, test_config_schema.
`harness.suite full` was not run (brief).

## Questions for the owner
1. Should `sequence`'s captured-body path gain a restore (snapshot + write-back) so it can be retried?
2. Is sending numbers as form text with parity deciding acceptable, or should any typed leaf skip form?
3. Is trimming boolean privileged fields from the mass-assignment retry acceptable ("same attack")?
4. Extend to forged_authorship / cross_identity_write creates?
5. client_trust ceiling: give it a default entry in `mutating_ceiling_by_check` when the switch is on?
