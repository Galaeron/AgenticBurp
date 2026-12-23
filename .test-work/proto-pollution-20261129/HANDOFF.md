# Handoff: server-side prototype pollution (2026-11-30)

Branch `de-proto-pollution` (worktree `.claude/worktrees/de-proto-pollution`), base `0ab5ef6`.

## What landed
- New leg `prototype_pollution` (`harness/validators/prototype_pollution_validator.py`, 363 lines),
  registered in `validators/registry.py` with a `capability_for_check` block.
- Catalog row `WSTG-INJT-22` "Server-side prototype pollution" (a current WSTG id: "Prototype
  Pollution" in `wstg_ids.py`), class `prototype_pollution`, predicate `_accepts_body`,
  external refs CWE-1321 and the PortSwigger Academy topic; caller-independent (the probe hits
  the server process, whoever sends it). New canonical category `prototype_pollution`
  (categories, remediation hint, confirmable markers, issues root-cause mechanism).
- Drive wiring: `_LEG_CONFIRMATIONS`, exclusive lane, the coverage drive's registry-bound legs
  (`orchestrator_chain_coverage.py`), `execution_planes` (Python-only).
- `config.yaml`: `validators.prototype_pollution: {enabled: true, timeout: 10.0}` (no flag
  flipped). `docs/WRITE_CHECKS.md`: new section.

## Probe and why it is benign
One property only: `Object.prototype["json spaces"]`, set to 5, 7 or 9 (random per attempt).
Express's `res.json` reads `app.get("json spaces")` from a plain settings object, so an unset
key falls through to the prototype and only the indentation of JSON responses changes. No
status, content-type, templating, auth, spawn/shell/env property is ever sent. The revert sets
it to 0 (`JSON.stringify` then indents nothing); a merge cannot delete the key, so it stays on
the prototype with that no-op value until the process restarts (said in every result).

## Oracle (one attempt per endpoint, method + templated path, per run)
baseline GET (endpoint, else parent; must be non-empty JSON, compact; else nothing written) ->
control write with `{"agb_inert_<hex>": {"json spaces": N}}` (read must stay compact, else
`inconclusive`/`control_failed` and the probe is not sent) -> probe `{"__proto__": {...N}}`
(read indented by exactly N confirms) -> revert `{"__proto__": {"json spaces": 0}}`, always sent
after the probe, under `run_handoff.restore_scope`, with `allow_cancelled_cleanup` -> read must
be compact. Not restored: `RESTORE FAILED: Object.prototype["json spaces"] left at N ...` in
summary, limitation, raw `left_in_place`, and the change log entry marked `restore_failed`.
An inert key the merge stored on the object is named as left in place. No formatting change
is `not_confirmed` without `control_held` (a non-Express server is not proven safe).
Candidates: PUT, PATCH, or POST to an object path (`.../{id}`); a POST to a collection (a
create) and GET are never probed. Each probe write is the captured JSON body plus the one key.

## Gates
`validators.active_enabled` (registry and run gate), `validators.allow_mutating_replay` and
`validators.mutating_ceiling_by_check.prototype_pollution >= 3`, checked before any send;
no run context -> skipped. All sends through `RunContext.target_transport().send` (scope, gate,
budget, pacing, backoff), credentials bound like `send_creds`. passive-only forces both flags off.

## Deviations from the brief
- The brief's "harmless response field" probe was not used: an inherited property does not
  appear in `JSON.stringify` output, so it is not a deterministic observable. Only the
  formatting probe is implemented.
- The extra per-check ceiling (>= 3) is required on top of the two flags, so the revert is
  always paid for (same pattern as password_change_session's >= 2). Live trial needs
  `mutating_ceiling_by_check: {prototype_pollution: 3}` in config.local.yaml.
- Probe writes resend the captured body's own values (idempotent for a PUT/PATCH replay).

## Verification (this worktree, /home/user/.venv-agb/bin/python)
- `python -m harness.suite smoke`: exit 0, 241 tests OK, coverage gate passed (68 requirements).
- `python -m unittest harness.test_orchestrator_precondition`: 74 OK.
- One process each, all OK: test_prototype_pollution 12, test_orchestrator_split_guard 16,
  test_pipeline_gate 10, test_write_integrity 32, test_oracle_gaps_write_integrity 20,
  test_catalog_validator_rows 15, test_wstg_catalog_ids 21, test_coverage_model 50,
  test_coverage_manifest 38, test_coverage_shared_class_attribution 16,
  test_coverage_capabilities 28, test_coverage_tracker 42, test_coverage_drive_pool 32,
  test_r11_10_identity_credit 21, test_execution_planes 26, test_safety_gate 70,
  test_chaining 27, test_report_generator 42, test_coverage 14, test_categories 6,
  test_confirmation_gate 29, test_issues 44, test_config_schema 21, test_r11_8b_session_legs 22,
  test_business_flows 30, test_validator_split 22, test_finding_dedup 26,
  test_no_orphan_test_files 12. Full suite not run.

## Fixture fidelity
`harness/test_prototype_pollution.py` emulates Express in Python: a dict for Object.prototype,
settings lookup own-then-prototype, `JSON.stringify` rendering (compact / indent n<=10), and a
recursive merge that follows `__proto__` (vulnerable), drops prototype keys (safe), or skips
falsy values (revert fails). It does not emulate other inherited reads, getters,
`constructor.prototype` paths or a real Node process. Unverified: any live Express/Juice Shop
run (Juice Shop's own JSON may set `json spaces` or not pass through a vulnerable merge).

## Open questions
- Should `constructor.prototype` be tried as a second shape (one more write pair)?
- `password_change_session` is not in the coverage drive's registry-bound leg list
  (`orchestrator_chain_coverage.py`), unlike `business_flow` and now `prototype_pollution`;
  noticed, not changed.
- Shared-file edits for merge with de-saml / de-jndi-oob: categories, confirmation_gate,
  catalog (+ caller-independent set), `_LEG_CONFIRMATIONS`, exclusive lane, execution_planes
  (+ count 27 in test_execution_planes), test_wstg_catalog_ids (68 rows), test_chaining,
  test_safety_gate allowlist, report_generator, issues (one line, ARC-9 ceiling 1226), config.yaml.
  Counts (68 rows, 27 Python-only) will need summing at merge.
