# HANDOFF: guardrail visibility, legs G2a (write, burst, identity)

Branch `guardrail-legs-a` (worktree `.claude/worktrees/guardrail-legs-a`), base `2d3e930`, commit `1848dc5`.
Brief: [BATCH-legs.md](BATCH-legs.md). API: [HANDOFF-core.md](HANDOFF-core.md).

## Approach
Each leg's `_skip` / `_result` (or the result it already builds) takes an optional `guardrail`
and sets `ValidationResult.guardrail`. Status, control_outcome, confirmed, confidence, sends and
summary wording are unchanged. The one exception is a partial run's added clause (below).
New additive helpers are in `harness/validators/send_failures.py`: `refusal_guardrail(decision)`,
`burst_guardrail(decision, requested)`, `ceiling_guardrail(gate, case_ref, leg, need)`
(missing / too low / reached; uses `CEILING_LEGS` for legs that need an explicit entry),
`held_guardrail(run, case_ref, leg, need)` (the ceiling, else `run_budget`) and
`attach_guardrail(result, g, held="")`. `attach_guardrail` keeps the first guardrail met, notes
any later different one through `run_handoff.note_guardrail`, and adds " Not tested: <held>
(held by <code>, <setting>)." to a non-confirmed summary only when `held` is given.
`SendFailures` records the first refused send's guardrail, and `.result()` carries it (additive;
G2b's calls are unchanged).

## Per leg: refusal paths and codes
- auth_sequence: out of scope → `scope`; mutating off → `mutating_replay_off`; caught SafetyGateBlocked → `from_authorization`.
- business_flow: gates → `active_disabled` / `mutating_replay_off`; no ceiling entry → `ceiling_missing` (required 1); scope / allowed_hosts → `scope`; every headroom skip → `ceiling_guardrail`. **Partial:** a tamper, payment, coupon or 2FA loop stopped by the ceiling (clause names the remaining variants or codes); the settlement race's burst refused or clamped (`burst_limit`), or its ceiling short (no clause: the summary's "Settlement race: not run ..." names it).
- client_trust: scope; mutating off; tampered write refused → `blocked` + `from_authorization`. **Partial:** a read-back refused after the write (inconclusive result); a state path refused mid-run; an encoding_parity retry held by the ceiling.
- cross_identity (still 1,381 lines): write leg not armed → `mutating_replay_off`; gate off → `active_disabled` / `mutating_replay_off`; out of scope → `scope`; headroom < 2 → ceiling; write/restore preflight → `from_authorization`; read path out of scope → `scope`; anonymous baseline refused by the transport (`_blocked`) → `from_outcome`.
- graphql_authz: scope; `validators.graphql_authz.enabled` → `check_disabled`; active → `active_disabled`; hard-denied query → `hard_deny`; POSTed query with mutating off → `owner_flag` (`validators.graphql_authz.query_as_read`); ceiling < MIN → ceiling. **Partial:** refused transport sends (first `from_outcome`), clause "the refused sends".
- identity_drift: active, scope, mutating (POST login), burst refused → `from_authorization`; `_Stop` carries `from_outcome` (a refused send) or `burst_limit` (the failed-login budget). **Partial:** phase B refused (mutating off, or ceiling missing or short) while phase A ran; phase B ceiling leaves no write for a variant.
- one_time_credential: gates; readiness `policy_denied` → `from_readiness`; scope; headroom < 4 or 3 → ceiling. **Partial:** concurrent part refused or clamped (`burst_limit`), or the ceiling pays for fewer than 2 copies; the revocation check unpaid.
- optimistic_lock: active, mutating, ceiling (too low / missing, required 3), scope, write preflight → `from_authorization`. **Partial:** no-token write unpaid (ceiling < 4), with the clause "the no-token write".
- password_change_session: scope, mutating, ceiling < 2.
- prototype_pollution: scope, active, mutating, ceiling < 5; control write refused → `from_outcome`.
- race_condition: burst refused → `blocked` + `from_authorization`; email race refused or clamped → `burst_guardrail`. **Partial:** a burst the gate clamped below 2 copies is still sent as before, and the result carries `burst_limit` with a clause. This uses a decorator, so `RaceConditionValidator.validate` keeps its name on `transport_inventory`'s allowlist.
- rate_limit: three burst refusals or clamps below 2 → `burst_guardrail`. **Partial:** a lead where the gate allowed fewer than min_attempts → `burst_limit` (required = min_attempts).
- saml_signature: scope; readiness `policy_denied` → `from_readiness` (mutating, ceiling).
- sequence: scope (both paths); write SafetyGateBlocked → `from_authorization`; read-built path ceiling < 2, preflight, refused write.
- toctou: scope; burst refused or clamped → `burst_guardrail`. Its baseline GET read is sent before the burst is authorized (existing behaviour, unchanged).
- uniqueness_race: gates; scope; `_refuse` now returns `(why, guardrail)`: ceiling entry missing, or a preflight `from_authorization`. Burst → `burst_guardrail`; ceiling short → ceiling.
- workflow_misuse: `MisuseReport.guardrail` (new field, also in `to_dict`), set from `gate_guardrail(run_context, enabled)`, a new function beside `gate_refusal` (`check_disabled` / `active_disabled` / `mutating_replay_off` / `ceiling_missing`). A case the ceiling holds → `ceiling_too_low`. Both are noted in the run handoff.
- write_integrity (1,193 lines): gates (both entry points); scope; `_refusal` sets `case.guardrail` (headroom → `held_guardrail`, preflight → `from_authorization`). Update tamper, authorship and unauthorized_update: headroom → `held_guardrail`, preflights → `from_authorization`. **Partial:** a variant dropped by a preflight or by headroom; the result of `_run_creates` carries `case.guardrail`.
- encoding_parity: `Retry.guardrail` with `hold()` at the four "not tried (mutating headroom …)" sites; attached in `state_result` and `retry_creates`.

## Shared or sibling files edited
- `business_flow_support.py` (`_Case.held`, 1 line), `write_integrity_support.py` (`_Case.guardrail`, 1 line).
- `send_failures.py`: additive only.
- No edits to registry.py, guardrails.py, transport_inventory.py or any G2b file.

## Deviations and not covered
- Scope refusals made by the leg itself also carry `scope` (the brief lists scope under from_authorization).
- Refused transport sends that a leg folds into a generic "unsent" or "inconclusive" result are
  not all tagged. G1 already notes them in the handoff per send. Not tagged: cross_identity's
  aggregated `unsent` paths (no lines to spare at 1,381), password_change, saml and
  one_time_credential mid-run transport refusals, auth_sequence's per-check refusals, and the
  partial run where write_integrity's unauthorized_update trims its writers.
- cross_identity delegating to a disabled write_integrity (`validators.write_integrity.enabled: false`) is not tagged.
- encoding_parity's preflight-refused encodings (`kinds_for`) carry no guardrail. Sequence's and
  write_integrity's update-tamper retries are built by their callers and do not attach `Retry.guardrail`.
- rate_limit's `confirm_reset_answer: false` is an owner flag that leaves a tested lead, so it is not tagged.
- A partial-run clause is added only when the summary does not already name the held part.

## Tests (foreground, `/home/user/.venv-agb/bin/python`, worktree root, PYTHONPATH=worktree)
- New `harness/test_guardrail_legs_writes.py`: 9 tests, OK.
  - A table over 16 legs: each held leg carries its code and setting, and the 127.0.0.1 recorder
    saw no send (toctou: no write).
  - Negative controls: the open gate, and graphql enabled.
  - scope; workflow_misuse's `gate_guardrail` with all gates open as its control.
  - Partial: `attach_guardrail`; race_condition's clamped burst at caller level, against the full burst as control.
  - `SendFailures`.
  - Ledger: a real business_flow ceiling skip reaches the coverage row's `guardrail`
    (terminal_reason stays `leg_precondition_unmet`), the ledger groups, and the handoff's
    `untested.guardrails`, with a non-guardrail skip as the control.
- 143 unittest modules, one process each: every module that imports a changed file, the seven the
  brief names, the new module and test_transport_inventory. All exit 0.
  - Before the decorator fix, test_transport_inventory failed on the renamed race_condition validate.
- `python -m harness.suite smoke`: exit 0 (252 tests OK).
- Not run: `harness.suite full` (per the brief), Java, live runs.
- Legs armed only through their existing fixtures for the open path: saml_signature
  (test_saml_signature*), one_time_credential, identity_drift, uniqueness_race
  (test_identity_drift, test_r11_* modules), which all pass unchanged.

## Owner questions
1. Should a guardrail ride on a confirmed or `control_held` result of a partial run? Today it
   does (verdict unchanged; no clause on a confirmed summary). The ledger ignores it on conclusive cells.
2. A leg's own `allowed_hosts` / run-scope refusal is tagged `scope`. Keep it, or limit `scope` to gate refusals?
3. workflow_misuse reports outside ValidationResult. Its guardrail is in `MisuseReport.to_dict()["guardrail"]`
   and in the handoff. Should the legs stage also add it to the job result?
