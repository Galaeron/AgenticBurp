# HANDOFF: uniqueness races and one-time credential reuse (R2 + R3, race-unique-otc-20261201)

Branch `strix-race-unique` (worktree `.claude/worktrees/strix-race-unique`), base `106c616`
(wave-2 merge, includes R1's `execute_burst`). Owner approval: BATCH.md. Not pushed.
Both legs are off by default (`validators.uniqueness_race.enabled: false`,
`validators.one_time_credential.enabled: false`); no default in `harness/config.yaml` widened.

## What changed, file by file
- `harness/validators/uniqueness_race_validator.py` (new, ~400 lines). R2. Subclass of
  `WriteIntegrityValidator` (reuses `_send`, `_readers`, `_restore_route`, `_uniquify`,
  `_unique_keys`, `_absent`, `_item_url`; capability and ceiling are `uniqueness_race`).
  Control create U1 (listing must show exactly one), sequential duplicate (listing must still
  show one; two -> `inconclusive`, write_integrity's finding, stop), U1 objects deleted and
  verified gone before the attack, N creates with U2 as one `execute_burst`
  (`transport_burst.mode_for(run)`), listing count >= 2 confirms, == 1 `control_held`. Restore
  in `finally`, shielded: DELETE each listed U2 (and any leftover U1) object, item GET must be
  404/410/empty, final listing must show none; failure = loud `error` naming the objects.
  `run_handoff.mark_restore` on the create artifacts. No DELETE route: skipped unsent ("NOT
  sent"), except an anonymous registration (unique email + password) whose domain is on
  `validators.uniqueness_race.mail_domains` (empty -> `identity_drift.mail_domains`): run and
  LEFT IN PLACE. Password fields always get a fresh random value. Result class is always
  `uniqueness_race` (canonical `race_condition`), never the routing label.
- `harness/validators/one_time_credential_validator.py` (new, ~620 lines). R3a + R3b, one
  validator `one_time_credential`, classes `otp_reuse` / `refresh_token_reuse` (result class =
  the case kind). Identity = `owned_login.owned_logins(run)` on the capture's origin (R3a: only
  those with `totp_secret`/`totpSecret`/`mfa_secret`/`otp_secret`). Authenticated read = the
  identity's health probe, else a captured self-read GET (`self_ownership.is_self_read`), else
  `validators.one_time_credential.read_path`; it must give an `_anonymous_denial` first.
  "Reached" = 2xx, `_substantive`, not an anonymous-denial/login page. Every attempt uses its
  own ephemeral session (own jar), unregistered in `finally`. Bursts: `authorize_burst` (no
  finding_id, so no double charge) then `execute_burst(..., case_ref=...)`, each copy charged to
  the per-check ceiling by the transport. R3a details: the first factor alone must not reach the
  read; same-named fields of the first-factor answer (tmpToken) are substituted into the captured
  submission; waits for a step boundary when < `totp_margin_seconds` remain; the concurrent part
  waits for the next step so its code is unused; the sequential refusal counts as held only when
  sent in the code's own step. `_now`/`_sleep` are module-level (patchable).
- `harness/validators/registry.py`: both registered on opt-in; `capability_for_check` families
  `uniqueness_race` (shape + allow_mutating_replay + explicit ceiling) and `one_time_credential`
  (`readiness()`).
- `harness/categories.py`: canonical `otp_reuse`, `refresh_token_reuse`; synonyms (uniqueness
  race wordings -> `race_condition`). `harness/cwe_ids.py`: otp_reuse CWE-294, refresh_token_reuse
  CWE-613 (justified in a comment). `harness/confirmation_gate.py`: `uniqueness_race`,
  `otp_reuse`, `refresh_token_reuse` confirmable and provisional (fixture-verified only).
- Catalog: `coverage_model_checks.py` predicates `_has_unique_create`, `_is_second_factor_submit`,
  `_is_refresh_grant` (re-exported by the `coverage_model.py` facade); `coverage_model_catalog.py`
  rows AV-RACE-UNIQUE-01 (class race_condition, leg_class uniqueness_race; ext refs CWE-362,
  WSTG-BUSL-05), AV-OTP-REUSE-01 (CWE-294, WSTG-ATHN-11), AV-REFRESH-REUSE-01 (CWE-613,
  WSTG-SESS-07); WSTG-BUSL-05 now declares `specific_classes` (it shares race_condition).
- `coverage_tracker_tables.py` (`_LEG_CONFIRMATIONS`), `coverage_tracker_drive.py` (exclusive
  lane), `orchestrator_chain_coverage.py` (bound into the drive; uniqueness_race also gets the
  engagement's route inventory), `execution_planes.py` (two Python-only planes), `issues.py`
  ROOT_CAUSE_MECHANISMS (same line; file stays at its 1,226-line pin), `report_generator.py`
  remediation hints, `cvss_profiles.py` (profiles `otp_reuse` H/H/N base L/L/N AC:H,
  `refresh_token_reuse` L/L/N base L/L/N AC:H; facts `duplicate_unique_value`, `otp_code_reused`,
  `refresh_token_reused`), `docs/SEVERITY.md`, `docs/WRITE_CHECKS.md` (two sections),
  `docs/CONTROL_OUTCOME_INVENTORY.md`, `harness/config.yaml` (two off-by-default blocks).
- Tests: new `harness/test_race_unique_otc.py`; pinned counts and tables in
  `test_wstg_catalog_ids` (79 requirements, three INTERNAL_ROWS), `test_execution_planes`
  (35 Python-only), `test_catalog_validator_rows` (both armed), `test_chaining` (two classes with
  no chain rule), `test_safety_gate` (both files in the gate-routed allowlists, with notes),
  `test_severity_calibration` (`RaceUniqueOtcFactTests` pins the phrases to the source).

## Sends and writes per input (N = clamped burst)
- R2, restorable: POST 2 + N, DELETE 2 + N (one per listed object, more only if a delete is
  refused and another reader tries), GET 7 listings + one item read per delete. Needs ceiling
  >= 4 + 2N (N is lowered to fit, min 2). Registration path: POST 2 + N, no DELETE, objects
  LEFT IN PLACE. Sequential duplicate accepted: POST 2 + 2 deletes, no burst. No DELETE route
  (non-registration): nothing.
- R3a: GET 1 anonymous read; POST 2 per attempt (login + submission) and GET 1-2 reads:
  control 2 POSTs, sequential 2, concurrent 2N (logins sequential, submissions as one burst).
  Sequential reuse accepted: concurrent part not sent.
- R3b: GET 1 anonymous read; POST login 1, refresh 1, reuse 1, successor 1, concurrent login 1
  + N; one GET read per access token minted; after a family revocation one GET of the run's own
  session (+ its login refresher, if registered).

## Deviations
1. R2's class: reported as `uniqueness_race`, which canonicalizes to `race_condition` (BUSL-05's
   class) but is its own confirmable marker: bare `race_condition` is NOT a confirmable class in
   `confirmation_gate.py`, so reporting the bare class would have downgraded every confirmation.
   Its own row (AV-RACE-UNIQUE-01) because BUSL-05's row id/confirmation is the generic race leg.
2. R3a's class: a new `otp_reuse`, not the ATHN-11 2FA class (`auth`/`2fa_bypass` is a skip of
   the factor; this is a replay, CWE-294). R3b: `refresh_token_reuse` with CWE-613 (a rotated
   token should be dead; nothing is captured from another party, so not CWE-294).
3. R3b uses a fresh declared login's refresh token, never the captured one (the captured token
   may be the run's live one; rotating it could break the run's session).
4. A non-rotating refresh server is `inconclusive` (nothing to reuse), not a negative.
5. mail_domains: the leg's own list, falling back to `identity_drift.mail_domains`.
6. The fixture race is a check-then-act window (0.4 s sleep), not a barrier: a barrier would
   block the sequential control. Deterministic for any burst spread < 0.4 s.

## Tests run (worktree root, `/home/user/.venv-agb/bin/python`, one process per module)
- Every harness test module whose source names a changed module (grep of registry, categories,
  cwe_ids, confirmation_gate, coverage_model, coverage_tracker, orchestrator, execution_planes,
  issues, cvss_profiles, report_generator, write_integrity, business_flow, race_condition,
  safety_gate, severity, the two new legs): 390 modules, one unittest process each (3 in
  parallel): 387 exit 0 (6,571 tests); `test_hardening` and `test_plugin_system` exit 5 (pytest-
  native, 0 unittest tests); `test_no_orphan_test_files` failed on the new module's classes
  (they must name `unittest.TestCase` for the static check), fixed and re-run: OK.
- Re-run in the foreground after the fix: `test_race_unique_otc` (19 tests, OK; ~22 s),
  `test_no_orphan_test_files`, `test_orchestrator_precondition`, `test_wstg_catalog_ids`,
  `test_execution_planes`, `test_safety_gate`, `test_chaining`, `test_orchestrator_split_guard`,
  `test_validator_split`, `test_cvss`, `test_severity_calibration`, `test_catalog_validator_rows`,
  `test_coverage_split`: all OK.
- `python -m harness.suite smoke`: exit 0 (unittest 252 tests OK).
- Not run: `harness.suite full` (brief), any live target. Pins on this branch's base: catalog
  requirements 79 (base 76 + 3), Python-only planes 35 (base 33 + 2); main with batch C merged
  has 77 and (27, 2, 34), so the merge recomputes to 80 and (27, 2, 36).

## Questions for the owner
1. Should a confirmed `uniqueness_race` be grouped with BUSL-05's race issues (it is, via the
   canonical class and ROOT_CAUSE_MECHANISMS) or kept as its own root cause?
2. R2 registrations LEFT IN PLACE reuse `identity_drift.mail_domains` when the leg's own list is
   empty. Keep the fallback, or require the leg's own list?
3. R3a needs an authenticated read; Juice Shop's `/rest/user/whoami` answers 200 to anonymous
   callers (no denial), so the leg would be inconclusive there unless `read_path` names a gated
   read (e.g. `/rest/basket/1`). Worth a per-target default?
4. Live trial: neither leg has run against a live target (fixture-verified only).
