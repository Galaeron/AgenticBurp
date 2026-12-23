# Handoff O2: session ids in URLs, identity drift, password change

Branch `owner-o2`, base `40b70b9`. Not pushed. Fixture-verified only; no live run.

## 1. Session id in the URL is its own finding (owner question 5)
- New class `session_id_in_url` (WSTG-SESS-04, CWE-598, low). No catalog row covered SESS-04, so
  one was added: `WSTG-SESS-04` "Exposed session variables (session id in the URL)", leg
  `auth_sequence`, predicate `_carries_url_session_id` (the captured URL, a captured query
  parameter, or the response's Location carries a session id). **Pin change:** catalog
  requirements 81 -> 82 (`test_wstg_catalog_ids`, ADDED_ROWS gains SESS-04). Execution-plane
  pins (27, 2, 37) unchanged.
- `auth_sequence` check `url_exposure` (`_check_url_exposure` in the validator,
  `_probe_url_exposure` in `auth_fixation_probes`). The URL id comes from one fresh replay of a
  captured login (its redirect), else from the capture's own URL or Location. Confirmed only
  when a GET carrying only the URL id (no cookie, no credential header) reads as the logged-in
  user, the anonymous read is denied, AND the same read with a made-up URL id is denied.
  Anything else is `inconclusive` with `observation=True` and no control outcome (never a
  negative). No URL id: `skipped`, nothing beyond the one login replay. Results carry
  `severity="low"`, `mechanism_classes=("session_id_in_url",)`, raw `cwe`/`wstg`.
- Fixation: a URL probe whose made-up id the login replaced with its own is now a
  `not_confirmed` result marked `URL_NOT_ADOPTED`; `_combine_fixation` leaves it out of the
  held rule, so it no longer blocks the cookie probes' held control. A URL login that fails
  (>= 400) or a kept-but-unproven URL id stays a candidate, as before.
- Files: `validators/auth_sequence_validator.py` (1,082 -> 1,136), `validators/auth_fixation_probes.py`
  (354 -> 430), `coverage_model_catalog.py`, `coverage_model_checks.py`, `coverage_model.py`
  (facade re-export), `categories.py`, `cwe_ids.py`, `confirmation_gate.py` (confirmable +
  provisional), `cvss_profiles.py` (profile AV:N/AC:H/PR:N/UI:R/C:L/I:N/A:N = 3.1 low),
  `report_generator.py` (remediation hint).
- Tests (`harness/test_session_fixation_probes.py`, in smoke; fixture modes `url-500`, `fresh-url`):
  `SessionIdInUrlCallerTests`: confirmed (`url-own`), low/CWE-598/class fields, control not held
  -> observation (`url-500`), negative control no URL id -> skipped (`fresh`), a captured page
  carrying the id reads with no login, catalog row and predicate (with a negative).
  `test_url_id_beside_a_held_cookie_control_no_longer_blocks_it` (`fresh-url`: held).
  Changed verdict (asked by the brief): `url-own` under fixation was "inconclusive (a lead)",
  now `not_confirmed` naming WSTG-SESS-04 (test renamed
  `test_login_issuing_its_own_url_id_is_no_fixation_lead`).

## 2. The extra login is documented (owner question 6)
`harness/config.yaml`, comment above `validators.auth_sequence`: F2 is a second real login per
run (a URL id adds a third), each counts toward the gate's mutating budget and can trip a low
lockout threshold; SESS-04 adds one login replay when the capture is a login. No code change.

## 3. No query-string passwords (owner question 46)
- `password_change_validator.py`: `query_carries_password(url)` (any query key matching
  pass/pwd), `query_password_skip(...)` = `guardrails.skip(..., make("policy_other", reason=
  "a password in the query string is never replayed: it would reach the request logs"))`.
  `validate` skips when the change shape is in the query or the URL names a password; the
  dead query branch of `_change` was removed.
- `identity_drift`: same rule for the declared login URL (skip), the captured registration URL
  (phase B unavailable, guardrail policy_other) and the restore capture (LEFT CHANGED, as the
  `where == "query"` case already was).
- Tests: `test_r11_8b_session_legs.PasswordChangeSessionTests`: the fixture's change endpoint
  now also takes a JSON body; the replay cases use a body capture (POST), and
  `test_query_string_password_capture_sends_nothing` (Juice Shop's GET shape, nothing sent),
  `test_body_password_capture_sends_without_any_query_password` (negative control),
  `test_query_string_password_skip_carries_the_fixed_guardrail` (code, not unlockable).
  `test_identity_drift`: `test_declared_login_with_a_password_in_its_query_sends_nothing`,
  `test_registration_with_a_password_in_its_query_registers_nothing`.
- Consequence: on Juice Shop (GET change-password with the passwords in the query) the
  password-change leg now never runs; it reports the guardrail.

## 4. CWE by cause (owner question 47)
`identity_drift_validator.cwe_for(original, addresses)`: CWE-178 when every address differs by
ASCII letter case alone, else CWE-289. The confirmed summary reads "Account identity
confusion (CWE-178|CWE-289)", the evidence names the CWE and its cause, raw `cwe` follows;
the registration LEAD and the new LEAD carry it too. `cvss_profiles` account_takeover fact
regex accepts both ids. Tests: upsert (upper-case local part) -> CWE-178 (was CWE-289 in the
existing test, updated); new mode `upsert-dot` (only the trailing dot folds) -> CWE-289;
`test_cwe_for_cause` unit; severity test checks the fact holds for CWE-178.
Deviation: report-level CWE (`cwe_ids`, issue export, SARIF) stays by class (CWE-289 for
`account_identity_confusion`); `cwe_ids` has no per-finding override and `issues.py` is pinned.

## 5. A different-account login is a LEAD (owner question 48)
Phase A records each variant that selects another existing account (`_Case.others`). Unless the
check confirms, the final result becomes `supported` "LEAD (not confirmed): ... selected a
different existing account (<variant> selects account #<hash>; the identity's own principal is
account #<hash>) ..." with the rest of the check kept as "Rest of the check: <summary>",
confidence 0.5, a manual-verification note, raw `different_account_lead`. Accounts are named
by a sha256 prefix of their key (never the id or address). Phase B still skips that variant.
`harness/leads.py`: one `_FAMILIES` entry for `account_identity_confusion` (the lead's change
and expected results). Tests: `test_variant_logging_in_as_a_different_account_is_a_lead` (mode
`twin`), same-account negative control added to the `correct` test (held, no lead),
`test_identity_drift_lead_has_a_lead_queue_change`.

## Shared-file edits (minimal)
`categories.py`, `cwe_ids.py`, `confirmation_gate.py`, `cvss_profiles.py`, `report_generator.py`
(new class plumbing, as session_expiry did); `test_chaining.py` (KNOWN_UNCOVERED gains
`session_id_in_url`); `test_severity_calibration.py` (phrase `({cwe})`, one CWE-178 check).
Not edited: `validators/registry.py` (SESS-04 uses the generic auth_sequence readiness, which
needs allow_mutating_replay, as the leg itself does), `issues.py`, docs.

## Tests run (Python /home/user/.venv-agb/bin/python, foreground, one process per module)
`PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers`, run from the worktree root. All exit 0.
- `python -m harness.suite smoke`: 260 tests OK, declared coverage OK (SESS-04 reports
  `gap_unimplemented`: no `REQUIREMENT_TESTS` spec, like IDNT-02 and SESS-07).
- Every `harness/test_*.py` module that imports a changed module (grep for the validators,
  leads, categories, confirmation_gate, cwe_ids, report_generator, coverage_model*,
  cvss_profiles, the registry or the orchestrator): 305 modules, one
  `python -m unittest harness.<module>` process each: 304 OK, 5,436 tests (one module with 6
  skips, `test_tool_process_lifecycle`); `test_hardening` is pytest-native (unittest finds
  0 tests): `python -m pytest -q harness/test_hardening.py` 8 passed.
- Named in RULES.md: `test_guardrails` 21, `test_guardrail_legs` 6, `test_safety_gate` 70,
  `test_validator_split` 24, `test_orchestrator_split_guard` 16, `test_coverage_split` 44,
  `test_wstg_catalog_ids` 21; also `test_guardrail_legs_writes` 9.
- New/changed tests: `test_session_fixation_probes` 17, `test_identity_drift` 24,
  `test_r11_8b_session_legs` 25, `test_severity_calibration` 42, `test_chaining`.
- First pass failures, fixed: `test_wstg_catalog_ids` (pin 81 -> 82, hand-checked table),
  `test_chaining` (no chain rule for the new class), `test_severity_calibration` (no CVSS
  profile for the new class; the leg-wording phrase now `({cwe})`).
- Not run: `harness.suite full` (per RULES.md), any live target.

## New owner questions
1. SESS-04 runs under `allow_mutating_replay` like every auth_sequence send, even when the id is
   in a captured GET URL (reads only). Exempt that read-only path?
2. Report-level CWE for identity drift stays CWE-289 by class; should `cwe_ids`/the issue
   export take the leg's per-finding CWE (CWE-178 for case-only causes)?
3. `docs/WRITE_CHECKS.md` and `docs/CONTROL_OUTCOME_INVENTORY.md` were not updated (not owned
   by this batch); the new rules are in the module docstrings and config comments.
