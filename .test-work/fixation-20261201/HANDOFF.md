# Handoff: fixation-20261201 (F1 old id after rotation, F2 session adoption)

Branch `strix-fixation`, base `869ef4e`. Code commit `77686fe`. This file is in a second commit.

## What changed, file by file
- `harness/validators/auth_sequence_validator.py` (1,041 -> 1,077 lines). `_check_session_fixation`
  no longer returns `CONTROL_HELD` for a rotation alone. After the login it runs R20 (unrotated id,
  unchanged wording, moved to the sibling), or F1 when every pre-login cookie rotated, then F2
  when the login set a session cookie, then the URL probe when a URL session id was seen. New:
  `_combine_fixation` (any confirm wins; held only when every probe that ran held; otherwise the
  first non-held candidate, then the first non-held not-confirmed), `_fixation_outcome` (the only
  place a fixation verdict and its held control are built), `_send_alone` (one GET/POST in a fresh
  `GatedAsyncClient` + `global_throttle`). `_fixed_id_authenticates` takes `url_id=` (carry the id
  in each target URL; the anonymous control and returned URL drop it) and uses `_send_alone`; its
  cookie behaviour is unchanged (the logout check still uses it). URLs in its failure text are
  passed through `redact_session_ids_in_url`. Module and method docstrings updated.
  Failed-login paths and the token branches (`no session cookie issued`, minted bearer token) are
  unchanged, except: a login with no cookies whose redirect/URL carries a session id now runs the
  URL probe instead of returning "no session cookie issued".
- `harness/validators/auth_fixation_probes.py` (new, 354 lines, ARC-9 sibling). `_FixationProbesMixin`
  (`_unrotated_id_result`, `_probe_old_id`, `_probe_adoption`, `_probe_url_adoption`) plus pure
  helpers (`_made_up_id`, `_url_session_id`, `_with/_without_url_session_id`, `_cookie`). No gate,
  client, scope, `exchange.method` or control-outcome code (pinned by test_validator_split and
  test_safety_gate); the validator passes the login method in.
- `harness/security.py`: `is_session_id_param` (the session-shaped `SECRET_FIELD_NAMES` plus
  `phpsessid` / `connect.sid`, the two spellings `engagement._SESSION_COOKIE` already replays) and
  `redact_session_ids_in_url`.
- `harness/safety_gate.py`: the gate's log line masks URL session ids (audit_log entries in memory
  are unchanged).
- `testing/leg-verification/vuln_fixture.py`: `/auth/login-rotate-keep-old` (F1 vulnerable) and
  `/auth/login-rotate-nopage` (F1 no positive control).
- `harness/test_session_fixation_probes.py` (new, in smoke): loopback login app with no pre-login
  cookie; adopt / fresh / echo / url-adopt / url-own, gate off, secrets in report + INFO logs,
  made-up id shape, URL id helpers.
- `harness/test_leg_live_verification.py`: F1 confirm and F1 no-positive tests; the rotating control
  now also asserts `control_held`.
- `harness/test_confirmation_soundness_rve.py`: `test_rotated_session_control` updated (see
  deviations); the owned rotate app asserts `control_held`.
- `harness/test_severity_calibration.py`: every fixation confirm wording keeps the CVSS fact; the
  URL lead does not. `cvss_profiles.py` / `SEVERITY.md` unchanged (prefix kept).
- `harness/coverage_manifest.py`: rows `fixation_old_id_confirm`, `fixation_adopt_confirm`,
  `fixation_adopt_control`, `fixation_url_confirm` (WSTG-SESS-03); `fixation_control` aspect text
  extended (same evidence slug). `harness/suite.py`: the new module joins SMOKE_MODULES (the
  declared-coverage gate needs its evidence).
- `harness/test_validator_split.py`: sibling and mixin registered; two new tests.
- `docs/CONTROL_OUTCOME_INVENTORY.md`: the fixation held row and the unset list.

## Sends per run of the fixation check
Before: GET `/` + login POST; if a pre-login id survived: <=7 GETs with the fixed id (login
redirect + 6 `_PROTECTED_CANDIDATES`) + 1 anonymous GET per authenticated page. A rotation: 0 more.
After (POSTs need `allow_mutating_replay`, as before):
- F1 (rotation): <=7 GETs with the new id + anonymous GET per authenticated page + 1 GET with the
  old id; if the new id reaches nothing, also <=7 GETs with the old id (+ anonymous).
- F2 (login set a session cookie, nothing confirmed yet): 1 login POST + <=7 GETs (+ anonymous) + 1
  GET with the made-up id when a fresh id replaced it.
- URL id seen: 1 login POST + <=7 GETs with the made-up URL id (+ anonymous).
- At most 2 extra login POSTs per run (F2 + URL). Typical rotating site: +1 POST, ~5-10 GETs.

## Deviations
- `test_rotated_session_control` (RVE) asserted the old rule (`sent == ["GET","POST"]`, held). It
  now asserts the new rule (extra GETs and one extra POST, NOT held, "could not be shown"): its
  fake target shows no page authenticated, so it is the brief's "F1 no positive" case. Not deleted.
- F2 runs only when the login sets a session cookie and succeeded (<400); a failed login keeps
  its existing candidate / not-confirmed result with no extra sends.
- A cookie-less login whose redirect carries a URL session id runs the URL probe (the brief keeps
  the token branches unchanged; this only applies when a URL id is present).
- URL id sources: the captured login URL, the login's Location and the captured response's
  Location. No other run URLs are scanned.
- Made-up ids keep the real value's length (16 when it is empty), any length.
- `harness/leg_self_test.py`: unchanged. It holds one pair per marker and a second
  `session_fixation` case could not fail the marker (`live.add`), so the existing pair stays.
- The secrets test captures logs at INFO. At DEBUG, httpcore's wire trace prints raw headers
  (Set-Cookie, Location) for every leg; that is library logging, not this module's.

## Tests run (Python /home/user/.venv-agb/bin/python, one process per module, all exit 0)
`python -m harness.suite smoke` (252 tests, OK, declared coverage OK);
test_orchestrator_precondition 74; test_leg_live_verification 52; test_confirmation_soundness_rve 42;
test_oracle_gaps_auth_tokens 12; test_missing_legs 26; test_validator_split 24;
test_coverage_manifest 38; test_severity_calibration 32; test_cvss 4; test_wstg_catalog_ids 21;
test_execution_planes 26; test_safety_gate 70; test_chaining 27; test_orchestrator_split_guard 16;
test_session_fixation_probes 9; test_auth_logout_invalidation 10; test_chain_coverage_rvm 14;
test_leg_self_test 16; test_unsent_not_negative_rvo 44; test_credential_header_class 23;
test_data_handling_docs 13; test_no_orphan_test_files 12. `harness.suite full` not run (per brief).

## Questions for the owner
1. A URL session id that the login does not adopt is reported as an inconclusive lead and blocks a
   held control for the whole check. Should URL-carried ids instead be their own finding class
   (WSTG-SESS-04 exposure) rather than a fixation lead?
2. The made-up-id login (F2) is a second real login per run, so it also counts toward the gate's
   mutating budget and may trip login lockouts on low thresholds. Acceptable as is?
3. The run transport's stored exchange artifacts keep request cookies and URLs as for every other
   leg (unchanged here); should made-up / old session ids be masked there too?
