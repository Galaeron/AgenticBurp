# Batch: session fixation, old id after rotation (F1) and session adoption (F2) (fixation-20261201)

Worktree `.claude/worktrees/strix-fixation`, branch `strix-fixation`. Base: the commit that adds
`.test-work/strix-logic-20261201/PLAN.md`. Owner-approved 2026-12-01 ("Start F1/F2").

## Problem
`harness/validators/auth_sequence_validator.py` `_check_session_fixation` (around lines 229-323):
- **F1, a wrong refutation.** When login sets a new value for every pre-login session cookie, the
  check returns `"session id rotated on login (no fixation)"` with `CONTROL_HELD`, without ever
  sending the old id again. Owner rule a2: only a held control refutes. So a server that issues a
  new id but leaves the OLD (attacker-planted) id logged in is refuted today. That is a real
  pattern: PHP's `session_regenerate_id()` without `delete_old_session=true` keeps the old session
  and, if the login wrote the user into the session before regenerating, the old id stays
  authenticated; some frameworks rotate the cookie but bind the account to both ids.
- **F2, a missing case.** When the server issues no session cookie before login (common), the
  check stops at "nothing rotated". It never presents an id the server did not issue. A server
  that ADOPTS a client-chosen id (PHP `session.use_strict_mode=0`, custom session stores that
  create a session for any unknown id) is fixable with no need to first obtain a real id.

Idea source: Strix's checklist lines ("test whether the old cookie still works" after login, and
session adoption) in `/home/user/usestrix/strix` (its `skills/` auth, framework and OAuth
material). Take ideas, never copy text.

## Requirements
1. **F1: old id after rotation.**
   - After a successful login (<400) that rotated every pre-login session cookie, send the OLD
     pre-login cookie(s) ALONE (no other cookie, no captured credential header) to the same
     authenticated-page targets `_fixed_id_authenticates` uses, with the same anonymous control
     and E3 healthy-denial rule.
   - **Confirmed** (`session_fixation`) when the old id alone reaches an authenticated page that
     the anonymous request is denied. The summary must start `Session fixation confirmed` (the
     CVSS fact in `harness/cvss_profiles.py` keys on it; check `docs/SEVERITY.md`) and say the
     id was rotated but the old one was not invalidated.
   - **Held control** only when all of these hold: the login rotated every pre-login id; the NEW
     post-login id alone reaches an authenticated page (positive control: the probe pages work);
     the old id alone is denied on that same page (a healthy denial per E3). Only then return the
     not-confirmed result with `CONTROL_HELD`.
   - If the new id reaches no authenticated page, or the old id's request failed (5xx, timeout),
     return not-confirmed with NO held control and say why (rotation seen; whether the old id
     was invalidated could not be shown).
2. **F2: session adoption.**
   - Runs whenever the login sets a session cookie (pre-login cookie or not) and F1/the existing
     path did not confirm. Mint a made-up id per post-login session cookie name, matching the
     real value's length and alphabet (hex, base64url, alphanumeric; use `secrets`), never a value
     the server issued.
   - Log in again with the captured login request presenting only the made-up cookie(s).
   - **Confirmed** when the login keeps the made-up id (re-issues it unchanged or sets no new
     value for that name), AND the made-up id alone reaches an authenticated page, AND the
     anonymous control is a healthy denial. Summary starts `Session fixation confirmed` and says
     the server adopted a client-chosen id.
   - **Held control**: the login issues a fresh id for that name, the fresh id alone reaches an
     authenticated page, and the made-up id alone is denied there.
   - Kept but never authenticated is a candidate (inconclusive), as today for unrotated ids.
3. **URL session ids.**
   - Detect a URL-carried session id: a login `Location` or a captured run URL with a path
     parameter `;jsessionid=` or a query parameter whose name matches the session-id names
     (`jsessionid`, `phpsessid`, `sid`, `sessionid`, `session_id`, ...; reuse an existing name
     list such as `harness/security.py` or `engagement.py`'s regex rather than adding another).
   - Test adoption the same way with a made-up id in the URL (login sent with it in the URL,
     then the made-up id alone in the URL reaching the authenticated page, anonymous denied).
     Confirmed only if a made-up URL id is adopted and authenticated.
   - A URL session id alone, without adoption, is a labelled lead in the result (inconclusive,
     candidate wording), never a confirmation and never a held control.
4. **Result combination.** Confirm if any probe confirms. Return `CONTROL_HELD` only when every
   probe that could run held (F1 when there was a pre-login cookie, F2 for every session cookie
   name). Otherwise the most informative candidate or not-confirmed result without a held
   control. The token-based branches (`no session cookie issued`, minted bearer token) are
   unchanged.
5. **Sends and gates.** F1 adds GETs only. F2 adds one login POST per run of the check (one per
   cookie carrier, URL or cookie, at most 2) plus GETs. All sends stay on `GatedAsyncClient` +
   `global_throttle`; login POSTs still need `validators.allow_mutating_replay` (the existing
   `SafetyGateBlocked` handling). Never log or store a session id value or a password: evidence
   and summaries name cookie names and redact values (follow the module's existing wording).
   Record the extra sends per run in HANDOFF.md.
6. **Docs and coverage.**
   - Update the module docstring, `docs/CONTROL_OUTCOME_INVENTORY.md` (the fixation row's held
     condition), and the coverage manifest (`harness/coverage_manifest.py` rows
     `fixation_confirm` / `fixation_control`; add rows for the new caller tests, bound to
     WSTG-SESS-03), and any doc that states the old rule (grep `rotated on login`, `fixation`).
   - `harness/leg_self_test.py` uses the fixation fixture routes; keep it working and add the new
     routes if it lists per-leg pairs.
   - CVSS: keep the `Session fixation confirmed` prefix so the existing fact applies; if you add
     a distinct summary, add or adjust the fact in `harness/cvss_profiles.py` and the row in
     `docs/SEVERITY.md`, with a test in `harness/test_severity_calibration.py`.

## Tests
Extend the shared fixture `testing/leg-verification/vuln_fixture.py` (the `/auth/login-fixation`,
`/auth/login-rotate`, `/auth/account` routes) or write a dedicated 127.0.0.1 fixture for the unit
tests. Each confirm needs a negative control.
- **F1 vulnerable:** rotates the sid but keeps the old sid bound to the account. Confirms.
- **F1 control:** the existing `/auth/login-rotate` (rotates, old sid never authenticated). Held
  control, unchanged behaviour (`test_auth_session_fixation_silent_on_rotating_control` stays
  green and keeps `_assert_controlled_negative`).
- **F1 no positive:** rotates, but no probe page shows an authenticated session for the new id.
  Not confirmed and NOT a held control.
- **F2 vulnerable:** no pre-login cookie at the root; login adopts any presented sid. Confirms.
- **F2 control:** no pre-login cookie; login ignores the presented sid and issues a fresh one;
  the made-up sid is denied. Held control.
- **F2 kept, not authenticated:** login echoes the presented sid but binds the account to a
  different one. Candidate only.
- **URL ids:** a login that adopts `;jsessionid=<made-up>` confirms; one that only issues a URL id
  of its own is a lead, not a confirmation.
- **Gates:** without `allow_mutating_replay` no login is sent (existing skip path).
- **Secrets:** no session id value or password appears in the result's summary, evidence or logs
  (assert on captured log output).
- The existing `fixation_confirm` test and `test_confirmation_soundness_rve`'s failed-login test
  stay green.

## Environment and rules
- Use Python `/home/user/.venv-agb/bin/python` and `export PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers`.
  Offline 127.0.0.1 fixtures only. Run unittest from the worktree root
  (`python -m unittest harness.test_x`), not from `harness/`.
- **Tests to run:**
  - `python -m harness.suite smoke`
  - `python -m unittest harness.test_orchestrator_precondition`
  - every test module that imports a file you changed, one unittest process per module (at least
    `harness.test_leg_live_verification`, `harness.test_confirmation_soundness_rve`,
    `harness.test_oracle_gaps_auth_tokens`, `harness.test_missing_legs`,
    `harness.test_validator_split`, `harness.test_coverage_manifest`,
    `harness.test_severity_calibration`, `harness.test_cvss`)
  - `harness.test_wstg_catalog_ids`, `harness.test_execution_planes`, `harness.test_safety_gate`,
    `harness.test_chaining`, `harness.test_orchestrator_split_guard`
  - the new tests

  Do NOT run `harness.suite full`.
- **ARC-9:** no module may grow past 1,200 lines. `auth_sequence_validator.py` is at 1,041 and
  `auth_sequence_support.py` at 497. If the fixation code would push the validator past about
  1,150, move the fixation probes into a new sibling module and register it in
  `harness/test_validator_split.py` (its sibling list and patched-name rules).
- **Rules:**
  - Never read `*ANSWER_KEY*` files or a blind target's app.py.
  - Keep `config.yaml` defaults safe, and never commit `config.local.yaml`.
  - Never `git add -A` or `git add .`.
  - Don't edit CURRENT_STATE.md, NOTES.md or CHANGELOG.md.
  - Don't push, don't switch branches, and don't delete regression tests.
- **Commits:** commit on `strix-fixation` in the worktree. End each message with:
  ```
  Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
  Claude-Session: https://claude.ai/code/session_01NFkTvzueQrQtBk8de6at2n
  ```
- **HANDOFF:** write `HANDOFF.md` beside this file, covering: what changed, file by file; sends per
  run of the check (before and after); deviations from this brief; the exact tests you ran, with
  their results; questions for the owner.
