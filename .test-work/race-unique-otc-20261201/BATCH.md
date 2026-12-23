# Batch: uniqueness races and one-time credential reuse (R2 + R3) (race-unique-otc-20261201)

Worktree `.claude/worktrees/strix-race-unique`, branch `strix-race-unique`. Base: the wave-2
merge into `ccr-66c758a5-7lmduz` (it includes R1's synchronised burst,
`TargetTransport.execute_burst` / `transport.burst_sync`; read R1's HANDOFF in
`.test-work/race-sync-20261201/`). Owner-approved 2026-12-01 ("afterwards do the others").

## Problem
- **R2.** Strix's race skill: uniqueness checked in application code rather than a unique
  index creates duplicates under concurrency. `write_integrity` sends a duplicate of a unique
  create one after the other (`write_integrity_plans.py` `duplicate-first` / `duplicate-second`,
  judged in `write_integrity_judges.py`); `race_condition` needs a counter on an existing
  object. Two objects created at once with the same unique value are never caught.
- **R3.** Strix: concurrent consumption of one-time tokens mints several sessions; refresh
  tokens reused after rotation without detection. `race_condition` skips login/token endpoints
  as not applicable, reset tokens need the mail sink (WG-5, open), and no check uses refresh
  tokens. Read Strix's race and auth material in `/home/user/usestrix/strix`; never copy text.

## Requirements
1. **R2: uniqueness race.**
   - Input: a captured create (POST) whose body has a unique-looking field
     (`write_integrity_support._UNIQUE_KEY` / `_unique_keys`) and a collection read that lists
     the created objects (reuse `write_integrity`'s read-back and object location rules).
   - **Sequential control first:** create once with a fresh unique value (positive control:
     it appears on the read-back), then send the same create again sequentially; it must be
     refused (or create nothing new). If the sequential duplicate is accepted, that is
     `write_integrity`'s existing finding, not a race; stop.
   - **Attack:** N identical creates with a second fresh unique value, sent with
     `execute_burst` (whatever `transport.burst_sync` is set to; record the mode).
   - **Confirmed** (a race class; reuse `race_condition`'s class if the catalog already maps
     BUSL-05 there, else justify a new one; CWE-362) only when the read-back lists two or more
     objects carrying the same unique value.
   - **Restore:** delete every created object and verify it is gone, using `write_integrity`'s
     restore rules. With no DELETE route the attack is NOT sent (say so), except registrations,
     which may run on operator-listed mail domains only (the `identity_drift` rule:
     `validators.identity_drift.mail_domains`, or a new list for this leg) and are recorded
     `LEFT IN PLACE`.
2. **R3a: TOTP code reuse.**
   - Input: a run identity whose declared login carries a TOTP secret
     (`business_flow_validator._totp_secret`, `business_flow_support.totp_code`) and a captured
     second-factor submission for it.
   - Positive control: a fresh code completes the second factor and the session reaches an
     authenticated page (reuse the auth legs' `_authenticated_signal` / anonymous-denial rules).
   - **Sequential reuse:** submit the same code a second time on a fresh first-factor session.
     **Concurrent reuse:** N fresh first-factor sessions submit one code together
     (`execute_burst`).
   - **Confirmed** (`otp_reuse` or the existing 2FA class if one fits; CWE-294) when one code
     yields more than one authenticated session. Held control: the second use refused.
   - Wait for the next TOTP step between attempts when needed; never brute-force codes.
3. **R3b: refresh-token reuse.**
   - Input: a run identity whose refresh request the run captured (a POST carrying
     `refresh_token`, or `grant_type=refresh_token`).
   - Refresh once (positive control: the new access token reaches an authenticated read). If the
     response rotates the refresh token, present the OLD refresh token again.
   - **Confirmed** (e.g. `refresh_token_reuse`, CWE-613 or CWE-294; justify) when the old token
     still mints an access token that reaches the authenticated read. Also N concurrent refreshes
     with one token: more than one working access token confirms when the server rotates.
   - Held control: the old token is refused (and, if the server revokes the family on reuse,
     say so as a positive security property).
   - The run's own session for that identity may be invalidated by a family revocation; refresh
     it afterwards through the session manager's refresh support, or name it `LEFT REVOKED`.
4. **Gates.** Creates, logins and refreshes are POSTs: `validators.active_enabled`,
   `validators.allow_mutating_replay`, `validators.max_burst_size >= 2` through `authorize_burst`
   for the concurrent parts, per-check ceilings in `validators.mutating_ceiling_by_check`, and
   `validators.<leg>.enabled: false` by default. Never log or store a code, token or password.
5. **Catalog and CVSS.** Registry, `categories.py`, `cwe_ids.py`, class gate, coverage tables,
   catalog rows (BUSL-05 for R2; ATHN-11 / SESS rows for R3; justify),
   `issues.py` `ROOT_CAUSE_MECHANISMS` (at or under its 1226-line pin), `harness/cvss_profiles.py`
   facts matching each summary (with a test in `harness/test_severity_calibration.py` pinning the
   phrases to the source) and `docs/SEVERITY.md`, `docs/WRITE_CHECKS.md`. Follow
   `git show 804e539 --stat`; update the pinned counts in `test_wstg_catalog_ids` and
   `test_execution_planes`.

## Tests
127.0.0.1 fixtures. Each confirm has a negative control. Make concurrency deterministic (e.g. the
fixture holds each request at a barrier until N have arrived, then runs the check-then-act).
- R2: app-level uniqueness check with a window confirms; a fixture with an atomic unique
  constraint holds; sequential duplicate accepted is not reported by this leg; objects are
  deleted and verified gone; no DELETE route means no attack.
- R3a: a server that does not mark codes used confirms (sequential and concurrent); a correct
  one holds; no declared TOTP secret means unavailable, no sends.
- R3b: rotation without revocation confirms; rotation with reuse detection holds; no captured
  refresh request means unavailable.
- Gates: each gate off means no write sent; `max_burst_size` 1 means no concurrent part.
- Secrets: no code, token or password in findings or logs (assert on captured log output).

## Environment and rules
- Use Python `/home/user/.venv-agb/bin/python` and `export PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers`.
  Offline 127.0.0.1 fixtures only. Run unittest from the worktree root.
- **Tests to run:** `python -m harness.suite smoke`; `python -m unittest
  harness.test_orchestrator_precondition`; every test module that imports a file you changed,
  one unittest process per module; `harness.test_wstg_catalog_ids`,
  `harness.test_execution_planes`, `harness.test_safety_gate`, `harness.test_chaining`,
  `harness.test_orchestrator_split_guard`, `harness.test_validator_split`, `harness.test_cvss`,
  `harness.test_severity_calibration`; the new tests. Do NOT run `harness.suite full`.
- **ARC-9:** no module may grow past 1,200 lines (`race_condition_validator.py` 1,076,
  `business_flow_validator.py` 1,141); write these legs as their own modules.
- **Rules:** never read `*ANSWER_KEY*` files or a blind target's app.py; keep `config.yaml`
  defaults safe and never commit `config.local.yaml`; never `git add -A` or `git add .`; don't edit
  CURRENT_STATE.md, NOTES.md or CHANGELOG.md; don't push, don't switch branches, don't delete
  regression tests.
- **Commits:** commit on `strix-race-unique` in the worktree. End each message with:
  ```
  Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
  Claude-Session: https://claude.ai/code/session_01NFkTvzueQrQtBk8de6at2n
  ```
- **HANDOFF:** write `HANDOFF.md` beside this file: what changed, file by file; sends and writes
  per input; deviations; the exact tests you ran, with results; questions for the owner.
