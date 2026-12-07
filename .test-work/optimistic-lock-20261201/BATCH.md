# Batch: unenforced optimistic locking (R4) (optimistic-lock-20261201)

Worktree `.claude/worktrees/strix-optimistic-lock`, branch `strix-optimistic-lock`. Base: the
wave-2 merge into `ccr-66c758a5-7lmduz`. Owner-approved 2026-12-01 ("afterwards do the others").

## Problem
When an API offers optimistic concurrency control (an `ETag` on the read and `If-Match` on the
write, or a `version` / `lock_version` / `revision` / `_rev` / `updatedAt` field the client sends
back), a write carrying a STALE version must be refused (HTTP 412 Precondition Failed, or 409),
otherwise two editors silently overwrite each other (lost update, CWE-362 / CWE-367 family). No
check here looks at version tokens at all (grep finds no `If-Match` / `ETag` handling).
This is narrow: few captures carry ETags. Idea from Strix's race material in
`/home/user/usestrix/strix`; never copy text.

## Requirements
1. **Input, recognised conservatively.** A captured update (PUT/PATCH) of an object the run
   identity owns, where either the read of that object returned an `ETag` and the update
   carried `If-Match`, or the update body carries a version-like field whose value equals the
   one on the object's read. Without either, the leg does not apply (record it in coverage as
   not applicable, not negative).
2. **Controls and attack** (restore rules as in `sequence_validator.validate_from_read`: snapshot
   the object, write a benign field change, restore and verify equal; preflight both writes
   before either is sent):
   - **Positive control:** read the current version V1; update a benign field with V1; it must
     succeed and the read must show the change and a NEW version V2 (if the version does not
     change on write, the leg does not apply: the token is not a concurrency token).
   - **Attack:** update the same field to a different value with the stale V1.
   - **Held control:** the stale write is refused with 412 or 409 (or a clear version-conflict
     error) and the read-back still shows the positive control's value.
   - **Confirmed** (e.g. `lost_update` / `optimistic_lock_bypass`, CWE-362; justify) when the
     stale write is accepted and the read-back shows the attack's value (the lost update).
   - Also try the write with the version token REMOVED (no `If-Match`, no version field): if the
     server answered the stale-version write with 412 but accepts a write with no token at all,
     that is a weaker finding (the check is optional); report it as a lead, not a confirmation,
     unless the operator's declaration says the token is required.
   - Restore the object afterwards and verify it equals the snapshot; name anything that could
     not be restored `LEFT CHANGED`.
3. **Gates.** `validators.active_enabled`, `validators.allow_mutating_replay`,
   `validators.optimistic_lock.enabled: false` by default, and
   `validators.mutating_ceiling_by_check.optimistic_lock` (at most 4 writes per object: positive,
   attack, optional no-token, restore). All sends through TargetTransport.
4. **Catalog and CVSS.** Registry, `categories.py`, `cwe_ids.py`, class gate, coverage tables, a
   catalog row (WSTG-BUSL-05 or an AV-* row; justify), `issues.py` `ROOT_CAUSE_MECHANISMS` (at or
   under its 1226-line pin), `harness/cvss_profiles.py` with facts that match the summary (test in
   `harness/test_severity_calibration.py` pinning the phrase to the source), `docs/SEVERITY.md`,
   `docs/WRITE_CHECKS.md`. Follow `git show 804e539 --stat`; update the pinned counts in
   `test_wstg_catalog_ids` and `test_execution_planes`.

## Tests
127.0.0.1 fixtures, each confirm with a negative control.
- ETag + If-Match ignored by the server: confirmed. Enforced (412): held.
- Version field in the body ignored: confirmed. Enforced (409): held.
- Version that never changes on write: not applicable.
- No token at all accepted while a stale token is refused: lead, not confirmed.
- Restore: the object equals its snapshot afterwards (assert on fixture state).
- Gates: each gate off means no write is sent.

## Environment and rules
- Use Python `/home/user/.venv-agb/bin/python` and `export PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers`.
  Offline 127.0.0.1 fixtures only. Run unittest from the worktree root.
- **Tests to run:** `python -m harness.suite smoke`; `python -m unittest
  harness.test_orchestrator_precondition`; every test module that imports a file you changed, one
  unittest process per module; `harness.test_wstg_catalog_ids`, `harness.test_execution_planes`,
  `harness.test_safety_gate`, `harness.test_chaining`, `harness.test_orchestrator_split_guard`,
  `harness.test_cvss`, `harness.test_severity_calibration`; the new tests. Do NOT run
  `harness.suite full`.
- **ARC-9:** no module may grow past 1,200 lines; write the leg as its own module.
- **Rules:** never read `*ANSWER_KEY*` files or a blind target's app.py; keep `config.yaml`
  defaults safe and never commit `config.local.yaml`; never `git add -A` or `git add .`; don't edit
  CURRENT_STATE.md, NOTES.md or CHANGELOG.md; don't push, don't switch branches, don't delete
  regression tests.
- **Commits:** commit on `strix-optimistic-lock` in the worktree. End each message with:
  ```
  Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
  Claude-Session: https://claude.ai/code/session_01NFkTvzueQrQtBk8de6at2n
  ```
- **HANDOFF:** write `HANDOFF.md` beside this file: what changed, file by file; sends and writes
  per object; deviations; the exact tests you ran, with results; questions for the owner.
