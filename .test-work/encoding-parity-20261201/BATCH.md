# Batch: retry a refused write in another encoding (D) (encoding-parity-20261201)

Worktree `.claude/worktrees/strix-encoding`, branch `strix-encoding`. Base: the wave-2 merge into
`ccr-66c758a5-7lmduz`. Owner-approved 2026-12-01 ("afterwards do the others").

## Problem
Strix's business-logic and mass-assignment material: switching a write between JSON,
`application/x-www-form-urlencoded` and `multipart/form-data` often reaches a different parser
or binder with weaker validation (a JSON schema validator that the form binder skips, an
allow-list applied to one content type only). Here `sequence`, `write_integrity` and
`client_trust` only send the encoding they captured. Read the material in
`/home/user/usestrix/strix`; never copy text.

## Requirements
1. **Shared encoder.** Four modules each have their own `_encode(fields, kind)`
   (`auth_sequence_support.py`, `business_flow_support.py`, `client_trust_validator.py`,
   `sequence_validator.py`). Add one shared helper (e.g. `harness/validators/body_encoding.py`)
   that turns a parsed field tree into JSON, form (with bracket notation for nested keys and
   arrays: `a[b]=1`, `a[]=1`) and multipart (text parts only, fresh boundary, correct
   Content-Type header), and reports when a tree cannot be represented faithfully in an
   encoding (types lost, nested objects a form cannot express): those encodings are skipped.
   Migrate only the three write checks below to it; leave the auth and business-flow encoders
   alone unless the change is trivially behaviour-preserving (their tests are the guard).
2. **When to switch.** Only after an existing write check's ATTACK was refused in the captured
   encoding (its own judge says refused / not stored), never for a confirmed or inconclusive
   one, and only if a **parity control** passes: the BENIGN write (the check's own baseline or
   positive-control write) sent in the other encoding succeeds and is read back exactly as the
   captured-encoding benign write is. A server that rejects the other encoding, or binds it
   differently on the benign write, is skipped for that encoding.
3. **Retry and verdict.** Retry the same attack in each encoding that passed parity (at most
   two). Confirmed only by that check's own read-back and judge (the same oracle that refused it
   in the captured encoding), with the evidence naming both encodings: refused as JSON, stored
   as form. The class stays the owning check's class (`mass_assignment`, `business_rule_tamper`,
   `client_trust` classes, ...); add a CVSS fact only if the summary wording changes, and keep
   the existing facts matching (see `harness/cvss_profiles.py`, `docs/SEVERITY.md`).
4. **Restore.** Every write is restored by the owning check's existing restore path (snapshot +
   verify, DELETE + verify gone), including the parity control's benign write.
5. **Gates and budget.** Same gates as the owning check (`active_enabled`,
   `allow_mutating_replay`, its per-check ceiling); the extra writes count against that ceiling
   and are preflighted with the rest. A new switch `validators.encoding_parity.enabled: false` by
   default. Record the extra sends and writes per input in HANDOFF.md.
6. **ARC-9.** `write_integrity_validator.py` is at 1,163 lines and `client_trust_validator.py` at
   970; the retry logic must live in the new module, with only small call sites in the checks.

## Tests
127.0.0.1 fixtures, each confirm with a negative control.
- A server that validates the role/price field in its JSON schema but not in its form binder:
  attack refused as JSON, stored as form, confirmed with both encodings named; correct server
  (same validation for both): held.
- Parity control fails (form rejected, or form binds nested keys differently on the benign
  write): no retry in that encoding.
- An attack already confirmed in JSON: no retry.
- Multipart: same as form, with a correct boundary and Content-Type.
- Restore verified after every write (assert on fixture state).
- Gates and the ceiling: with the switch off nothing changes; the ceiling counts the extra writes.
- The existing sequence, write_integrity and client_trust tests stay green.

## Environment and rules
- Use Python `/home/user/.venv-agb/bin/python` and `export PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers`.
  Offline 127.0.0.1 fixtures only. Run unittest from the worktree root.
- **Tests to run:** `python -m harness.suite smoke`; `python -m unittest
  harness.test_orchestrator_precondition`; every test module that imports a file you changed, one
  unittest process per module; `harness.test_wstg_catalog_ids`, `harness.test_execution_planes`,
  `harness.test_safety_gate`, `harness.test_chaining`, `harness.test_orchestrator_split_guard`,
  `harness.test_validator_split`, `harness.test_cvss`, `harness.test_severity_calibration`; the new
  tests. Do NOT run `harness.suite full`.
- **Rules:** never read `*ANSWER_KEY*` files or a blind target's app.py; keep `config.yaml`
  defaults safe and never commit `config.local.yaml`; never `git add -A` or `git add .`; don't edit
  CURRENT_STATE.md, NOTES.md or CHANGELOG.md; don't push, don't switch branches, don't delete
  regression tests.
- **Commits:** commit on `strix-encoding` in the worktree. End each message with:
  ```
  Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
  Claude-Session: https://claude.ai/code/session_01NFkTvzueQrQtBk8de6at2n
  ```
- **HANDOFF:** write `HANDOFF.md` beside this file: what changed, file by file; extra sends and
  writes per input; deviations; the exact tests you ran, with results; questions for the owner.
