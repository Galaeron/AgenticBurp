# Batch: workflow misuse on declared workflows (A) (workflow-misuse-20261201)

Worktree `.claude/worktrees/strix-workflow`, branch `strix-workflow`. Base: the fixation batch's
merge into `ccr-66c758a5-7lmduz`. Owner-approved 2026-12-01 ("afterwards do the others").

## Problem
`harness/workflow_engine.py` already builds misuse variants (`misuse_variants`:
`skip_prerequisite`, `repeat`, `switch_principal`) and can send them
(`execute_misuse_variant`), but calls them "plans, not confirmations", and nothing outside its
own tests uses them. Declared workflows (`engagement.declared_workflows`, run by
`engagement_builder.execute_declared_workflows` from `orchestrator_chain_legs.py`) are only
executed as setup. Strix's business-logic skill treats skipping, repeating or switching the user
on a workflow step as a core logic test, proven by a broken invariant shown next to the normal
flow and still present on a later read. Read it in `/home/user/usestrix/strix`; never copy text.

## Requirements
1. **Operator-declared oracle, no guessing.** Extend the declared-workflow schema with an
   optional `misuse` block (keep `workflow_from_dict` and `workflow_packs`' strict schema in step;
   unknown fields still rejected by packs):
   - `end_state`: a read step (GET; session ref; URL template using extracted values such as
     `{{order_id}}`; assertions with the existing kinds) that holds only when the flow completed
     for THAT object;
   - `skippable`: step ids the operator names as security-relevant prerequisites (payment,
     approval, verification). Only these are skip-tested;
   - `once`: step ids whose effect must happen at most once, each with a counter read (a GET
     plus a `json_pointer` to a number or an array whose length is the counter);
   - `owner_bound`: step ids only the workflow's own principal may perform, plus
     `alternate_session_ref` (another run identity).
   Without a `misuse` block nothing new runs.
2. **Positive control first.** Run the declared workflow normally; its `end_state` must hold for
   the object it created. Then run the **prefix control**: the same flow stopped just before its
   final transition step; `end_state` must NOT hold for that object. If either control fails,
   the leg is unavailable for this workflow (say which), never a negative.
3. **Variants and verdicts** (each on a fresh object from its own run of the earlier steps;
   extracted values are never reused across variants):
   - **skip:** run every step except one `skippable` step (and keep later steps that need only
     values that are still available). Confirmed when `end_state` holds for the variant's
     object. Held control: the final step is refused or `end_state` does not hold.
   - **repeat:** after a normal run, send a `once` step again. Confirmed when the counter moved
     on the repeat (the effect happened twice). Held control: the repeat is refused, or the
     counter did not move.
   - **switch principal:** run the flow as its own principal up to an `owner_bound` step; send
     that step with `alternate_session_ref` on the same object. Confirmed when `end_state` holds
     for that object (read as the owning principal). Held control: the alternate's attempt is
     refused and `end_state` does not hold.
   - Confirmation needs the read-back; a 2xx on the variant step alone is a lead at most.
4. **Class and catalog.** A new class (e.g. `workflow_circumvention`, CWE-841 "Improper
   Enforcement of Behavioral Workflow"), mapped to WSTG-BUSL-06 (circumvention of work flows;
   today that row covers only the 2FA-disable case) and, for repeat, WSTG-BUSL-05 or
   BUSL-07 if a better fit. Add it to `categories.py`, `cwe_ids.py`, the class gate and coverage
   tables, `issues.py` `ROOT_CAUSE_MECHANISMS` (keep the file at or under its 1226-line pin), the
   CVSS profile table in `harness/cvss_profiles.py` with proof facts that match the leg's
   summaries (see `docs/SEVERITY.md`; add a test in `harness/test_severity_calibration.py` that
   pins the phrases to the leg's source), and `docs/WRITE_CHECKS.md`. Follow the prototype
   pollution batch (`git show 804e539 --stat`) for every file a new leg touches, and update the
   pinned counts in `test_wstg_catalog_ids` and `test_execution_planes`.
5. **Gates.** Workflows write, so: `validators.active_enabled`, `validators.allow_mutating_replay`,
   `validators.workflow_misuse.enabled: false` by default, and an explicit
   `validators.mutating_ceiling_by_check.workflow_misuse`. All sends through the workflow engine's
   executor (TargetTransport). The workflow's own cleanup steps run after every variant
   (`run_handoff.mark_restore`); objects that cannot be cleaned are named `LEFT IN PLACE`.
   Record sends and writes per workflow in HANDOFF.md.
6. **Wiring.** Run after `execute_declared_workflows` in `orchestrator_chain_legs.py` (keep that
   file's size pin; check `harness/test_orchestrator_split_guard.py`), producing findings the
   normal way (`ValidationResult` -> finding with c1 harness-set class and identity). Write the
   leg as its own module (`harness/validators/workflow_misuse_validator.py` or similar).

## Tests
127.0.0.1 fixtures with a small order flow (create order -> pay -> confirm, an order read, a
counter such as loyalty points or a coupon redemption count, two principals). Each confirm has a
negative control.
- **Skip vulnerable:** confirm succeeds without pay; `end_state` holds. Confirmed.
- **Skip correct:** confirm without pay is refused. Held control, nothing confirmed.
- **Repeat vulnerable:** redeeming twice moves the counter twice. Confirmed. **Repeat correct:**
  second redemption refused. Held.
- **Switch vulnerable:** user B confirms A's order. Confirmed. **Switch correct:** refused. Held.
- **Controls fail:** an `end_state` that already holds before the final step (prefix control
  fails) makes the leg unavailable, not negative; a normal run that does not reach `end_state`
  likewise.
- **Gates:** with `active_enabled` off nothing is sent; without `allow_mutating_replay`, the
  enable flag or the ceiling, no variant is sent.
- **No misuse block:** nothing new runs and declared workflows behave as today.
- Cleanup runs after each variant (assert on the fixture's state).

## Environment and rules
- Use Python `/home/user/.venv-agb/bin/python` and `export PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers`.
  Offline 127.0.0.1 fixtures only. Run unittest from the worktree root
  (`python -m unittest harness.test_x`), not from `harness/`.
- **Tests to run:**
  - `python -m harness.suite smoke`
  - `python -m unittest harness.test_orchestrator_precondition`
  - every test module that imports a file you changed, one unittest process per module (at least
    the workflow_engine, workflow_packs, engagement_builder and orchestrator chain-leg tests)
  - `harness.test_wstg_catalog_ids`, `harness.test_execution_planes`, `harness.test_safety_gate`,
    `harness.test_chaining`, `harness.test_orchestrator_split_guard`, `harness.test_cvss`,
    `harness.test_severity_calibration`
  - the new tests

  Do NOT run `harness.suite full`.
- **ARC-9:** no module may grow past 1,200 lines.
- **Rules:**
  - Never read `*ANSWER_KEY*` files or a blind target's app.py.
  - Keep `config.yaml` defaults safe, and never commit `config.local.yaml`.
  - Never `git add -A` or `git add .`.
  - Don't edit CURRENT_STATE.md, NOTES.md or CHANGELOG.md.
  - Don't push, don't switch branches, and don't delete regression tests.
- **Commits:** commit on `strix-workflow` in the worktree. End each message with:
  ```
  Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
  Claude-Session: https://claude.ai/code/session_01NFkTvzueQrQtBk8de6at2n
  ```
- **HANDOFF:** write `HANDOFF.md` beside this file, covering: what changed, file by file; sends
  and writes per workflow and variant; deviations from this brief; the exact tests you ran, with
  their results; questions for the owner.
