# Batch: constructor.prototype second shape for server-side prototype pollution (2026-11-30)

Worktree `.claude/worktrees/fu-proto-constructor` (branch `fu-proto-constructor`, base `2d94180`).

## Owner decision (2026-11-30)
Add the `constructor.prototype` path as a second probe shape to the server-side prototype
pollution leg (`harness/validators/prototype_pollution_validator.py`; read
`.test-work/proto-pollution-20261129/HANDOFF.md` and `BATCH.md` first, including the binding
Safety section). Merges that filter the `__proto__` key but follow `constructor` -> `prototype`
are then detected.

## Requirements
- Same benign property and oracle as today (`"json spaces"`, indentation of the JSON read), same
  inert-key control, same revert in the same attempt, same naming of a failed revert. The second
  shape is `{"constructor": {"prototype": {"json spaces": N}}}` and its revert
  `{"constructor": {"prototype": {"json spaces": 0}}}`.
- Order: try `__proto__` first; only if it did not confirm (and its revert, if sent, succeeded),
  try `constructor.prototype`. Each shape costs a probe and a revert, so the mutating ceiling the
  leg requires rises accordingly (document the new minimum; readiness must refuse with the old
  ceiling rather than run without the revert budget). One attempt per endpoint per run still
  holds across both shapes.
- Report which shape confirmed. Never send other properties.

## Tests (127.0.0.1 Python fixture as in the batch, each with a negative control)
- A merge that drops `__proto__` but follows `constructor.prototype`: the first shape does not
  confirm, the second does, the revert restores the baseline.
- A merge that follows `__proto__`: confirms on the first shape and never sends the second.
- A safe merge: neither confirms; the inert control unchanged.
- A ceiling sized for one shape only: readiness refuses (nothing sent), reason recorded.
- Failed revert on the second shape is named.

## Environment and rules
- Python `/home/user/.venv-agb/bin/python`; `PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers`. Offline.
- Tests: smoke, `harness.test_orchestrator_precondition`, every module touching changed files
  (one unittest process per module), the new tests. Not `harness.suite full`.
- ARC-9 (< 1,200 lines per module). No `*ANSWER_KEY*` files or blind target app.py; config.yaml
  defaults safe; no config.local.yaml; no `git add -A`/`.`; no edits to CURRENT_STATE.md,
  NOTES.md, CHANGELOG.md; no push; no branch switch; no regression tests deleted.
  Update docs/WRITE_CHECKS.md's prototype pollution section.
