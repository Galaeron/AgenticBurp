# Handoff: constructor.prototype second shape for prototype pollution (2026-11-30)

Branch `fu-proto-constructor` (worktree `.claude/worktrees/fu-proto-constructor`), base `2d94180`.

## What landed
- `harness/validators/prototype_pollution_validator.py` (450 lines): `SHAPES = ("__proto__",
  "constructor.prototype")`, `shape_body(shape, value)`, `WRITES_NEEDED = 1 + 2 * len(SHAPES)`
  (= 5), the probe/revert pair moved into `_try_shape`, `mechanism_version` 1 -> 2.
- Order in one attempt: baseline GET -> inert-key control (once) -> `__proto__` probe + read ->
  `__proto__` revert + read -> only when that probe did not confirm AND its revert restored the
  compact read: `{"constructor": {"prototype": {"json spaces": N}}}` + read ->
  `{"constructor": {"prototype": {"json spaces": 0}}}` + read. Same N, same property, same read.
  A `__proto__` confirmation, a failed first revert, a first probe write not sent, or a first
  probe read that is neither compact nor exactly N (unexpected indent, unreadable or non-JSON
  read, non-2xx status; coordinator review 2026-11-30) stop before the second shape; the last
  is `inconclusive` naming the anomaly (summary, raw `stopped`), the first revert still sent.
- Result: the confirmed summary names the shape ("the constructor.prototype shape in the JSON
  body set ..."); raw carries `confirmed_shape`, per-shape `shapes`, and `probe`/`revert` of the
  last shape sent. Neither shape changing the read -> `not_confirmed`; a second shape not tried
  (or an odd indent) without a confirmation -> `inconclusive`, naming what was not tried and why.
- Failed revert naming: `RESTORE FAILED: Object.prototype["json spaces"] left at N (an indent of
  N; set through the <shape> shape) in the server process at ...`, in summary, limitation, raw
  `left_in_place` and the change log. `mark_restore` is now called once per probe write sent
  (ok per shape), so a failure on the second shape is the one `restore_failed` entry.
- Ceiling: leg and readiness (`registry.capability_for_check`) require
  `mutating_ceiling_by_check.prototype_pollution >= 5`; 3 (one shape) is `policy_denied` /
  `skipped` with nothing sent. Comments updated: registry, config.yaml (no flag flipped),
  coverage_tracker_tables, execution_planes note, test_safety_gate allowlist comment.
- `docs/WRITE_CHECKS.md` prototype pollution section: two new table rows, order, shape
  reporting, ceiling 5.

## Tests (`harness/test_prototype_pollution.py`, 17 tests; 12 before)
Fixture gains modes `constructor` (drops `__proto__`, follows `constructor` -> `prototype` into
the emulated prototype) and `constructor_sticky` (that, skipping falsy values); it now records
every rendered response (`app.sent`). New: constructor merge confirms on the second shape with
the revert restoring compact (control and `__proto__` reads compact as negatives); `__proto__`
merge confirms first and never sends `constructor`; one-shape ceiling (3) refused with nothing
sent (negative: ceiling 5 sends and confirms); failed second-shape revert named (negative: the
`__proto__` pair not named); an `anomalous` fixture (any `__proto__` key gives an indent of 2,
cleared by the 0 revert) reports inconclusive and receives no constructor payload (negatives:
control read compact; the constructor fixture still confirms on shape 2). Changed: safe merge now expects both pairs (5 PUTs) and checks every
read stayed compact; `_CEILING` 3 -> 5; readiness denied for ceilings 2, 3, 4 with the reason
naming `>= 5`.

## Verification
`/home/user/.venv-agb/bin/python`, `PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers`, in the worktree:
- `python -m harness.suite smoke`: exit 0, 241 tests OK.
- After the review change: smoke exit 0, 241 OK; test_prototype_pollution 17,
  test_write_integrity 32, test_safety_gate 70, test_orchestrator_precondition 74, all OK.
- One `python -m unittest harness.<module>` process each, all OK: test_prototype_pollution 16,
  test_write_integrity 32, test_safety_gate 70, test_catalog_validator_rows 15,
  test_coverage_model 50, test_orchestrator_split_guard 16, test_pipeline_gate 10,
  test_config_schema 21, test_execution_planes 26, test_coverage_tracker 42,
  test_orchestrator_precondition 74 (first pass, before the review change).
- Full suite not run.

## Live trial
Needs `mutating_ceiling_by_check: {prototype_pollution: 5}` in config.local.yaml (3 is refused).

## Unverified / open
- No live Node/Express or Juice Shop run. The fixture emulates `constructor` -> `prototype` as
  reaching Object.prototype directly; real merges reach it only when the target object's
  constructor is `Object` (a class instance's constructor.prototype is the class prototype,
  which would not change `app.settings` lookups).
- Resolved in review: an anomalous first read no longer proceeds to the second shape.
- Merge with de-saml / de-jndi-oob counts unchanged by this batch (no new rows or legs).
