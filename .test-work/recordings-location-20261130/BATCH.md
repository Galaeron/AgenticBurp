# Batch: model-call recordings follow the bound engagement (2026-11-30)

Worktree `.claude/worktrees/fu-recordings-location`, branch `fu-recordings-location`, base `a859668`.

## Owner decision (2026-11-30)
Model-call recordings (`ollama.record`, `harness/llm_recorder.py`; see
`.test-work/llm-recorder-20261128/HANDOFF.md`, open question 1) go under the engagement's
directory when an engagement is bound (`harness/engagements/<key>/...`, OPS-5 engagement
stores; `HARNESS_ENGAGEMENT_ID`), so closing an engagement exports and wipes them together
with its other data.

## Requirements
1. With an engagement bound, the recorder writes its per-run JSONL inside that engagement's
   directory (a `llm-recordings/` subfolder or the name the layout suggests). With no
   engagement, behaviour is unchanged (`ollama.record.directory`, default
   `harness/llm-recordings/`). An explicit operator-set directory: decide and document whether
   it overrides the engagement location (prefer the engagement location for data-handling
   consistency, the explicit directory used only when no engagement is bound; say why).
2. Engagement close/export/wipe (engagement close, data_maintenance export/wipe, OPS-5)
   includes the recordings: export copies them (already redacted; say how export treats them),
   wipe deletes them. Permissions stay 0700/0600.
3. Recording stays failure-isolated (a failure never fails the model call).
4. Tests, each with a negative control: engagement bound -> recorded call lands in the
   engagement directory, not the default; closing/wiping removes it; export includes it; no
   engagement -> default directory; recording off writes nothing anywhere.
5. Update docs/USER_MANUAL.md section 5 ("On disk") and the config comment.

## Rules
Python `/home/user/.venv-agb/bin/python`, `PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers`, offline.
Tests: smoke, `harness.test_orchestrator_precondition`, every module touching changed files
(one unittest process each), new tests; not `harness.suite full`. ARC-9 < 1,200 lines. Never
read `*ANSWER_KEY*` or a blind target's app.py; config.yaml defaults safe; never commit
config.local.yaml; no `git add -A`/`.`; don't edit CURRENT_STATE.md, NOTES.md, CHANGELOG.md;
don't push or switch branches; don't delete regression tests; avoid run_context* (another
batch). Save this brief and a HANDOFF.md here, commit both.
