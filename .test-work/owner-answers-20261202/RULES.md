# Shared rules for the owner-answers batches (O1-O7, 2026-12-02)

The owner accepted every recommendation in the 2026-12-02 question list (PR #37). Each
`BATCH-O<n>.md` beside this file names the answers your batch implements, and the HANDOFF files
that hold the background. Read your brief, then the HANDOFFs it names, then the code.

## Environment
- Python: `/home/user/.venv-agb/bin/python`. Also `export PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers`.
- Offline 127.0.0.1 fixtures only. Run unittest from your worktree root.
- Your worktree and branch are named in your prompt. Base: the commit that added this file.

## Tests: run them all in the FOREGROUND
- Use a Bash timeout of up to 600000. Never end your turn while a background command is
  pending: earlier batches lost their work that way.
- Run:
  - `python -m harness.suite smoke`;
  - every test module that imports a file you changed, one unittest process per module (grep
    `harness/test_*.py` for the module names);
  - `harness.test_guardrails`, `harness.test_guardrail_legs`, `harness.test_safety_gate`,
    `harness.test_validator_split`, `harness.test_orchestrator_split_guard`,
    `harness.test_coverage_split`, `harness.test_wstg_catalog_ids`;
  - your new tests.
- Do NOT run `harness.suite full`.
- Every new behaviour needs a caller-level test and a negative control: the same input with
  the new condition absent behaves as before.

## Design rules (AgenticBurp)
- Deterministic checks only. Only a held control refutes; a confirmation needs its control.
- A guardrail is never a negative: never `control_held`. Report it through `harness/guardrails.py`.
- Every send goes through TargetTransport / the safety gate, as the leg's existing sends do.
- No change to the verdicts of existing fixtures unless your brief asks for it. Keep the
  existing summary wording; tests pin it. Add clauses rather than rewording.

## Size limits (ARC-9)
- No module past 1,200 lines. Pinned exceptions:
  - `issues.py` at 1,226: net zero lines;
  - `cross_identity_validator.py` at 1,381: net zero lines.
- `write_integrity_validator.py` is about 1,177 lines. Move code to a sibling module if needed,
  as `authz_id_variants.py` did.
- The facades `run_context.py` and `coverage_model.py` must re-export any definitions you move.
- Catalog pins: catalog requirements 81 (`test_wstg_catalog_ids`), execution planes (27, 2, 37).
  Update a pin only when your brief adds a row, and say so in your HANDOFF.

## Safety and repository rules
- Never read `*ANSWER_KEY*` files (any case) or a blind target's `app.py`.
- Keep `harness/config.yaml` at safe defaults. Every new switch ships off, unless your brief
  says it keeps today's behaviour. Never create or commit `harness/config.local.yaml`.
- Never `git add -A` or `git add .`. Add files by name.
- Don't edit `CURRENT_STATE.md`, `NOTES.md` or `CHANGELOG.md`.
- Don't push. Don't switch branches. Don't delete regression tests.
- Edit only the files your brief owns. If a shared file must change, keep the edit minimal and
  list it in your HANDOFF.

## Commits
Commit on your branch. End each message with:
```
Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01NFkTvzueQrQtBk8de6at2n
```
No model names anywhere else in the repository.

## HANDOFF
Write `HANDOFF-O<n>.md` beside this file and commit it. Cover:
- each answer: what changed, the files, and the tests that pin it;
- shared-file edits and deviations from the brief;
- the exact test commands you ran, with results;
- new owner questions, if any.

End with a short report: the commit hashes, the test totals and anything left undone.
