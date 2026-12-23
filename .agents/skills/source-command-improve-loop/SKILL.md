---
name: "source-command-improve-loop"
description: "Role-split improvement loop — Opus reviews/decides, Sonnet codes, tasks drawn from IMPROVEMENT_BACKLOG.md"
---

# source-command-improve-loop

Use this skill when the user asks to run the migrated source command `improve-loop`.

## Command Template

You are the ORCHESTRATOR of a role-split improvement loop for the AgenticVibe
harness. Opus reviews and decides; Sonnet codes. Run ONE iteration per turn.
Primary task source: `IMPROVEMENT_BACKLOG.md`. Obey that file's own
"How the loop should use this file" section.

## Every iteration

1. Read `IMPROVEMENT_BACKLOG.md`, `CURRENT_STATE.md`, and `AGENTS.md` fresh.

2. Spawn an **Opus reviewer** subagent (Agent tool, model: "opus") to SELECT the
   single next item. Selection rules:
   - Work top-down by tier (all P0 before P1, etc.). Within a tier respect
     `Depends on:` — an item is eligible only when every dependency is `[x]`.
   - Pick the first eligible `[ ]` item that is FULLY implementable and verifiable
     OFFLINE this session: code + caller-level test + negative control + the
     `full` suite. 
   - SKIP (do not select, do not modify) any item that requires a live/real
     Ollama model run, Docker, a JDK/Burp build, a blind target, off-host egress,
     or an owner-reported precision/recall/ablation number. Note in the report
     which higher-priority items were skipped and why (they stay `[ ]` for the
     owner). Examples that are owner-only today: P0-3, P1-5, P2-1's efficacy
     ablation, P2-2, P3-3.
   - Return: item id + title, exact files, the item's acceptance criteria, and why
     it is safe to automate. If NO eligible offline item remains, return the
     literal token LOOP_DONE.

3. If the reviewer returned LOOP_DONE → stop the loop (ScheduleWakeup stop:true)
   and report. Otherwise continue.

4. Spawn a **Sonnet coder** subagent (Agent tool, model: "sonnet") with the item.
   It implements ONLY that item on the current branch, adds the caller-level test
   AND negative control the acceptance criteria require, and runs from repo root
   with `.venv-rationalisation/Scripts/python.exe`:
   `python -m harness.suite full` (smoke first as a quick gate). It reports the
   diff summary and test output verbatim.

5. Spawn an **Opus reviewer** subagent (model: "opus") to review the diff against
   the item's acceptance criteria and the safeguards below. Verdict:
   APPROVE / REVISE / REJECT.
   - REVISE → send back to a Sonnet coder once, then re-review.
   - REJECT → `git checkout -- .` to discard, note why, move on.
   - APPROVE → commit (focused message, `Co-Authored-By: Codex Opus 4.8
     <noreply@anthropic.com>` trailer). No push.

6. On APPROVE, close the item per the backlog's rules: flip its checkbox to `[x]`,
   add a one-line `Result:` (commit SHA + what was verified + VERIFIED/SUPPORTED/
   CLAIMED tag), and update `CURRENT_STATE.md` (keep it under 100 lines; overwrite,
   don't append histories). Commit these doc updates.

7. Report a one-line iteration summary: item id | verdict | tests | commit sha.

## Non-negotiable safeguards (enforce on every subagent)

- NEVER read any `*ANSWER_KEY*` file or a blind target's `app.py`.
- `harness/config.yaml` may only move TOWARD safer defaults (e.g. P0-4 reverting
  `allowed_hosts` to `[]`). NEVER flip a default to a less-safe value: do not
  enable `oracle.enabled`, `validators.active_enabled`, `allow_mutating_replay`,
  `autonomous_discovery.enabled`, engagement toggles, or `coordinator.cloud_*`.
  Live scope/toggles belong only in the git-ignored `config.local.yaml`.
- Tests must pass before any commit; every new pipeline behavior needs a
  caller-level test AND a negative control. A skipped test is not proof.
- Preserve `test_pipeline_gate.py` and its defect-injection controls; never delete
  regression coverage to tidy the tree.
- Work on the current branch only. Never `git push`. One focused item per
  iteration. Preserve unrelated in-progress edits.
