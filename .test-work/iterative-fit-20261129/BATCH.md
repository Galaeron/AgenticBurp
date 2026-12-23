# Batch: iterative-fit (2026-11-29)

Brief as given by the orchestrator (saved verbatim apart from this heading).

## Where to work (required)
Worktree `/home/user/AgenticBurp/.claude/worktrees/followup-iterative-fit` (branch `followup-iterative-fit`, at `6eb849b`). Run EVERY command inside it (cd into it or absolute paths) and commit only there. Never edit, stage or commit in `/home/user/AgenticBurp` itself (the orchestrator's checkout; a full suite runs there). Confirm `git -C <worktree> log -1 --format=%h` prints `6eb849b` first.

## Read first (inside the worktree)
`AGENTS.md`, `CURRENT_STATE.md`, and the handoffs of the batches this builds on: `.test-work/iterative-fence-20261128/HANDOFF.md` (the probe fence: harness/iterative_fence.py, ProbeFence.wrap/render), `.test-work/policy-refusal-20261126/HANDOFF.md` and `.test-work/integrate-main-20261128/HANDOFF.md`.

## The owner approved two changes (2026-11-29)
1. **Fence the request text in the iterative agent's step lines.** Today the `[step N] <method> <url> body=...` lines, the PRIOR ATTEMPTS lines and the summary-table rows are only neutralised, not fenced (iterative-fence HANDOFF, "Deviations"). Fence the request-derived text in them too (the captured URL/body parts and the model's payload values), reusing ProbeFence; harness wording (step numbers, status, policy-refusal framing, counters) stays outside the fence. Keep the prompt bounded: measure the per-prompt overhead on a long probe (the fence batch's measuring approach) and keep it modest, e.g. one fenced block per section rather than one per line if that is cheaper; report before/after.
2. **Fit the iterative agent's prompt to the model's context window.** The iterative agent never calls `harness/prompt_budget.py`; a long probe reaches ~4.9k estimated tokens, above the 4,096 fallback main uses when the server reports no window (main's audit a3: prompts fit the window the server reports, else `prompt_budget.unknown_context_tokens`). Make every iterative prompt fit the window the passive agents use (same source of truth for the window and the token estimate; read how prompt_budget and ollama_client's context handling decide it). Shrink in a fixed, deterministic order (for example fewer detailed steps, then a smaller history window/summary, then shorter response excerpts) and never cut the fence markers, the system prompt rules or the policy-refusal framing. If even the minimum does not fit, stop the probe with an explicit stop reason rather than sending a prompt the server would truncate. Record in the result how often the fit shrank a prompt.

## Requirements
- Caller-level tests through `IterativeAgent.run` with a recording fake model, each with a negative control: step-line request text appears inside the fence and a fence-shaped token there is defanged; with a small window (e.g. 4,096) a long probe's every prompt estimates within it and the shrink order is observable; with a large window nothing shrinks (negative control); the minimum-does-not-fit case stops with the new reason.
- Keep `iterative_agent.py` under ARC-9's 1,200-line limit (it is ~1,171): put new code in a sibling module (e.g. extend iterative_fence.py or a new iterative_budget.py) and keep `harness/test_orchestrator_split_guard.py` passing.
- Tests: `python -m harness.suite smoke`, `python -m unittest harness.test_orchestrator_precondition`, every module from `grep -rl "iterative_agent\|IterativeAgent\|run_active_probe\|iterative_fence\|prompt_budget" harness/test_*.py` (one unittest process per module), your new tests. Python `/home/user/.venv-agb/bin/python`, `export PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers`. Do NOT run `harness.suite full`. Logs under `/tmp/claude-0/-home-user-AgenticBurp/3e56d70f-f337-5a7f-89f6-4a858d414cff/scratchpad/followup-iterative-fit/`; read summaries, grep failures.
- Rules: never read `*ANSWER_KEY*` files or a blind target's app.py; config.yaml defaults safe; never create/commit config.local.yaml; never `git add -A`/`.`; don't edit CURRENT_STATE.md or NOTES.md; don't push; don't switch branches. Don't delete regression tests; if one asserts prompt text you intentionally changed, update it and say so.
- Commits end exactly with:
Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_01NFkTvzueQrQtBk8de6at2n
- Save this brief as `.test-work/iterative-fit-20261129/BATCH.md` and write `.test-work/iterative-fit-20261129/HANDOFF.md` (what changed, measured prompt sizes before/after, the shrink order, tests with exact commands and counts, unverified items); commit both.

## Final report
Branch, commit SHAs, files changed, exact test commands with counts, measured sizes, deviations, unverified items, open questions. Be factual.
