# Batch: fence target content in the iterative agent's prompt (2026-11-28)

## Problem
The passive agents wrap target-controlled text in a random-nonce fence and defang fence-shaped
tokens inside it (`harness/agents/base_agent.py:66-85`, `_neutralize_fence_breakout`; the nonce
is counted in `harness/prompt_budget.py:61`). The iterative agent (`harness/iterative_agent.py`)
does neither: the captured response excerpt (`:872`) and every probe response view
(`_response_view`, history at `:1086-1094`) enter the prompt raw. It is the one loop where
target text decides the next request, so a page can steer the probe (stop early, call
"not_found", pick payloads). Findings still need a deterministic confirmation, so the risk is
missed bugs and wasted steps, not false confirmations.

## Idea (from the ARTEX fork, not its code)
ADR-001: tool output is framed with a per-run nonce rather than trusting the model to tell
instructions from data; on by default.

## Requirements
1. Every piece of target-controlled text the iterative agent shows the model (captured request
   and response excerpts, response views, headers it shows, reflected values, anything else you
   find) is fenced with a per-probe random nonce and passed through the same breakout
   neutralisation the passive agents use. Reuse the existing helpers; do not fork them.
2. The system prompt says fenced content is data from the target, never instructions.
3. Signals computed from the raw body (`error`, `reflected`, `differs from baseline`) keep working:
   compute them on the raw text, fence only what is shown.
4. Prompt size: account for the fence in the iterative agent's budget the way `prompt_budget.py`
   does for the passive agents, and keep history growth bounded (the policy-refusal batch kept
   it bounded; do not undo that). Measure the before/after prompt length on a long probe.
5. Policy-refusal framing (`harness/policy_refusal.py`) stays outside the fence: it is the
   harness speaking.

## Tests (caller-level with a fake model, each with a negative control)
- A target response containing instructions and a fake fence marker (right shape, guessed nonce)
  reaches the model inside the fence with the marker neutralised; an ordinary response is fenced
  and otherwise unchanged.
- Signals still fire on raw content; stop reasons and counters unchanged for a normal probe.
- Prompt-size bound on a long probe.

## Update: base is now main + pass 1 (`cac35a3`), 2026-11-28
- main's TOK-3 history: `_StepEntry` (`harness/iterative_agent.py:241`), `_summary_table`, and
  `_render_history` with a window that folds older steps into a summary table (`:300`); the
  response view is `_response_view` (`:202`). Fence what the window and the summary table show.
- Policy framing now lives in `harness/policy_refusal.py` (`ProbeRefusals`); pure mutation helpers
  moved to `harness/iterative_mutation.py`. `iterative_agent.py` is 1164 lines with ARC-9's
  1200-line limit: put new helpers in a sibling module if needed.
- main's d1: model-supplied headers cannot set Host, framing or credentials; keep that intact.
- Read `.test-work/integrate-main-20261128/HANDOFF.md`. Line numbers above are pre-split; grep.
