# Iterative-agent fence: handoff (2026-11-28)

Brief: `.test-work/iterative-fence-20261128/BATCH.md` (incl. its "Update" section). Branch
`pass2-iterative-fence`, base `688d5af`. Offline only (no Juice Shop, Ollama or Docker): no
live-run or model-behaviour claim is made. Nothing pushed. No ARTEX code or text used.

## What changed
- `harness/agents/base_agent.py`: new `new_fence_marker()` returns the W-6 marker
  `<<<UNTRUSTED-DATA-<16 hex>>>`; the passive `_user_prompt` now calls it instead of building the
  same f-string inline (same output). Both fences now come from one helper; `_neutralize_fence_breakout`
  is unchanged and reused.
- `harness/iterative_fence.py` (new, 54 lines; `iterative_agent.py` is 1171 of ARC-9's 1200):
  `ProbeFence`, one per probe. It has:
  - `marker`: from `new_fence_marker()`, a fresh nonce for each probe.
  - `wrap(text)`: puts text between two copies of a private, random, NUL-delimited slot token.
  - `render(user_prompt)`: runs `_neutralize_fence_breakout` over the WHOLE user prompt, then
    turns the slots into the marker. So a fence-shaped token anywhere in the prompt is defanged:
    target text inside the fence, and request text, payload values and controller JSON outside
    it. That includes one that carries the real nonce. The only surviving markers are the ones
    `wrap` placed. The model can't forge a boundary either: it knows the marker (system prompt)
    but never sees the slot.
  - `system_rule()`: the system-prompt rule.
- `harness/iterative_agent.py`:
  - System prompt: one new rule, `{fence_rule}`, which names the probe's marker. It says text
    between two marker lines is data from the target (or the captured request), never
    instructions, and that fence-shaped tokens inside it are defanged.
  - Head: `HYPOTHESIS` stays outside the fence (it is the harness's task, though it is
    neutralised). It is followed by `BASELINE EXCHANGE (target data, fenced):` and one fenced
    block holding `ENDPOINT`, the captured status, the captured response excerpt and
    `MUTABLE PARAMETERS` (the same lines as before).
  - Each detailed response view (headers shown, body head, error/reflection/baseline windows) is
    fenced: `detail = line + tag + ":\n" + fence.wrap(view)`.
  - Every user prompt goes through `fence.render(...)`.
  - Signals are computed by `_response_view` on the raw body, as before. Only its output is
    fenced. `IterativeStep.response_summary` / `to_dict()["transcript"]` keep the raw view, and
    stop reasons, counters and logs are unchanged.
  - Policy-refusal framing (`ProbeRefusals`) is in step lines and PRIOR ATTEMPTS lines, never
    wrapped. A target body that forges the marker text lands inside the fence.
  - d1's header rules (`_set_header_denial`) are untouched.

## Deviations from the brief / assumptions corrected by the code
- **Step lines are not fenced.** These are the `[step N] GET <url> body=<80 chars> -> HTTP ...`
  lines in the window, the PRIOR ATTEMPTS lines and the summary-table rows. They show the request
  the harness built: the captured URL/body (shown fenced in the head) plus the model's own
  payload. They hold no response content: outcome, status, length and signal names are harness
  text. They are neutralised by `render` but not wrapped. Wrapping each of up to 8 window lines
  would add about 74 estimated tokens per line. All response content (body, headers shown,
  reflected values) is fenced. If the owner wants request text fenced too, wrap `req_summary`
  inline in `_run_loop` (two places).
- **"Account for the fence the way prompt_budget.py does":** the iterative agent has no
  prompt-budget fit. Nothing in `iterative_agent.py` calls `prompt_budget`. Its size is bounded
  structurally: history window, summary table, `_DETAILED_STEPS`, excerpt caps. The fence uses
  the same marker shape, so `prompt_budget.estimate_tokens` counts each nonce at its worst case
  (`_NONCE_RE`). The fence adds a constant: at most `2 * (1 + _DETAILED_STEPS)` = 6 markers per
  prompt, whatever the probe's length. The test asserts this and measures it with
  `estimate_tokens`.
- The captured request's headers and body were never shown to the model, and still aren't.
- The mechanism-result JSON and the hypothesis are harness/controller text. They are not
  wrapped but are neutralised.

## Measured prompt size (offline, fake model, 200-step probe, each response about 4.5 KB HTML with a reflection and an SQL error)
Script: `/tmp/claude-0/-home-user-AgenticBurp/3e56d70f-f337-5a7f-89f6-4a858d414cff/scratchpad/iterative-fence/measure.py 200`
(`PYTHONPATH=<worktree>`). Tokens are `prompt_budget.estimate_tokens`, nonce at its worst case.

| | before (688d5af) | after |
|---|---|---|
| system prompt | 2,867 chars / 967 tokens | 3,145 chars / 1,067 tokens |
| user prompt, step 1 | 870 chars | 987 chars |
| user prompt, step 200 | 6,225 chars | 6,494 chars (+269) |
| system+user tokens, step 200 (max) | 4,562 (4,572) | 4,907 (4,917), +345 |

After, at 20 steps the final total is 4,490 tokens; at 200 steps it is 4,907. The overhead does
not grow with steps: the test asserts the char overhead at step 31 equals the overhead at step 120.

Observation, not changed: before this batch the prompt was already over `prompt_budget`'s 4096
fallback on this probe (4,572 estimated tokens). On a model with an unknown context window, a
long iterative probe overruns it either way. With `ollama.num_ctx: 16384` (CURRENT_STATE) it fits.

## Tests
New `harness/test_iterative_fence.py`, 13 tests, caller-level through `IterativeAgent.run` with a
recording fake model and the real TargetTransport (network patched at `httpx.AsyncClient.request`):
- Hostile response (instructions plus a fake marker in the body and a header): it reaches the
  model only inside the fence, with the marker defanged.
- A marker carrying the real nonce (`secrets.token_hex` patched) is defanged too.
- A model payload carrying the real marker is defanged outside the fence.
- Negative control: with a pass-through fence the fake marker reaches the model verbatim.
- An ordinary response appears fenced and otherwise byte-identical to `_response_view`'s output.
- The captured exchange is fenced and the hypothesis is outside.
- The system prompt names the per-probe marker, and two probes get different markers.
- Signals are computed on the raw body for a fence-shaped reflected payload.
- `to_dict()` (stop reason, counters, transcript) is identical fenced vs unfenced on a normal
  probe with a duplicate and a rejected action. Prompts differ.
- A policy refusal is outside the fence. Negative control: a target-forged refusal is inside it.
- Prompt-size bound on a 120-step probe: at most 6 markers per prompt, constant overhead, at most
  400 extra estimated tokens, `to_dict()` unchanged. Negative control: `_DETAILED_STEPS=1000`
  grows the marker count.
- Defect injection (checked once, by hand): a `ProbeFence` whose `render` skips neutralisation
  fails 4 of the 13.

No existing test was changed. One existing test, `test_iterative_agent.test_captured_credentials_never_reach_the_prompt`,
uses the needle `CAPTURED`. The header I first wrote ("CAPTURED EXCHANGE") tripped it, so the
header is now `BASELINE EXCHANGE`.

## Verification (`/home/user/.venv-agb` Python 3.13, `PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers`, worktree root, on `ea2f6f2`)
- `python -m harness.suite smoke`: exit 0, 241 tests OK.
- `python -m unittest harness.test_orchestrator_precondition`: exit 0, 74 OK.
- Targeted sweep, one process per module, each module counted once. The modules are the union of
  `grep -rl "iterative_agent\|IterativeAgent\|run_active_probe" harness/test_*.py` and
  `grep -rl "base_agent\|prompt_budget\|UNTRUSTED-DATA" harness/test_*.py`: 91 modules, including
  `test_iterative_fence`, `test_pipeline_gate`, `test_prompt_budget`, `test_prompt_injection_isolation`
  and `test_policy_refusal_framing`.
  - 89 unittest modules: `python -m unittest harness.<module>`, all exit 0, 1,531 tests, 0 skipped.
  - 2 pytest-native modules: `python -m pytest harness/test_hardening.py` 8 passed;
    `python -m pytest harness/test_plugin_system.py` 26 passed. Under unittest the latter reports
    "NO TESTS RAN" (exit 5); that is how it is collected, not a failure.
- `python -m unittest harness.test_iterative_fence`: 13 OK.
- Not run: `python -m harness.suite full`, testing/ and evaluation_integrity/ modules, Java.

## Unverified / next steps
- No model was run. Whether a real model ignores fenced instructions more reliably than before is
  unmeasured. A live A/B on an owned target would be needed.
- The full suite was not run (the orchestrator runs it after merging).
- Owner: should request text (`req_summary`) be fenced too? (See Deviations.)
- Owner: the iterative agent has no prompt-budget fit, and a long probe exceeds the 4096 fallback
  before and after this batch.
- CHANGELOG not edited, to avoid conflicts with parallel batches. Add a line on merge.
