# Iterative fit: fenced request text + context-window fit (handoff, 2026-11-29)

Brief: `.test-work/iterative-fit-20261129/BATCH.md`. Branch `followup-iterative-fit`, base `6eb849b`.
Offline only (no Ollama, Juice Shop or Docker). No claim is made about live runs or model behaviour. Nothing pushed.

## What changed
- `harness/iterative_budget.py` (new, about 250 lines). It holds the history rendering moved out of
  `iterative_agent.py` (`StepEntry`, `summary_table`, `render_history`, `prior_attempts_block`), now driven by
  a `Shape`, plus the fit (`Shape`, `SHRINK_ORDER`, `fit`, `FitTally`, `STOP_REASON = "context_window"`, `FIT_NOTE`).
- `harness/iterative_agent.py` is 1,151 lines (was 1,171). `_StepEntry` is re-exported from iterative_budget.
  `_render_history(history, window)` is kept as a thin wrapper for the existing tests, and `_base_shape` reads
  `_DETAILED_STEPS`, `_SUMMARY_MAX_ROWS` and `_PRIOR_ATTEMPTS_WINDOW` at call time, so tests that patch them still
  apply. `AttemptRecord.line()` is now only the harness part. The new `request_text()` is the fenced part. There is
  a new constructor kwarg `prompt_budget=None`. `IterativeResult.prompt_fit` (also in `to_dict()`) and
  `diagnostics["prompts_shrunk"]` are new.
- `harness/orchestrator_confirm.py` `run_active_probe` passes `prompt_budget=prompt_budget.for_run(self.config)`.
  This is the same `DiscoveredBudget` that `AgentManager` gives the passive agents.
- `harness/iterative_fence.py`: the `FENCE_RULE` wording now says fenced text is "data from the target or request
  text (the captured request and the payloads tried)". The docstring is updated to match.
- `harness/config.yaml`: comment only (the iterative agent is fitted to the same window). No value changed.
  `harness/retry_rounds.py`: comment only (`context_window` is a final stop and is not retried).

### 1. Request text is fenced (one block per section)
The harness wording stays outside the fence: step numbers, `request -> HTTP <status>, <n> bytes`, signal marks,
attempt ids, policy-refusal framing, counters and the table's action/outcome/steps columns. The request text goes
inside it:
- Window steps: `[step N] request -> HTTP 200, ... [attempt ...]`. The request texts of the window's
  non-detailed steps go in ONE block after the window (`Requests those steps sent (fenced):`, `[step N] GET <url> body=...`).
  A detailed step puts `request: GET <url> ...` inside the block that already fences its response, so it adds no markers.
- Earlier-steps table: rows `rN | action | outcome | xK (step a-b)` outside. Then one block with
  `rN | <knob> | <last value>`.
- PRIOR ATTEMPTS: `- step N: <kind> | <outcome or HARNESS POLICY REFUSAL ...>` outside. Then one block with
  `step N: <location>:<param>=<value> | <METHOD> <normalised target incl. hdr[...]>`.
- `fence.render` still defangs every fence-shaped token in the whole prompt.
- Not fenced, but still neutralised: the duplicate/rejection reasons (`DUPLICATE of step N (...)`,
  `action rejected: ...`) and a refused send's raw reason. These are harness text, but they can embed short
  excerpts of model text (a param name, a bad action kind) or the host. Fencing them would put the policy framing
  inside the fence.

### 2. Context-window fit
- Window and estimate: before each step, `prompt_budget.resolve(self.prompt_budget, self.ollama, self.model)`
  decides the window. That is the server's reported window, else `ollama.num_ctx`/`model_context_tokens`, else
  `unknown_context_tokens`, capped by the model maximum. `prompt_budget._sent_tokens(system, user)` gives the
  estimate (after `sanitize_for_inference`, nonce at worst case). The prompt budget is
  `context - answer_tokens - 32`, which is 3,040 at 4,096.
- Shrink order (`SHRINK_ORDER`). Each step only caps fields, never raises one (a configured window of 3 stays 3).
  The steps apply cumulatively. A step that changes nothing is skipped. The loop stops at the first shape that fits:
  1. `detailed_steps`: detailed responses 2 -> 1
  2. `history_window`: window -> 4, table rows -> 6
  3. `prior_attempts`: PRIOR ATTEMPTS lines -> 10
  4. `history_window`: window -> 2, table rows -> 3
  5. `prior_attempts`: -> 5
  6. `excerpts`: each response view 600 chars, each request text 300, the baseline excerpt 200
  7. `excerpts`: view 240, request 120, baseline 80
  8. `minimum`: window 1, table rows 1, PRIOR ATTEMPTS 3
- Never cut: the system prompt (the same text for every step), the hypothesis, the fence markers (cuts happen
  before `wrap`, and every block stays balanced), and the policy-refusal framing of a shown line. The shrink drops
  or folds whole lines, the same mechanism as TOK-3's window. It never truncates a framed line. A shrunk prompt
  carries a harness note (`[Context fit: ...]`).
- If even the minimum does not fit: `stop_reason = "context_window"`. The prompt is NOT sent (the model is not
  called) and a warning is logged. The handoff note gives the estimate, the budget, the window and its source,
  plus the advice to set `ollama.num_ctx`.
- Recorded: `result.prompt_fit` = `{context_tokens, source, budget_tokens, prompts, shrunk, shrink_steps{name: prompts
  that went through it}, max_shrink_depth, max_original_tokens, max_sent_tokens}` (None without a budget).
  `diagnostics["prompts_shrunk"]` = `shrunk`. It is not added to `worklist_investigator.DIAGNOSTIC_COUNTS`, so run
  totals do not sum it yet.
- An agent built without `prompt_budget` (tests, direct callers) sends unfitted, as before. This matches the
  passive agents' `prompt_budget = None`.

## Measured prompt sizes (offline, fake model; same probe as the fence batch: about 5 KB HTML responses with a reflection and an SQL error)
Script: `.test-work/iterative-fit-20261129/measure.py <steps> [window]` (run with `PYTHONPATH=<worktree>`).
Tokens are `estimate_tokens(system)+estimate_tokens(user)`. Outputs:
`/tmp/claude-0/-home-user-AgenticBurp/3e56d70f-f337-5a7f-89f6-4a858d414cff/scratchpad/followup-iterative-fit/measure_{before,after}.txt`.

| | before (6eb849b) | after, no budget | after, window 4,096 |
|---|---|---|---|
| system prompt | 3,145 chars / 1,067 tok | 3,181 chars / 1,075 tok | same |
| user prompt step 200 | 6,494 chars | 7,301 chars | 2,960 chars (max 3,321) |
| system+user, 20 steps final | 4,490 | 4,892 | 2,677 (max 3,008) |
| system+user, 200 steps final (max) | 4,907 (4,917) | 5,373 (5,383) | 2,708 (max 3,008 <= 3,040) |
| fence markers per prompt (max) | 6 | 12 | 10 |

- Fencing overhead: +466 estimated tokens at the 200-step max (+8 from the system-rule wording). It is constant in
  probe length: 6 more markers at 37 tokens each (222), plus the section labels and `rN`/`step N` keys. One block per
  line would have cost about 74 tokens per line (8 window + 12 rows + 25 attempts).
- Fit at 4,096 (200 steps): 198 of 200 prompts shrunk. `shrink_steps` = detailed_steps 198, history_window 195,
  prior_attempts 195, excerpts 195. Max depth 6 (the first excerpts step). Windows of 8,192 and 16,384: 0 shrunk.
- Minimum prompt on this probe: about 2,165 estimated tokens. Window 3,300 still fits every step (197 reach `minimum`).
  Window 3,200 stops at step 19 with `context_window` ("even the smallest prompt (2146 estimated tokens) does not fit
  the 2144-token prompt budget").

## Tests
New `harness/test_iterative_fit.py` (16 tests). Caller-level through `IterativeAgent.run`, with a recording fake
model, the real TargetTransport and the network patched at `httpx.AsyncClient.request`:
- Request text is inside the fence and harness wording outside: table knob/value, the window's request block, the
  detailed `request:` line, the PRIOR ATTEMPTS request lines; 6 blocks. Negative control: with a pass-through fence the
  payload is bare.
- A fence-shaped token in the request text (header value, query value) is defanged inside the fence. Negative control:
  without the fence it reaches the model verbatim.
- Policy-refusal framing stays outside the fence.
- 4,096 fallback (`for_run({})`, no window reported), 40-step probe: every prompt `_sent_tokens <= 3040`. The shrink
  order is observable: the `shrink_steps` keys are a prefix of `SHRINK_ORDER`, and their counts do not increase. The
  system prompt is identical across steps, markers are balanced, and the full duplicate framing survives in a shrunk prompt.
- Server-reported 4,096 beats `num_ctx` 65,536 (`discovered:props`).
- Negative control: without a budget the same probe overruns 3,040.
- Large window (`num_ctx` 65,536): nothing shrinks, and the prompts are byte-identical to the unfitted run (marker
  normalised). `to_dict()` is the same apart from `prompt_fit`.
- A budget one token under the full prompt takes only `detailed_steps` (one detailed block). Control: unfitted has two.
- Minimum does not fit (`unknown_context_tokens: 1500`): `context_window`, model never called, nothing sent, warning
  logged. Negative control: 4,096 on the same probe ends `gave_up`.
- Helper-level: `fit` tries the shapes in exactly `SHRINK_ORDER`, monotone, a configured window is never raised, and a
  prompt that fits is built once.
- Wiring: `run_active_probe` passes `prompt_budget.for_run(config)`. Control: a directly built agent has no budget.
- Defect injection, checked once by hand: `fit` that never shrinks fails 5 of the 16, and request blocks left unwrapped fail 2.

Updated existing tests. They asserted prompt text this batch intentionally changed; no assertion was dropped and each
now checks the harness and fenced parts separately:
- `test_iterative_agent.py`: the PRIOR ATTEMPTS lines in the duplicate pattern test, the header test and the
  capped/excerpted test now check the harness line plus the new `_attempt_requests` fenced lines. The step-line
  regex in `test_older_responses_shrink_to_one_line` is now `[step N] request -> HTTP 500` plus the fenced request line.
- `test_iterative_history_window.py`: summary rows are now `rN | mutate | HTTP 200 | x4 (step 3-12)` and `rN | query:q | "v12"`.
- `test_iterative_fence.py`:
  - real-nonce test: 3 fenced regions (was 2).
  - model-placed marker: now inside the fence, 6 markers (was 4), defanged, nothing outside.
  - ordinary response: the block is `request: ...` plus the view.
  - size test: the marker limit includes 3 sections (12), the token bound is 560 (was 400; 12×37 user + the system
    rule), and a new user-only bound is 12×37. Its control was raised to match.
- `test_iterative_probe_run_context.py`: the recording agent accepts and records `prompt_budget`.

## Verification (`/home/user/.venv-agb` Python 3.13, `PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers`, worktree root)
- `python -m harness.suite smoke`: exit 0, 241 tests OK.
- `python -m unittest harness.test_orchestrator_precondition`: exit 0, 74 OK.
- One `python -m unittest harness.<module>` process per module for the 79 modules from
  `grep -rl "iterative_agent\|IterativeAgent\|run_active_probe\|iterative_fence\|prompt_budget" harness/test_*.py`
  (this includes the new `test_iterative_fit`), plus `test_orchestrator_split_guard` and `test_retry_rounds`: 81 modules,
  all exit 0, 1,397 tests, 0 skipped. Among them: test_iterative_fit 16, test_iterative_agent 43, test_iterative_fence 13,
  test_iterative_history_window 5, test_policy_refusal_framing 15, test_prompt_budget 18, test_pipeline_gate 10,
  test_orchestrator_split_guard 16, test_retry_rounds 32.
- Run script and summary: `/tmp/claude-0/-home-user-AgenticBurp/3e56d70f-f337-5a7f-89f6-4a858d414cff/scratchpad/followup-iterative-fit/{run_mods.sh,summary.txt}`.

## Unverified / open
- No model was run. It is unmeasured whether a real model reads the split layout (harness line plus a fenced request
  block keyed by step or row) as well as the old inline lines.
- Per-step `resolve` relies on OllamaClient's cached discovery. It was not exercised against a live server here.
- `prompts_shrunk` is not summed at run level (`DIAGNOSTIC_COUNTS`). Add it there if the owner wants run totals.
- Owner: is +466 tokens of fence overhead acceptable? One block per prompt for all request text would save about 150
  tokens (4 markers), at the cost of separating the table's and window's request text from their rows.
- Owner: should duplicate/rejection reasons that quote model text be split and fenced too? (See "Not fenced" above.)
- `python -m harness.suite full`, Java, testing/ and evaluation_integrity/ were not run. CHANGELOG was not edited.
