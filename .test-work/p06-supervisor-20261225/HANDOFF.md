# P06: a second prompt reviews an unsafe agent that is stuck

Base `632ddd8` of `claude/tender-darwin-8xspa9`. Branch `claude/p06-supervisor`.

## What changed
- `harness/unsafe_agent/supervisor.py` (new): the rule (`stuck`), what a step counts as (`measure`), the account, the
  answer (`parse_answer`), the run's `Supervisor` and one `Watch` for each agent loop.
- `loop.py` asks the watch between two turns; `fences.py` has the advice fence; `gates.py` counts a review's turn and
  tokens apart; `run.py` builds, saves and restores it; `approvals.ledger_sink` writes a review as an OBSERVATION.
- Settings `unsafe_agent.supervisor.{enabled: false, model: "", max_reviews: 3, min_turns_between: 8}`.
- Run view and result: `supervisor`; web page, Burp tab, `docs/API.md`, `docs/USER_MANUAL.md`.

## The rule
A review is due after 6 steps without anything new, the same step or refusal 3 times, or 3 such steps once 60% of the
turns are gone and endpoints wait that nobody tested. A new answer, endpoint, lead or coded-check result starts it again.
Reading something for the first time neither counts nor resets. Notes, to-dos and coverage rows count half. Too few
turns left (5, by turns, tokens, time or the agent's own cap; the wrap-up reserve excluded): no review.

## Requests and writes
None. The feature sends nothing to the target. Each review is one model call: one turn plus its tokens.

## Choices to check
- `max_reviews` counts for the run, all agents together; `min_turns_between` for each agent.
- Advice stays in the agent's prompt until something new came, or `min_turns_between` turns passed. `keep` shows nothing.
- An endpoint counts as tested when an agent sent its own request to it or a coded check ran. An agent's coverage row does
  not count: it is the agent's word.
- More than three suggestions: the first three are used. A named model that may not be used refuses the run.
- The settings live in `config_model.py` like the other `unsafe_agent.*` keys, not in `config.yaml`.
- The run view has no schema in `api/openapi.json`, so that file did not change; no route was added.
- Advice waiting when a run pauses is not restored; the reviews and their count are.

## Changelog lines
- Unsafe agent: with `unsafe_agent.supervisor.enabled` (off by default) a second prompt reviews an agent that the harness
  measures as stuck and suggests another approach. Advice changes no target, phase, rule, approval or budget and proves
  nothing. Reviews are in the run's ledger, on the web page and in the Burp tab.

## Checks
- `python -m unittest harness.test_unsafe_agent_supervisor harness.test_server_routes_unsafe_agent`: 60 tests, OK.
- `python -m harness.suite smoke`: exit 0, 302 tests. `harness.test_orchestrator_precondition`: 74 tests, OK.
- ruff, mypy, import rules, error policy, settings stub: clean. Java: 299 tests, 0 failed, on Java 21 in a copy without
  the shadow plugin.
- Off: one scripted run in mode auto gives the same prompts and target requests, by hash, on the base and here (nonces,
  clock and the fixture's Date header fixed).
- 53 conditions broken one at a time: a test fails for each.
- `python -m harness.suite full`, run once, at `a2d7d76` (only this file changed since): **exit 1**. 672 modules, 10,447
  tests, 10 skipped, 2 modules failed; native, evaluation and the rest pass. `harness.test_model_key_env` fails the same
  way on the base. `harness.test_clean_twin_access` failed in the full run, with other checks running beside it, and
  passes alone here and on the base (once each); why it failed is not established. Details went to the verifier.

## Not tested
A real model (whether advice helps in practice is unproven), Windows, `gradle shadowJar`, the jar in Burp.
