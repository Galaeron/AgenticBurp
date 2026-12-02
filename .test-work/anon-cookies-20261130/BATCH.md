# Batch: anonymous client keeps cookies (anon-cookies-20261130)

Worktree `.claude/worktrees/fu-anon-cookies`, branch `fu-anon-cookies`, base `2d94180`.
Owner-approved to investigate and fix, 2026-11-30.

## Problem
The SAML batch found that the run's anonymous HTTP client keeps cookies from earlier
responses, so a later "anonymous" send can carry a session set by an earlier response
(`.test-work/saml-20261129/HANDOFF.md`, deviation 3; it worked around it with a unique
`agb_isolated` cookie per post). If true generally, anonymous controls of other legs
(cross_identity's anonymous replay, missing-auth probes, BOLA/BFLA anonymous checks,
idor_read, owned_login, etc.) may be authenticated by accident, which hides real
findings (false negatives) or confuses controls.

## Task
1. Read `AGENTS.md`, `CURRENT_STATE.md`, `.test-work/integrate-main-20261128/HANDOFF.md`,
   then `harness/run_context.py` / `run_context_sessions.py` (sessions, the anonymous
   session, cookie jars, `ManagedSession.client`) and find exactly how an anonymous send
   gets its client and whether its cookie jar persists Set-Cookie across sends. Reproduce
   it with a 127.0.0.1 fixture first (a test that fails on the current code): a response
   that sets a session cookie, then an anonymous send to an authenticated-only route that
   should be denied.
2. Fix it at the source so an anonymous principal never carries cookies a response set,
   unless a caller explicitly asks for a cookie-carrying anonymous flow (find whether any
   leg legitimately needs that, e.g. a login sequence or CSRF token fetch; keep those
   working with an explicit, named opt-in). Decide the right granularity (per send, per
   leg run) from the code; explain it in HANDOFF.
3. Check every leg that sends anonymously and say which ones were affected (grep for the
   anonymous session/principal use). Remove the SAML leg's `agb_isolated` workaround if
   the fix makes it unnecessary, keeping its tests green.
4. Tests (caller-level, each with a negative control): the reproduction now passes; an
   authenticated identity still keeps its own cookies; any legit opt-in flow still works;
   the SAML leg's tests pass without the workaround.

## Environment and rules
- Python `/home/user/.venv-agb/bin/python`; `export PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers`.
  Offline 127.0.0.1 fixtures only.
- Tests: `python -m harness.suite smoke`, `python -m unittest harness.test_orchestrator_precondition`,
  every test module that imports the files changed (one unittest process per module; a central
  transport change, so sweep widely), the new tests. Do NOT run `harness.suite full`.
- ARC-9: `run_context.py` is at its 1,200-line limit; new code goes in a sibling module.
  Keep `test_orchestrator_split_guard` passing.
- Never read `*ANSWER_KEY*` files or a blind target's app.py; config.yaml defaults safe; never
  commit config.local.yaml; never `git add -A`/`.`; don't edit CURRENT_STATE.md, NOTES.md or
  CHANGELOG.md; don't push; don't switch branches; don't delete regression tests.
- Save this task as `.test-work/anon-cookies-20261130/BATCH.md` and write `HANDOFF.md` beside it.
