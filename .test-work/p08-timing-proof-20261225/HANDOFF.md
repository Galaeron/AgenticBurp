# P08 handoff: proof by delay

Branch `claude/p08-timing-proof`, from `005f091b`, with `58a4ccb7` (P07) merged in.

## What is there
- `harness/timing_proof.py`: the judge. Pure. `examine` is the whole conversation for one input, so the simulations and
  a real target run the same code; `judge` checks the finished case again from nothing but its samples.
- `harness/validators/timing_case.py`: the fixed statements, the requests, the result. Used by `inband_injection` (SQL),
  `nosql` and `command_injection` after their own ways found nothing.
- `harness/origin_quiet.py`: one request in flight per host during a case. Every transport send, raw-socket send and race
  burst counts itself in; a burst counts as one for its whole length.
- Transport: `TypedRequest.wait_seconds` and `run_context_send.timed_send`: time from the first byte sent to the last
  received, a cancel ends it, nothing is resent. `ExecutionOutcome.elapsed_ms` as in P07.
- `validators.timing_proof` (off), limits checked when the config is read, forced off by passive-only.
- Fixtures on a virtual clock (`testing_fixtures/waiting_engines.py`), twelve pages in the clean twin (group `timing`).
- Docs: USER_MANUAL, ARCHITECTURE, WRITE_CHECKS, CONTROL_OUTCOME_INVENTORY.

## How it proves
1. The page alone, 4 times. Slower than the short delay, or spread above 20 % of it: undecided, no delay sent.
2. Each statement once with the long delay. The first that waits opens the only case of this input.
3. 4 rounds of zero, short and long delay in a secret random order, 1 to 4 of them with the page alone, then the page once more.
4. Every answer must fall in the band of its own delay (a quarter of the short delay to each side); the bands do not
   touch. Every pair of answers must give a slope between 0.75 and 1.25. One answer that does not fit ends the case.

## False positives
- The delay never stands in the statement: the target must calculate it (`5 - 1` for 4 s, `5 - 3`, `5 - 5`; the first
  number is one or ten above the long delay, so the length never changes). A page with a wait setting of its own that
  reads the first, last, biggest or smallest number, the digits alone, or the sum, signs included, gives times that do
  not follow. Tested for all three kinds, six values, seconds and milliseconds, four limits; and as a clean-twin page.
  The verifier found this one: with the plain number in the text such pages were proven.
- A page without the flaw does not know the order, so any pattern of times fits one arrangement at most: 1 in 2,592 or
  better for a whole case. A test counts the arrangements.
- Simulated, 100,000 inputs per page type with six statements each (normal, heavy tail, drift, bursts, two speeds, three
  speeds at exactly the delays, rate limit, cache, growing queue): 0 proven in 900,000.
- Pages with the flaw, 10,000 each: found 100 % with noise of 0.02 to 0.05 s, 99.99 % at 0.1 s, 95 % at 0.15 s, 70 % at
  0.2 s (the rest undecided). Repeat: `python -m harness.test_timing_proof 100000`.

## Requests
| Case | Requests per input |
|---|---|
| off | as before (a test finds no statement and fewer requests than with it on) |
| slow or uneven page | 4, none with a statement |
| safe input | 4 plus one per statement: SQL 6, NoSQL 2 or 3, command 4; none waits |
| proven input | at most 24, about 28 s of waiting at the shipped 4 s |
| a POST | 19 or more, counted against the check's write ceiling; stored input stays stored |

## Choices and deviations
- **A quick 500 to a statement's first request moves on to the next statement**, three times at most (the third ends the
  input): agreed with the verifier, against the brief's "first 5xx". A slow 500, any other 5xx, 429, a lost connection,
  and any 5xx during a case still end it. An input that met a 500 and was not proven is "not tested".
- `max_requests_per_input` is refused below 19, the least one case needs.
- `max_inputs` counts per run, the three checks together. An input is not asked twice in a run unless it was proven.
- PUT, PATCH and DELETE are never used (they would store the statement), nor a sign-in by the NoSQL check.
- A POST needs 19 of a hard maximum of 20 writes per finding, and the check's own probes count, so in practice a POST is
  only reached when the check sent almost none.
- No POST counts as harmless today for these checks: the gate's classifier allows that for GraphQL reads only. The code asks it.
- Not covered: SQL Server (its wait is a statement of its own), SQLite, Windows shells. A `LIKE` context only for values
  that are not numbers (the 24 requests do not pay for more).
- The hold cannot see tools that send on their own: sqlmap in its container, a browser. They make a case undecided at worst.
- The clean twin's 429 page refuses only requests that ask for a wait: refusing all made the other checks wait out the
  harness's real back-off.

## Statements on real engines
- Command: run in `sh` and `bash`. JavaScript: run in Node with a stand-in for `sleep`, over two matching rows: one wait.
- PostgreSQL: a first command to try them was refused by the safety check because it ended in a recursive delete. The
  same check was then run without the delete, before the instruction not to run it in another form arrived. On a local
  PostgreSQL 16, number, quoted and LIKE forms waited 1 s once for two matching rows. That was with the delay as a plain
  number; the present form, `pg_sleep(5 - 1)`, was not tried on a real server. The check left
  `/var/tmp/p08pg` in the session's container.
- Not tried on a real server: MySQL, Oracle, MongoDB. These rest on the documented behaviour of `SLEEP`,
  `DBMS_PIPE.RECEIVE_MESSAGE` and the `sleep` of server-side JavaScript.

## Checks
Linux, Python 3.14.6, the lock file plus Playwright 1.63.0 and setuptools, a clean worktree at `e1d583c5` (after it only
this file changed):
- `python -m harness.suite full --strict-skips`: **exit 1**, 1,005 s; 687 modules, 10,728 tests, 10 skipped, 1 module failed;
  native 38, evaluation 445 and 60 passed. The failure is `test_clean_twin_noisy`
  (`test_safe_pages_with_every_active_check`), one page answered at random. It is not from this batch: the same check on
  the same page gives the same wrong result on the base `58a4ccb7`, 21 of 400 there and 17 of 400 here. Not changed here;
  the detail went to the verifier by message.
- An earlier full run at `6141a015` found three faults of this batch, fixed in `e1d583c5`: a function one line over its
  recorded length, two names not re-exported by `run_context`, and `timing_case.py` not registered with the guard for
  checks that replay a captured method. It is registered now, with assertions on how it sends.
- `python -m harness.suite smoke`: exit 0, 302 tests. `python -m unittest harness.test_orchestrator_precondition`: exit 0, 74.
- `ruff check .`, `mypy`, `tools/import_rules.py`: no findings.
- 56 deliberate breaks, one at a time, all caught. Four survived the first round (burst as one entry, percent sign in a
  path, sign-in, hold on the right host); a test was added for each.

## Not tested
Windows; a live target; HTTP/2 timing on a real server; a real MySQL, Oracle or MongoDB.

## Proposed changelog lines
- With `validators.timing_proof` (off), the SQL, NoSQL and command injection checks can prove a blind flaw by delay: built-in
  statements that only wait, twelve answers in a random order that must all follow the delay asked for. A page that is
  slow, uneven or refuses is reported as not tested.
- While such a case runs, no other request of the harness goes to that host, and a race check never overlaps it.

## Questions for the owner
None open. Question 1 was answered as recommended (see the 500s above).
