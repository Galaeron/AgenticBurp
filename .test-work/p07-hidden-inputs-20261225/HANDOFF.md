# P07 handoff: inputs a page accepts but never shows

Branch `claude/p07-hidden-inputs`, from `6c4c493a` (the commit that holds the brief). All three parts are built.

## What is there
- `harness/hidden_inputs.py`: the step after discovery, everything it sends, and how a found input reaches the checks.
- `harness/hidden_params.py` (A), `learned_bodies.py` (B), `virtual_hosts.py` (C): the searches. They open no connection.
- `harness/answer_difference.py`: comparing answers, and the proof A and C share. `hidden_names.py`: 195 words, the run's
  own names, random names.
- Transport: `TypedRequest.host_name`, checked by `run_context_send.host_name_refusal` for every request. The run also
  remembers host names from redirects and certificates (`run_observations.py`, passive).
- `engagement.hidden_inputs` (off), forced off by passive-only; a default ceiling `hidden_bodies: 6`; the result under
  `crawl_loop.hidden_inputs`; docs: USER_MANUAL section 3, WRITE_CHECKS, ARCHITECTURE.
- Six pages in the clean twin (`clean_twin_noisy.py`).

## How often a page that changes at random passes
- One fact is fixed first. Then 12 requests with the name and 12 with random names go out in secret random order, and the
  fact must hold for all of the first and none of the second. A page that does not read the name passes at most once in
  2,704,156 tries, whatever its pattern (by chance, by turns, by the clock, after a count).
- Three failed proofs end an endpoint: at most about once in 900,000 endpoints that change at random.
- Measured on the final code: 12,791 searches of 195 names on eight such pages, 111 proofs begun, none passed.
- Not covered by that bound: a page whose text depends on the *name* without reading it. Four random names sent twice each
  and names with one letter changed catch shortened, reformatted and remembered names (none passed in 779 searches). A page
  that picks one of eight texts from a hash of the name still passed in 21 of 2,174 searches (1 in 100).
- Asking twice, as the brief says, passed more than once in 50 tries on a page that flips a coin; a test keeps that number.

## Requests and writes
| Case | Requests |
|---|---|
| off | as without the step (a test compares them) |
| A: endpoint without a hidden parameter / with one / with two | 14 / 74 / 128, a few more with names from the run |
| A: refuses unknown names / more than six names (one found) | 3 / 62 |
| A: limits | 150 per endpoint, 3,000 per run for all three parts |
| B: POST route | up to 6 writes; an accepted one stays, named in the change log |
| B: PUT or PATCH | 1 read, up to 5 writes, 1 read, then 1 write and 1 read when the object differs |
| C: per name, not a site / a site | 3 / 36 |

## Choices and deviations
- The proof asks 12 times, not twice (above).
- An answer 401, 403, 429, 503 and the like for one name is not a parameter: a filter that dislikes a word does that.
- B asks for PUT and PATCH only where the object can be read and every field written back. The object is read again
  whatever was answered, also after a stop, a cancel or a spent budget.
- B never fills email addresses, links or phone numbers (recipients), nor user names (credentials). A route the
  classifier reads as an act is not asked, judged as strictly as a guessed address.
- C sends a random name in the domain of a name in scope as a Host header, to the address in scope. The scope list does not
  hold that name; the brief needs it for the comparison. Nothing else out of scope is sent.
- C only reports a site: an engagement covers one origin. The operator starts the next one.
- One principal asks per endpoint, an anonymous one first. A parameter only another role can use is missed.
- Two names that work only together are not found (`Search.together` counts such groups; it is not reported).

## Checks
Linux, Python 3.14.6, the lock file, Playwright 1.63.0, clean worktrees:
- `python -m harness.suite full` on `e0077aff`: exit 1, 961 s; 676 modules, 10,545 tests, 10 skipped, 2 modules failed.
  `test_runtime_split_facade`: two new names not re-exported by `run_context`, fixed in `d86cd55d`.
  `test_unsafe_agent_admission` (`test_a_pause_holds_a_replay_between_its_sends`): a race in the test, which answers
  before it asks for the pause. Repeated under load it fails on the base `6c4c493a` too, 2 of 40; here 0 of 40. Not changed.
- The same on `d86cd55d`, the final code: exit 0, 936 s; 676 modules, 10,545 tests, 10 skipped, 0 failed; native 38 passed;
  evaluation 453 (18 skipped) and 60 passed.
- `python -m harness.suite smoke`: exit 0, 302 tests. `python -m unittest harness.test_orchestrator_precondition`: 74, OK.
- `ruff check .`, `mypy`, `tools/import_rules.py`, `python -m harness.config_settings_gen --check`: no findings.
- 74 deliberate breaks, one at a time. 13 survived the first round; a test was added for each, and all are caught now.

## Not tested
Windows; a live target; a real certificate over TLS (the reader is tested with a made certificate); HTTP/2 with another
host name; an engagement over the whole clean twin.

## Proposed changelog lines
- With `engagement.hidden_inputs` (off), a run looks for parameters no page shows, learns the JSON body of write routes
  from the server's error messages, and asks for other sites at the same address by name. What it finds is tested by the
  existing checks. A name counts only when it changes the answer 12 of 12 times and random names never do.
- Learning a body is a write: at most 6 per route, never a field about money, credentials, roles or recipients; PUT and
  PATCH are undone, an accepted POST is named in the change log.
- Test: six clean-twin pages that look as if they read a hidden input.

## Questions for the owner
1. An accepted POST is left in place. Delete it when the run knows the DELETE route? Recommended: later, with
   `write_integrity`'s restore routes, as its own small batch.
2. Follow a found virtual host in the same run? Recommended: no, one engagement per origin.
