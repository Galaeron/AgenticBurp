# P08: proof by delay

Rules: [CONTRACT.md](../full-borrow-20261225/CONTRACT.md). For authorised tests of targets in scope only.

## Problem
Some injection flaws change neither the page nor its status, and the target cannot call us back. The only sign is the
time an answer takes. Time is also the easiest sign to misread, so this batch is mostly about not being fooled.

## Build
1. **One timing judge**, `harness/timing_proof.py`: pure, no I/O. It gets rounds of (requested delay, measured time, status,
   size) and answers `proven`, `not_shown` or `undecided`, with its reason in plain words.
2. **It proves only when** the measured time follows the requested delay:
   - at least two different delays plus a zero-delay twin of the same shape and length, in an order drawn per case, in
     alternating rounds, at least four of each;
   - each delay adds about what was asked: the slope between requested and added time has an interval that lies near 1 and
     excludes both 0 and a constant added time;
   - the page's own spread, measured before, between and after, is far smaller than the smallest delay. A page that is
     slower or more spread than a limit is `undecided` before any delay is sent;
   - no round contradicts it: one fast answer to a long delay, or one slow answer to a zero delay, ends it.
   State the false-positive rate for a target without the flaw by simulation over realistic latencies (normal, heavy tail, drift,
   bursts, two speeds, rate limiting, a cache, a queue that builds up): at most 1 in 1,000 for a whole case.
3. **Three users of the judge**, each inside the check that already owns the class (SQL injection, NoSQL, command injection),
   after its existing ways of proving found nothing, each with fixed built-in statements that only wait and compute
   nothing else. No statement from a model. No stacked statement and no write.
4. Send time and receive time are taken at the socket, not around the pacing queue. The global throttle, the budget and
   the run's cancel hold for every request; a cancel ends a waiting one.

## Limits
- Switch `validators.timing_proof: {enabled: false, max_delay_seconds: 4, max_requests_per_input: 24, max_inputs: 20}`; the delay is never above
  10 seconds. One request in flight per host while a case runs, never in parallel with a race check.
- GET, and reads through a POST the classifier calls harmless. A write only with `allow_mutating_replay` and the check's write ceiling.
- The harm to the target is part of the design: a delay holds one of its workers or database connections. Stop on the
  first 5xx, 429 or connection failure, and end the case, not only the round.
- `undecided` is reported as not tested, never as clean.

## Tests
- fixtures on 127.0.0.1: an endpoint that waits as asked, for each class; found, and only its own class confirms;
- safe pages, added to the clean twin: slow, jittery, slower with every request, slower for longer input, a fixed delay for
  any quote sign, a filter that answers slowly, a second request served from a cache, 429 after ten requests: none confirms;
- a statement echoed in the page does not count; a target that caps its answer time is `undecided`;
- cancel during a delay; budget spent in the middle; off: the same requests as before.
Tests of the judge use made-up times, not real waiting. No test waits longer than two seconds.
