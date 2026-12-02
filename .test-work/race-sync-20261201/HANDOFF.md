# HANDOFF: synchronised race bursts in TargetTransport (R1, race-sync-20261201)

Branch `strix-race-sync` (worktree `.claude/worktrees/strix-race-sync`), base `a2cdf1d`.
Owner approval: BATCH.md ("afterwards do the others", 2026-12-01). Not pushed.
Default behaviour unchanged: `transport.burst_sync: gather` in `harness/config.yaml`.

## What changed, file by file
- `harness/run_context_send.py` (new ARC-9 sibling of run_context.py, facade pattern: names
  re-exported from run_context, run_context's names read as `_rc.<name>` at call time). The
  policy prefix and suffix of one send, moved verbatim out of `TargetTransport._execute`:
  `admit_call` (unknown session, credentials without a session, session not for this origin,
  expired/stale session, PLANNED_ACTION, the call's anonymous jar), `admit_hop` (cancellation,
  scope, target_policy, route circuit, `gate.authorize`, `transport_politeness.before_send`,
  `global_throttle.acquire_origin`, budget reservation, credential forwarding, ARC-6
  `_drop_transport_controlled`, `transport_politeness.identify`, `with_jar_cookies`),
  `client_for`, `send_failed` (DestinationBlocked -> blocked/destination_blocked, else error),
  `after_response` (cookies, sent_count, ambient counters, route circuit, 429/503 observe,
  server errors, session and freshness feedback, route feed, observations) and `ok_outcome`
  (self-ownership, artifact with request/response headers and body).
- `harness/run_context.py`: `_execute` is now ~40 lines over those helpers (same order of checks,
  same outcome strings, same artifacts; redirects stay here). New `execute_burst(requests, *,
  capability, session_ref | session_refs, case_ref, sync)` delegates to transport_burst.
  1,200 -> 1,040 lines (ARC-9: line-reducing).
- `harness/transport_burst.py` (new): the burst. `gather` = one `execute()` per copy (no
  redirects) released on an Event; `last_byte` = every copy admitted by run_context_send, then
  N connections opened concurrently (TCP to `ctx.address_pins.address_for(host)`, so a
  special-purpose address is refused exactly as the pinned httpx backend refuses it; TLS via
  `writer.start_tls` with `ctx.tls_policy.profile_for(url).context`, SNI = host, ALPN http/1.1),
  each request serialised by h11 from the copy's own httpx client's `build_request` (its default
  headers and the session's cookie jar) with `Connection: close`, written but its final byte;
  after every copy is primed, all final bytes are written in one loop; responses are parsed by
  h11 into `httpx.Response` (Content-Encoding decoded) and fed through `after_response` /
  `ok_outcome`; `run_handoff.observe_execution` for every outcome. `single_packet` = one HTTP/2
  connection (lazy `import h2`; not added to requirements), all HEADERS/DATA but each stream's
  last frame, then every final frame in one write; falls back to last_byte with the reason when
  h2 is not importable, the URL is plain HTTP, the copies span origins, or the server does not
  select h2 by ALPN. Per-copy timeout = `ctx.timeout`. No retries, no redirects.
  `BurstOutcomes` = list of ExecutionOutcome with `.dispatch` = {mode, requested_mode, fallback,
  copies, admitted, sent, connections, spread_ms (first to last final-byte write),
  release_ms[], complete_ms[] (response time after the first release)}.
- `harness/transport_politeness.py`: `in_flight(..., burst=False)`; a burst copy is counted in
  flight and never held (deviation 1).
- `harness/validators/race_condition_validator.py`: `_release` chooses: gather -> the unchanged
  `_fire_together`; last_byte/single_packet -> `execute_burst` of the prepared
  (TypedRequest, session_ref) pairs; used by the generic burst and the email race. Dispatch record
  (mode, fallback, spread) in raw_output; `_dispatch_note` names the mode; the email race adds a
  `burst_sync` list to raw_output and a note to evidence only in the synchronised modes.
- `harness/validators/toctou_validator.py`: `_synchronised` (execute_burst) under last_byte /
  single_packet; evidence and raw_output carry the dispatch record (gather output unchanged).
- `harness/validators/business_flow_validator.py`: `_race_burst` (gather = the old Event code;
  else execute_burst with the actor's session and case_ref; executed copies go to `case.sent`);
  the mode and spread go into the race's evidence and its "held" note.
- `harness/config.yaml`: `transport.burst_sync: gather` with a comment. `docs/USER_MANUAL.md`
  (the burst paragraph), `docs/ARCHITECTURE.md` (owner rows), `harness/transport_inventory.py`
  (transport_burst.py declared as a raw-socket send path of the adapter).
- `harness/test_runtime_split_facade.py`: run_context_send added to the run_context facade's
  sibling list (its patch-reach and import-order guards now cover it).
- `harness/test_transport_burst.py` (new, 25 tests): see "Tests".

## Measured spread (this container, 4 cores shared with two other agents; three runs)
Server-side arrival spread = first to last time the fixture saw a request complete.
- Plain HTTP loopback, 12 copies, no added delay: gather 2.0 / 4.0 / 8.0 ms; last_byte
  0.43 / 0.94 / 1.33 ms. Recorded release spread (client side): gather's send-start spread
  9.8 / 46.5 / 10.2 ms; last_byte's final-byte spread 0.03 / 0.55 / 1.24 ms.
- TLS fixture whose handshakes are taken one at a time, 150 ms apart (the race test), 5 copies:
  gather 615 / 613 / 619 ms; last_byte 0.10 / 0.77 / 0.80 ms (recorded 0.05 / 0.54 / 0.72 ms).
  With a 50 ms check-then-act window, last_byte confirms (5 effects, repeat refused) and gather
  does not (1 effect), every run.

## Deviations from the brief
1. In-flight cap: a synchronised copy is counted in flight but never held by
   `max_in_flight_per_origin` (as the raw-oracle burst legs already are). Holding one would
   deadlock: it waits for a slot its primed siblings hold until the release, which waits for it.
   Only business_flow (not a RAW_ORACLE capability) is affected, and only when the cap is set.
2. The callers keep their own gather code (`_fire_together`, the toctou `asyncio.gather`, the
   settlement Event) rather than calling `execute_burst(sync="gather")`, so gather is
   byte-for-byte today's path (default `max_redirects=5`, transport_politeness retries, dispatch
   shape). `execute_burst`'s own gather mode exists for new callers (max_redirects 0).
3. No cancellation re-check between priming and release (as in `_execute`, cancellation is
   checked during admission and after pacing; a primed burst is released).
4. single_packet does not wait for the server's SETTINGS: a server with
   MAX_CONCURRENT_STREAMS below N resets the extra streams, which become error outcomes.
5. Shared TLS context ALPN: like httpcore, the burst sets ALPN on the run's SSLContext before each
   connect; if a concurrent httpx connect changed it first and the server picks h2 under
   last_byte, that copy fails with an explicit error (never sends HTTP/1.1 over h2).

## Tests run (worktree root, `/home/user/.venv-agb/bin/python`, one process per module)
- `harness.test_transport_burst`: 25 tests OK (3 consecutive runs; the h2 single_packet test
  ran, h2 4.3.0 is importable in this venv).
- `harness.test_safety_gate`, `test_orchestrator_split_guard`, `test_validator_split`,
  `test_execution_planes`, `test_orchestrator_precondition`, `test_runtime_split_facade`,
  `test_transport_inventory`, `test_no_orphan_test_files`, `test_async_test_hygiene`: OK.
- Every harness test module that imports a changed module (grep of run_context,
  transport_politeness, global_throttle, run_context_cookies, the three validators,
  transport_inventory, transport_burst), plus the guard modules above: 254 modules, one
  unittest process each (3 in parallel), all exit 0, 4,574 tests, on commit `17d725f`.
- `python -m harness.suite smoke`: exit 0 (unittest 252 tests OK; `coverage_manifest --check` passed).
- Not run: `harness.suite full` (brief), any live target.

## Questions for the owner
1. Should `last_byte` become the default for the race legs once a live run (Juice Shop :3002)
   shows it holds up? The race legs' verdicts do not change, but more races will confirm.
2. Should a synchronised burst re-check cancellation after priming and abandon (closing the
   primed connections, budget already spent) rather than release?
3. single_packet: worth waiting for the server SETTINGS and capping N at its
   MAX_CONCURRENT_STREAMS, or is the fallback/error outcome enough?
4. Is deviation 1 (burst copies never held by the in-flight cap) acceptable for business_flow, or
   should a burst larger than the free in-flight slots be refused unsent instead?
