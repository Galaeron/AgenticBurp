# Batch: synchronised race bursts in TargetTransport (R1) (race-sync-20261201)

Worktree `.claude/worktrees/strix-race-sync`, branch `strix-race-sync`. Base: the fixation batch's
merge into `ccr-66c758a5-7lmduz`. Owner-approved 2026-12-01 ("afterwards do the others").

## Problem
`race_condition` (`_fire_together`), `toctou` and the business-flow settlement race release
their prepared sends together on an asyncio Event and then call `TargetTransport.execute()`
once per copy. The copies overlap, but each still opens or picks a pooled connection, completes
TLS and writes its whole request at its own pace, so the arrival spread at the server is network
jitter plus connection set-up (often tens of ms). Many real race windows are a few ms wide.
Strix's race skill names the standard fixes: hold back each request's final byte on
pre-opened HTTP/1.1 connections and release all final bytes together ("last-byte sync"), or send
every request of the burst in one HTTP/2 packet ("single-packet"). Read Strix's race material in
`/home/user/usestrix/strix` for the idea; never copy text.

## Requirements
1. **One primitive, inside the transport.** Add a synchronised burst to TargetTransport, e.g.
   `execute_burst(requests: list[TypedRequest], *, capability, session_refs or session_ref,
   case_ref, sync)` returning one `ExecutionOutcome` per request, in order.
   - Every request of the burst passes the SAME policy as `_execute` before anything is sent:
     cancellation, scope, `target_policy`, the route circuit, `gate.authorize`, the politeness
     pause (`transport_politeness.before_send`), origin pacing (`global_throttle.acquire_origin`;
     the burst capabilities are charged, not delayed), the budget reservation, the credential
     forwarding rule (session headers only to the session's own origin), ARC-6 header filtering
     (`_drop_transport_controlled`), the User-Agent identify step, the anonymous-cookie rules,
     and address pinning (`ctx.address_pins`; refuse special-purpose addresses exactly as the
     pinned httpx backend does). Factor that prefix out of `_execute` so the two paths cannot
     drift; single-send behaviour must not change (the existing transport tests are the guard).
   - A request refused by any check is not sent and gets its refusal outcome; the rest of the
     burst is still released together. Nothing is sent before every surviving copy is prepared.
   - No redirects are followed inside a burst (max_redirects 0), and `transport_politeness`
     retries never apply to a burst copy (a retry would break the synchronisation and double a
     state change).
   - Every copy produces the same evidence as a normal send: an `ExchangeArtifact` with request
     and response headers and body, `sent_count`, `in_flight` accounting, 429/503 observation,
     and `run_handoff.observe_execution`.
2. **Modes** (`transport.burst_sync`, new config key):
   - `gather` (DEFAULT, today's behaviour): the existing per-copy `execute()` path.
   - `last_byte`: HTTP/1.1 on N pre-opened connections (TCP to the pinned address, TLS with SNI
     and the run's TLS policy for that destination: `ctx.tls_policy.profile_for(url).context`).
     Write each request except its final byte (the final byte of the body, or of the header block
     when there is no body), wait until every copy has written, then write all final bytes in
     one tight loop, then read and parse each response (use `h11`, already a core dependency via
     httpcore; no new dependency). `Connection: close`; per-copy timeout = the run's timeout.
   - `single_packet`: HTTP/2 when the server negotiates `h2` by ALPN and the `h2` package is
     importable (lazy import; it is NOT a core dependency, never add it to requirements.txt).
     Otherwise fall back to `last_byte` and record the fallback and why.
   - The mode that actually ran, the fallback reason, and the measured release spread (time
     between the first and last final-byte write, plus per-copy response times relative to the
     release) go into each race leg's raw output / evidence, like today's `dispatch` record.
3. **Callers.** `race_condition` (`_fire_together` and the email-race path), `toctou` and the
   business-flow settlement race use the primitive. Their verdict rules do not change; only how
   the burst is sent. With `burst_sync: gather` their behaviour, sends and results are identical
   to today.
4. **Gates unchanged.** Bursts still need `validators.max_burst_size` >= 2 through the gate's
   `authorize_burst` (default 1, so nothing is sent by default), plus each leg's existing
   mutating gates. The hard burst ceiling stays.
5. **ARC-9.** `harness/run_context.py` is exactly at the 1,200-line ceiling; put the burst code in
   a new sibling module (e.g. `harness/transport_burst.py`) and make the policy-prefix refactor
   line-neutral or line-reducing in run_context.py. Check `harness/test_orchestrator_split_guard.py`
   and any guard that pins run_context's size or its sibling list.
6. **Docs.** `docs/TRANSPORT.md` or the doc that describes TargetTransport (grep
   `TargetTransport`), the race legs' docstrings, `config.yaml` comment for the new key, and
   `harness/transport_inventory.py` if it lists send paths (a raw-socket path is a new send path
   and must be declared there).

## Tests
127.0.0.1 fixtures only (plain HTTP, and a TLS one with a throwaway self-signed certificate if the
run's TLS policy allows a fixture context; see how existing TLS tests do it).
- **Policy parity:** for each refusal kind (out of scope, gate denied, budget exhausted, session
  not allowed for the origin, special-purpose address, cancelled) a burst copy is refused
  exactly as `execute()` refuses it, with the same outcome string, and nothing reaches the
  fixture for that copy.
- **Last-byte sync works:** a fixture server that records when each request's final byte
  arrives shows all copies complete within a small window, and that no copy's request was
  complete at the server before every connection had been opened and primed.
- **Race found by sync, missed by gather:** a fixture with a narrow check-then-act window (e.g. a
  check, a short fixed sleep of a few ms, then the act, with a single-use limit) where
  `last_byte` lets the race leg confirm and `gather` with the same N does not (or does so far
  less often; make the test deterministic, e.g. by making the fixture's window depend on the
  arrival spread it measures, not on wall-clock luck).
- **Gather parity:** with `burst_sync: gather` the race and toctou tests are unchanged.
- **Evidence:** every burst copy has an artifact with its request and response; credential
  headers are redacted in artifacts the same way as normal sends.
- **Fallback:** `single_packet` against an HTTP/1.1-only fixture falls back to `last_byte` and says
  so; without `h2` importable it falls back too.

## Environment and rules
- Use Python `/home/user/.venv-agb/bin/python` and `export PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers`.
  Offline 127.0.0.1 fixtures only. Run unittest from the worktree root
  (`python -m unittest harness.test_x`), not from `harness/`.
- **Tests to run:**
  - `python -m harness.suite smoke`
  - `python -m unittest harness.test_orchestrator_precondition`
  - every test module that imports a file you changed, one unittest process per module (at least
    the transport, run_context, global_throttle, transport_politeness, anonymous-cookie, race,
    toctou and business-flow test modules; find them with grep)
  - `harness.test_safety_gate`, `harness.test_orchestrator_split_guard`,
    `harness.test_validator_split`, `harness.test_execution_planes`
  - the new tests

  Do NOT run `harness.suite full`.
- **Rules:**
  - Never read `*ANSWER_KEY*` files or a blind target's app.py.
  - Keep `config.yaml` defaults safe (`burst_sync: gather`), and never commit `config.local.yaml`.
  - Never `git add -A` or `git add .`.
  - Don't edit CURRENT_STATE.md, NOTES.md or CHANGELOG.md.
  - Don't push, don't switch branches, and don't delete regression tests.
- **Commits:** commit on `strix-race-sync` in the worktree. End each message with:
  ```
  Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
  Claude-Session: https://claude.ai/code/session_01NFkTvzueQrQtBk8de6at2n
  ```
- **HANDOFF:** write `HANDOFF.md` beside this file, covering: what changed, file by file; the
  measured release spread for gather vs last_byte on the fixture; deviations from this brief; the
  exact tests you ran, with their results; questions for the owner.
