# Batch: transport politeness — host backoff, per-host cap, assessment identification (2026-11-28)

## Problem
- `transport.max_requests_per_second: 0` (unlimited) is the default (`harness/config.yaml:235`).
  The route circuit in `harness/run_context.py` opens only on 5xx from a route that never
  answered otherwise (`:438`, `:501`). Only the iterative agent reacts to a 429
  (`iterative_agent.py:426`). Nothing honours `Retry-After` or pauses a host that rate-limits,
  and nothing caps requests in flight per host. `engagement.coverage_drive_workers > 1` (batch
  parallel-drive) plus `concurrency.max_concurrent_validations: 6` makes that matter.
- Ten validators hard-code a spoofed Chrome User-Agent (e.g. `validators/cors_validator.py:143`);
  others send httpx's default. An authorized engagement cannot be identified in a WAF log.

## Ideas (from the ARTEX fork, not its code)
`egress/egress.go`: per-host token bucket and concurrency cap, a host-wide pause after 429/503
that honours `Retry-After` (seconds or HTTP date) else a doubling backoff capped at a maximum, a
`Retry-After` above the maximum not waited for, retries only for bodiless GET/HEAD/OPTIONS.
`docs/scanner-user-agent.md`: an opt-in label sent only to exact approved origins, with an
optional public engagement reference.

## Requirements
1. In `TargetTransport` (the one policy-aware transport), new opt-in `transport` settings, all
   off by default so today's behaviour is unchanged: host backoff on 429/503 (Retry-After or
   capped doubling backoff; a pause applies to the whole origin; a send during a pause waits when
   the wait fits the deadline and a cap, else is refused unsent with its own outcome), bounded
   retries for bodiless GET/HEAD/OPTIONS only, and a per-origin in-flight cap.
2. A paused or refused send is a harness outcome: never a negative, never a denial for
   `session_freshness`, never a 5xx for the route circuit. Map the new outcome in
   `harness/policy_refusal.py` (`_OUTCOME_CATEGORY`) so the iterative agent frames it as policy.
3. Legs whose oracle is the 429 itself (rate limit; check race/TOCTOU/smuggling too) must still
   see the raw responses: no retry on their sends. Decide whether their 429s pause the host for
   other senders, and say why in HANDOFF.
4. Report host pauses in the run result (like `paused_routes`): host, count, total seconds.
5. Assessment identification: opt-in, per exact origin (scheme, host, port), an identifying
   `User-Agent` with an optional public reference (validate it: short, ASCII, no secrets),
   applied centrally for target sends, overriding the per-validator spoofed UA only on listed
   origins. Never sent to an origin not listed.
6. New keys documented in `harness/config.yaml`; decide for each whether passive-only must force
   it (`config_schema._PASSIVE_FORCE_OFF_KNOBS` is for knobs that send traffic; these reduce or
   label traffic).

## Tests (caller-level through TargetTransport against 127.0.0.1 fixtures, each with a negative control)
- 429 + `Retry-After: 2`: the next send to that origin waits (fake clock) and another origin does
  not; HTTP-date form; no header -> doubling backoff; over the cap -> refused unsent, not negative.
- GET retried after backoff; POST never retried. Off -> today's behaviour.
- In-flight cap: N concurrent sends never exceed the cap (server counts); off -> unbounded.
- A rate-limit leg still sees its 429s.
- Identification header on a listed origin only; unlisted origin keeps today's UA.

## Update: base is now main + pass 1 (`cac35a3`), 2026-11-28
- main's ARC-3 (audit b1) already paces sends per origin: `global_throttle.acquire_origin`
  (`harness/global_throttle.py:165`), called from `TargetTransport._execute`
  (`harness/run_context.py:476`, the acquire at `:569`); rate still defaults to 0 (unlimited), and
  `runs.max_requests: 100000` bounds a run. Build the 429/503 pause, the retry rule and the
  in-flight cap ON that per-origin bucket (one per-origin state, not a second throttle).
- `run_context` is split: `run_context.py` (TargetTransport), `run_context_sessions.py`,
  `run_context_requests.py`, `run_context_destination.py`. Line numbers above are pre-split; grep.
- Read `.test-work/integrate-main-20261128/HANDOFF.md` for where pass-1 code now lives.
