"""
Global outbound-request throttle.

A single process-wide ceiling on how fast the harness sends requests to a
TARGET -- across every active path at once: the validators (CORS, sqlmap's
own excepted, recon, web-cache, etc.), active verification, autonomous
scope discovery, and (once it exists) the iterative agent loop. Unlike
rate_limiter.py, which paces Ollama/model calls, this paces the traffic the
harness aims at the application under test.

Why global, not per-validator: an engagement's real blast radius is the
aggregate request rate hitting the target, not any one component's rate.
Five agents and three validators each "politely" capped at 10 req/s still add
up to 80 req/s at the target. The tester sets one number -- a global ceiling --
and every outbound path draws from the same bucket.

The limiter BLOCKS (awaits) rather than rejecting: a throttled caller waits
its turn, so behavior is "slower", never "requests silently dropped". A rate
of 0 (or None) means unlimited -- the throttle is off and acquire() returns
immediately, so the default costs nothing.

Async token bucket, serialized by an asyncio.Lock. Configure once (from
config / the Burp setting); every send site does `await throttle.acquire()`
immediately before it sends.

The same configured rate is also enforced PER TARGET ORIGIN inside
TargetTransport._execute (`acquire_origin`), so every transport send -- from any
run, any concurrent job, any caller that never calls acquire() itself -- draws
from one process-wide bucket per origin. The caller-side acquire() calls stay
(they still pace the paths that have not moved onto the transport); a transport
send that already waited there passes the origin bucket with little or no wait.
Every rate change is kept in a bounded change log (`changes`) that the run
manifest copies, with who set it ("config", "settings", ...).

Target back-off: a 429 or 503 answer (`observe_response`, called for every
transport response) makes the origin wait before its next send -- the answer's
Retry-After (seconds or an HTTP-date) when it has one, else an exponential
back-off (BACKOFF_BASE_SECONDS doubling per consecutive 429/503). Either wait is
capped at BACKOFF_MAX_SECONDS, so a target cannot stall a run, and any other
answer clears it. This holds whether or not a rate is configured.
"""
from __future__ import annotations
import asyncio
import collections
import email.utils
import math
import threading
import time
from dataclasses import dataclass

# Validators whose point is precise, intentional concurrency (a race burst,
# a request-smuggling pair, a TOCTOU write burst). Their sends are CHARGED to the
# origin bucket but not delayed by it, so a burst still lands together and the
# traffic after it waits off the debt: the origin's sustained rate holds. The gate's
# authorize_burst (validators.max_burst_size) bounds each burst.
BURST_CAPABILITIES = frozenset({"race_condition_validator",
                                "http_request_smuggling_validator", "toctou"})
_MAX_CHANGES = 200      # throttle change events kept for run manifests
_MAX_ORIGINS = 1024     # origin buckets kept before idle (full) ones are pruned
BACKOFF_STATUSES = frozenset({429, 503})
BACKOFF_BASE_SECONDS = 1.0
BACKOFF_MAX_SECONDS = 30.0


def retry_after_seconds(value, *, now: float | None = None) -> float | None:
    """A Retry-After header value in seconds from `now` (time.time()): a
    nonnegative integer of seconds or an HTTP-date. None when absent or unreadable."""
    if value is None:
        return None
    text = str(value).strip()
    if text.isdigit():
        return float(int(text))
    try:
        when = email.utils.parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError):
        return None
    if when is None or when.tzinfo is None:
        return None
    return max(0.0, when.timestamp() - (time.time() if now is None else now))



def pacing_exempt(run) -> bool:
    """True for a run marked `pacing_exempt` (the leg self-test's run against its
    disposable loopback fixture): its sends skip the shared rate and the origin
    buckets. A flag on that run only, so a concurrent real run is always paced."""
    return bool(getattr(run, "pacing_exempt", False))


@dataclass
class _HostState:
    """One origin's politeness state: paused until `pause_until` (monotonic
    seconds), `strikes` consecutive 429/503s (the doubling backoff's step), and
    `in_flight` transport sends awaiting their response."""
    pause_until: float = 0.0
    strikes: int = 0
    in_flight: int = 0


@dataclass
class _ThrottleStats:
    acquired: int = 0
    total_wait_s: float = 0.0
    max_wait_s: float = 0.0


class GlobalRequestThrottle:
    """Process-wide blocking token bucket for outbound target requests."""

    def __init__(self) -> None:
        self._rate: float = 0.0          # tokens (requests) per second; 0 = unlimited
        self._burst: float = 0.0         # bucket capacity
        self._tokens: float = 0.0
        self._last: float = time.monotonic()
        self._lock = asyncio.Lock()
        self._stats = _ThrottleStats()
        # Per-origin buckets: origin -> [tokens, last refill]. A threading lock
        # guards them and is never held across an await, so the buckets are shared
        # by every event loop and thread in the process.
        self._origins: dict[str, list[float]] = {}
        self._origin_lock = threading.Lock()
        self._origin_stats = {"acquired": 0, "paced": 0, "burst_charged": 0,
                              "total_wait_s": 0.0, "max_wait_s": 0.0}
        # Back-off per origin: origin -> [resume at (monotonic), consecutive 429/503].
        self._backoff: dict[str, list[float]] = {}
        self._backoff_stats = {"responses": 0, "retry_after": 0, "waits": 0,
                               "total_wait_s": 0.0, "max_wait_s": 0.0}
        self._changes: collections.deque = collections.deque(maxlen=_MAX_CHANGES)
        self._set_by: dict = {"source": "default", "at": None}
        # Transport politeness (harness/transport_politeness.py, opt-in): the same
        # per-origin state also holds each origin's 429/503 pause, its backoff step
        # and its sends in flight. Kept apart from `_origins` (a rate change clears
        # those buckets; a host's pause must survive it). Guarded by `_origin_lock`.
        self._hosts: dict[str, _HostState] = {}

    def configure(self, max_requests_per_second: float | None, burst: float | None = None,
                  *, source: str = "config", detail: dict | None = None) -> None:
        """Set the global ceiling. `max_requests_per_second` <= 0 or None turns
        the throttle OFF (unlimited). `burst` defaults to one second's worth of
        capacity (at least 1) so a short cluster of near-simultaneous callers
        isn't serialized more strictly than the sustained rate requires.
        `source` says who set it ("config", "settings"); a change of rate or
        burst is logged with it and `detail` for the run manifest."""
        rate = float(max_requests_per_second or 0.0)
        if not math.isfinite(rate) or (burst is not None and not math.isfinite(float(burst))):
            raise ValueError("throttle rate and burst must be finite numbers")
        previous = (self._rate, self._burst)
        self._rate = max(0.0, rate)
        if self._rate <= 0.0:
            self._burst = 0.0
            self._tokens = 0.0
        else:
            self._burst = float(burst) if burst and burst > 0 else max(1.0, self._rate)
            # Start full so the first burst isn't penalized.
            self._tokens = self._burst
            self._last = time.monotonic()
        with self._origin_lock:
            if self._rate <= 0.0:
                self._origins.clear()
            else:   # a lower burst caps what an origin may still spend at once
                for bucket in self._origins.values():
                    bucket[0] = min(bucket[0], self._burst)
        if (self._rate, self._burst) != previous:
            event = {"at": time.time(), "source": str(source or "unknown"),
                     "rate_per_second": self._rate, "burst": self._burst,
                     "previous_rate_per_second": previous[0], "previous_burst": previous[1],
                     **(detail or {})}
            self._changes.append(event)
            self._set_by = {"source": event["source"], "at": event["at"]}

    @property
    def enabled(self) -> bool:
        return self._rate > 0.0

    def _refill(self, now: float) -> None:
        elapsed = now - self._last
        if elapsed > 0:
            self._tokens = min(self._burst, self._tokens + elapsed * self._rate)
            self._last = now

    async def acquire(self) -> None:
        """Block until one request slot is available, then consume it. No-op
        (returns immediately) when the throttle is disabled."""
        if self._rate <= 0.0:
            return
        waited = 0.0
        async with self._lock:
            while True:
                now = time.monotonic()
                self._refill(now)
                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    self._stats.acquired += 1
                    self._stats.total_wait_s += waited
                    self._stats.max_wait_s = max(self._stats.max_wait_s, waited)
                    return
                # Sleep exactly until the next whole token accrues.
                deficit = 1.0 - self._tokens
                sleep_for = deficit / self._rate
                waited += sleep_for
                await asyncio.sleep(sleep_for)

    async def acquire_origin(self, origin: str, *, capability: str = "") -> float:
        """Take one send slot from `origin`'s process-wide bucket, waiting
        until it accrues; returns the seconds waited. No-op while the throttle is
        off or for an empty origin. A BURST_CAPABILITIES send
        is charged without waiting. The slot is reserved under a threading lock
        (tokens may go negative: each waiter's turn is fixed when it arrives), and
        the wait happens outside it, so concurrent jobs on any loop share one pace.
        A back-off the origin asked for (observe_response) is waited first, rate or not."""
        if not origin:
            return 0.0
        backoff = self._backoff_wait(origin)
        if backoff > 0.0:
            await asyncio.sleep(backoff)
        if self._rate <= 0.0:
            return backoff
        charge_only = capability in BURST_CAPABILITIES
        with self._origin_lock:
            rate, capacity = self._rate, self._burst
            if rate <= 0.0:
                return 0.0
            now = time.monotonic()
            bucket = self._origins.get(origin)
            if bucket is None:
                if len(self._origins) >= _MAX_ORIGINS:
                    self._prune_origins(now, rate, capacity)
                bucket = self._origins[origin] = [capacity, now]
            elif now > bucket[1]:
                bucket[0] = min(capacity, bucket[0] + (now - bucket[1]) * rate)
                bucket[1] = now
            bucket[0] -= 1.0
            wait = 0.0 if bucket[0] >= 0.0 or charge_only else -bucket[0] / rate
            stats = self._origin_stats
            stats["acquired"] += 1
            stats["burst_charged"] += int(charge_only)
            if wait > 0.0:
                stats["paced"] += 1
                stats["total_wait_s"] += wait
                stats["max_wait_s"] = max(stats["max_wait_s"], wait)
        if wait > 0.0:
            await asyncio.sleep(wait)
        return wait + backoff

    def observe_response(self, origin: str, status, headers=None) -> float:
        """Record a target answer for `origin`; returns the back-off it set (0 if none).
        A 429/503 sets one (Retry-After, else exponential), capped at
        BACKOFF_MAX_SECONDS; any other status clears the origin's back-off."""
        if not origin or status is None:
            return 0.0
        try:
            code = int(status)
        except (TypeError, ValueError):
            return 0.0
        with self._origin_lock:
            if code not in BACKOFF_STATUSES:
                self._backoff.pop(origin, None)
                return 0.0
            state = self._backoff.setdefault(origin, [0.0, 0.0])
            state[1] += 1
            header = next((v for k, v in dict(headers or {}).items()
                           if str(k).lower() == "retry-after"), None)
            asked = retry_after_seconds(header)
            delay = asked if asked is not None else BACKOFF_BASE_SECONDS * 2 ** (state[1] - 1)
            delay = min(BACKOFF_MAX_SECONDS, delay)
            state[0] = max(state[0], time.monotonic() + delay)
            self._backoff_stats["responses"] += 1
            self._backoff_stats["retry_after"] += int(asked is not None)
            if len(self._backoff) > _MAX_ORIGINS:
                now = time.monotonic()
                for stale in [o for o, (until, _n) in self._backoff.items() if until <= now]:
                    del self._backoff[stale]
            return delay

    def _backoff_wait(self, origin: str) -> float:
        with self._origin_lock:
            state = self._backoff.get(origin)
            if state is None:
                return 0.0
            wait = min(BACKOFF_MAX_SECONDS, state[0] - time.monotonic())
            if wait <= 0.0:
                return 0.0
            stats = self._backoff_stats
            stats["waits"] += 1
            stats["total_wait_s"] += wait
            stats["max_wait_s"] = max(stats["max_wait_s"], wait)
            return wait

    def reset_backoff(self) -> None:
        with self._origin_lock:
            self._backoff.clear()

    def _prune_origins(self, now: float, rate: float, capacity: float) -> None:
        """Drop buckets that have refilled to capacity (indistinguishable from new)."""
        for origin in [o for o, (tokens, last) in self._origins.items()
                       if tokens + (now - last) * rate >= capacity]:
            del self._origins[origin]

    # -- transport politeness: per-origin pause and in-flight count --------------

    def _host(self, origin: str) -> _HostState:
        state = self._hosts.get(origin)
        if state is None:
            if len(self._hosts) >= _MAX_ORIGINS:   # drop idle origins (nothing to keep)
                for key in [o for o, h in self._hosts.items() if not h.in_flight
                            and not h.strikes and not h.pause_until]:
                    del self._hosts[key]
            state = self._hosts[origin] = _HostState()
        return state

    def origin_pause_remaining(self, origin: str, now: float) -> float:
        """Seconds `origin` stays paused after a 429/503 (0.0 when not paused)."""
        with self._origin_lock:
            state = self._hosts.get(origin)
            return max(0.0, state.pause_until - now) if state is not None else 0.0

    def pause_origin(self, origin: str, now: float, *, retry_after: float | None,
                     initial: float, maximum: float, cap: float,
                     escalate: bool = True) -> float:
        """Pause `origin` after a 429/503: for `retry_after` seconds when the
        response named one (bounded by `cap`), else for the doubling backoff's
        current step (`initial` * 2**strikes, at most `maximum`). `escalate` False
        (an oracle leg's own 429) records the pause without raising the step. A
        pause only ever extends. Returns the seconds the pause grew by."""
        with self._origin_lock:
            state = self._host(origin)
            if retry_after is not None:
                delay = min(max(0.0, retry_after), cap)
            else:
                delay = min(maximum, initial * (2 ** min(state.strikes, 30)))
            if escalate:
                state.strikes += 1
            until = now + delay
            grew = until - max(state.pause_until, now)
            if grew <= 0.0:
                return 0.0
            state.pause_until = until
            return grew

    def origin_answered(self, origin: str) -> None:
        """A response other than 429/503: the backoff step starts over."""
        with self._origin_lock:
            state = self._hosts.get(origin)
            if state is not None:
                state.strikes = 0

    def enter_origin(self, origin: str, cap: int, *, force: bool = False) -> bool:
        """Count one send in flight to `origin` if fewer than `cap` are (or when
        `force`: an oracle burst is counted, never held). False: the caller waits."""
        with self._origin_lock:
            state = self._host(origin)
            if not force and cap > 0 and state.in_flight >= cap:
                return False
            state.in_flight += 1
            return True

    def leave_origin(self, origin: str) -> None:
        with self._origin_lock:
            state = self._hosts.get(origin)
            if state is not None and state.in_flight > 0:
                state.in_flight -= 1

    def origin_in_flight(self, origin: str) -> int:
        with self._origin_lock:
            state = self._hosts.get(origin)
            return state.in_flight if state is not None else 0

    def reset_origin_politeness(self) -> None:
        """Forget every origin's pause, backoff step and in-flight count (tests)."""
        with self._origin_lock:
            self._hosts.clear()

    def changes(self, since: float | None = None) -> list[dict]:
        """Logged rate changes (oldest first), those at or after `since` if given."""
        return [dict(e) for e in list(self._changes) if since is None or e["at"] >= since]

    def audit_state(self) -> dict:
        """The live setting and who set it last: what a run manifest records."""
        return {"enabled": self.enabled, "rate_per_second": self._rate, "burst": self._burst,
                "enforced": "per target origin in TargetTransport, shared by every job",
                "set_by": dict(self._set_by)}

    def stats(self) -> dict:
        with self._origin_lock:
            per_origin = {**self._origin_stats, "origins": len(self._origins)}
        per_origin["total_wait_s"] = round(per_origin["total_wait_s"], 3)
        per_origin["max_wait_s"] = round(per_origin["max_wait_s"], 3)
        with self._origin_lock:
            backoff = {**self._backoff_stats, "origins": len(self._backoff)}
        backoff["total_wait_s"] = round(backoff["total_wait_s"], 3)
        backoff["max_wait_s"] = round(backoff["max_wait_s"], 3)
        return {
            "enabled": self.enabled,
            "rate_per_second": self._rate,
            "burst": self._burst,
            "acquired": self._stats.acquired,
            "total_wait_s": round(self._stats.total_wait_s, 3),
            "max_wait_s": round(self._stats.max_wait_s, 3),
            "per_origin": per_origin,
            "backoff": backoff,
            "set_by": dict(self._set_by),
        }


# The process-wide singleton every outbound send site shares.
throttle = GlobalRequestThrottle()


async def acquire(run=None) -> None:
    """Module-level convenience: `await global_throttle.acquire(run)`. A validator
    passes its run, so a pacing-exempt run (see `pacing_exempt`) is not paced."""
    if pacing_exempt(run):
        return
    await throttle.acquire()


async def acquire_origin(origin: str, *, capability: str = "") -> float:
    """Module-level convenience for TargetTransport: one slot from `origin`'s bucket."""
    return await throttle.acquire_origin(origin, capability=capability)


def observe_response(origin: str, status, headers=None) -> float:
    """Module-level convenience: record a target answer (see the method)."""
    return throttle.observe_response(origin, status, headers)


def configure(max_requests_per_second: float | None, burst: float | None = None,
              *, source: str = "config", detail: dict | None = None) -> None:
    throttle.configure(max_requests_per_second, burst, source=source, detail=detail)
