"""VG-4: park an origin after it answers 429/503, honouring Retry-After.

When enabled, the transport (`TargetTransport._execute` in run_context.py) waits
out an origin's park before its next send to that origin. A 429 or 503 parks the
origin for the `Retry-After` value when it parses (delta-seconds or an HTTP
date), otherwise for an exponential back-off over that origin's consecutive
429/503 answers; every park is clamped to `[0, max_park_s]`.

By itself the park never resends the refused request: the caller still sees the
429/503. VG-9: a capability that opted in (`may_resend`) gets ONE resend of a
GET/HEAD/OPTIONS after the park, from `TargetTransport.execute`; read-only checks
only. 500, 502 and 504 are not distress here, because payloads cause them.

Off by default (`throttle.adaptive.enabled: false` in config.yaml).
"""
from __future__ import annotations

import asyncio
import email.utils
import logging
import threading
import time
from datetime import datetime, timezone

_DISTRESS = frozenset({429, 503})
_log = logging.getLogger(__name__)

# Patched by tests; the transport's pause goes through this alias.
_sleep = asyncio.sleep


def _parse_retry_after(value: str | None) -> float | None:
    """Seconds named by a Retry-After value, or None if it does not parse."""
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    if text.isdigit():
        return float(int(text))
    try:
        when = email.utils.parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    if when is None:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return (when - datetime.now(timezone.utc)).total_seconds()


class OriginPacer:
    """Per-origin park state. Shared by every event loop, so the dict is guarded
    by a threading lock that is never held across an await."""

    def __init__(self, *, enabled: bool = False, max_park_s: float = 30.0,
                 default_park_s: float = 2.0, clock=time.monotonic):
        self.enabled = bool(enabled)
        self.max_park_s = max(0.0, float(max_park_s))
        self.default_park_s = max(0.0, float(default_park_s))
        self._clock = clock
        self._lock = threading.Lock()
        self._until: dict[str, float] = {}
        self._streak: dict[str, int] = {}
        self._parks = 0
        self._total_park_s = 0.0
        self._max_park_s_seen = 0.0

    def observe(self, origin: str, status: int, retry_after: str | None) -> float:
        """Record an answer from `origin`; return the park it started (0.0 if none)."""
        if not self.enabled or not origin:
            return 0.0
        with self._lock:
            if status not in _DISTRESS:
                self._streak.pop(origin, None)
                return 0.0
            streak = self._streak.get(origin, 0) + 1
            self._streak[origin] = streak
            park = _parse_retry_after(retry_after)
            if park is None:
                park = self.default_park_s * 2 ** (streak - 1)
            park = min(max(park, 0.0), self.max_park_s)
            until = self._clock() + park
            self._until[origin] = max(self._until.get(origin, 0.0), until)
            if park > 0.0:
                self._parks += 1
                self._total_park_s += park
                self._max_park_s_seen = max(self._max_park_s_seen, park)
        if park > 0.0:   # the only operator-visible trace of a park
            _log.warning("adaptive pacing: %s answered %s; parking it for %.1f s "
                         "(Retry-After %r, streak %d)", origin, status, park, retry_after, streak)
        return park

    def wait_for(self, origin: str) -> float:
        """Seconds until `origin`'s park ends; 0.0 if not parked or disabled."""
        if not self.enabled or not origin:
            return 0.0
        with self._lock:
            until = self._until.get(origin)
            if until is None:
                return 0.0
            remaining = until - self._clock()
            if remaining <= 0.0:
                self._until.pop(origin, None)
                return 0.0
            return remaining

    def stats(self) -> dict:
        with self._lock:
            return {"enabled": self.enabled, "parks": self._parks,
                    "total_park_s": self._total_park_s,
                    "max_park_s_seen": self._max_park_s_seen}


pacer = OriginPacer()


def configure(cfg: dict) -> None:
    """Replace the module pacer from `{"enabled", "max_park_seconds",
    "default_park_seconds"}`; an empty dict means disabled."""
    global pacer
    cfg = cfg or {}
    pacer = OriginPacer(enabled=bool(cfg.get("enabled", False)),
                        max_park_s=float(cfg.get("max_park_seconds", 30.0)),
                        default_park_s=float(cfg.get("default_park_seconds", 2.0)))


# VG-9 (owner decision 2026-12-08): capabilities (validator names) that opted in to
# ONE resend of a GET/HEAD/OPTIONS after a 429/503 park. Set by the orchestrator from
# each validator's `resend_after_park`; read-only checks only (test_validator_effects).
_resend_capabilities: frozenset = frozenset()
_RESEND_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def set_resend_capabilities(names) -> None:
    global _resend_capabilities
    _resend_capabilities = frozenset(names)


def may_resend(capability: str, method: str) -> bool:
    """True only when the pacer is enabled, `capability` opted in, and `method`
    is GET, HEAD or OPTIONS."""
    return (pacer.enabled and capability in _resend_capabilities
            and str(method or "").upper() in _RESEND_METHODS)


async def resend_once(transport, request, outcome, kw: dict):
    """VG-9: called by `TargetTransport.execute` when `may_resend` allowed a 429/503.
    Waits out the origin's park, then sends `request` ONE more time through the same
    transport (paced, gated and budgeted like any send) and records it. Never inside
    `global_throttle.unpaced()` and never after cancellation: then `outcome` stands.
    There is no loop: a second refusal is returned as it is."""
    from harness import global_throttle, run_handoff
    from harness.run_context import ScopePolicy, current_case_ref
    ctx = transport.ctx
    if global_throttle.is_unpaced():
        return outcome
    await pause(ScopePolicy.origin_of(request.url), ctx.cancel)
    if ctx.cancel.cancelled:
        return outcome
    outcome = await transport._execute(request, **kw)
    run_handoff.observe_execution(ctx, request, outcome, capability=kw["capability"],
                                  case_ref=current_case_ref() or kw["case_ref"])
    return outcome


async def pause(origin: str, cancel) -> float:
    """Sleep out `origin`'s park in slices of at most 1 s, stopping early when
    `cancel.cancelled` is set. Returns the seconds slept."""
    remaining = pacer.wait_for(origin)
    slept = 0.0
    while remaining > 0.0:
        if cancel is not None and getattr(cancel, "cancelled", False):
            break
        step = min(1.0, remaining)
        await _sleep(step)
        slept += step
        remaining -= step
    return slept
