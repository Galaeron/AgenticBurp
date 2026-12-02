"""Transport politeness: host backoff, bounded retries, an in-flight cap and an
assessment label, for TargetTransport (harness/run_context.py). All opt-in.

Each piece is read from the run's `transport` config and is OFF by default, so a
run that sets none of them sends exactly what it sent before:

- `transport.backoff`: a 429/503 (`statuses`) pauses the whole ORIGIN, process-wide,
  for the response's `Retry-After` (delta seconds or an HTTP date, at most
  `max_retry_after_seconds`), else for a doubling step (`initial_seconds`, x2 per
  consecutive 429/503, at most `max_seconds`; any other answer resets the step).
  A later send to that origin waits out the pause when the wait fits
  `max_wait_seconds`; otherwise, or when the run is cancelled while it waits, it
  is refused UNSENT with outcome `host_paused` (or `cancelled`). That outcome is
  the harness's, never the target's: it reaches no session-health, freshness or
  route-circuit feedback, is not `executed`, and policy_refusal frames it as a
  policy refusal. A bodiless GET/HEAD/OPTIONS whose answer was a 429/503 is sent
  again after the pause, at most `max_retries` times; nothing with a body and no
  other method is ever resent.
- `transport.max_in_flight_per_origin`: at most this many transport sends to one
  origin await a response at once, process-wide (0 = unbounded).
- `transport.identification`: on the EXACT origins listed (scheme, host, port), the
  User-Agent of every transport send is replaced by an identifying label with an
  optional public reference. An origin not listed keeps whatever it sent before.

The pause, the backoff step and the in-flight count live in global_throttle's
per-origin state (the ARC-3 bucket's owner), so there is one per-origin record,
shared by every run and job in the process, not a second throttle. What one run
paused, waited and was refused is kept on its TransportHealth (`hosts_paused` in
RunContext.health_report).

Oracle legs whose verdict IS the 429 (RAW_ORACLE_CAPABILITIES: the rate-limit leg
and the burst legs ARC-3 already exempts from pacing) are never retried, never
held by a pause and never held by the in-flight cap (they are counted in flight,
like ARC-3 charges their burst). Their 429s still pause the origin for every other
sender, without raising the backoff step: a limiter the burst tripped is limiting
everyone, and the other legs' 429s would otherwise read as the application's answer.
"""
from __future__ import annotations

import asyncio
import contextlib
import email.utils
import logging
import re
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

from harness import global_throttle, scope_lock

log = logging.getLogger(__name__)

HOST_PAUSED = "host_paused"
# Legs whose oracle is the raw 429 / the burst itself (see the module docstring).
RAW_ORACLE_CAPABILITIES = frozenset(global_throttle.BURST_CAPABILITIES | {"rate_limit"})
RETRY_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
DEFAULT_LABEL = "Security-Assessment"   # product-neutral (owner, 2026-11-29)
_WAIT_SLICE_S = 0.25        # a pause is waited in slices so a cancel is noticed
_SLOT_POLL_S = 0.005        # in-flight cap: how often a held send looks for a slot
_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,47}$")
_REFERENCE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/#-]{0,63}$")
# A reference is public text for a SOC to look up; anything shaped like a credential is refused.
_SECRET_WORDS = re.compile(r"(?i)passw|secret|token|bearer|auth|session|cookie|apikey|api_key|"
                           r"private|signature|sig=|key=|eyJ")
_LONG_RUN = re.compile(r"[A-Za-z0-9+/_-]{24,}")

# Patched by tests (fake clock and sleep).
_clock = time.monotonic
_wall = time.time
_sleep = asyncio.sleep
_slot_sleep = asyncio.sleep


def reference_problem(reference: str) -> str:
    """Why `reference` may not go in a User-Agent ("" when it may): short ASCII
    token characters only, and nothing that looks like a credential."""
    if not reference:
        return ""
    if not reference.isascii() or not _REFERENCE_RE.match(reference):
        return "must be 1-64 ASCII letters, digits or . _ : / # - (no spaces)"
    if _SECRET_WORDS.search(reference) or _LONG_RUN.search(reference):
        return "looks like a credential or secret; use a public engagement reference"
    return ""


def exact_origin(entry) -> str:
    """The origin an `identification.origins` entry names, or "" unless the entry
    is exactly scheme://host[:port] (no path, query, credentials or wildcard)."""
    text = str(entry or "").strip()
    if not text or "*" in text:
        return ""
    try:
        parts = urlsplit(text)
    except ValueError:
        return ""
    if parts.scheme.lower() not in ("http", "https") or parts.path not in ("", "/") \
            or parts.query or parts.fragment or "@" in parts.netloc:
        return ""
    parsed = scope_lock.parse_scope_url(text)
    return parsed.origin if parsed else ""


def _num(value, default: float, lo: float = 0.0) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    return number if number == number and number >= lo else default


@dataclass(frozen=True)
class Policy:
    backoff: bool = False
    statuses: frozenset = frozenset({429, 503})
    initial_s: float = 1.0
    max_s: float = 60.0
    max_retry_after_s: float = 600.0
    max_wait_s: float = 30.0
    max_retries: int = 2
    max_in_flight: int = 0
    user_agent: str = ""
    identify_origins: frozenset = frozenset()

    @classmethod
    def from_transport(cls, cfg: dict | None) -> "Policy":
        cfg = cfg if isinstance(cfg, dict) else {}
        back = cfg.get("backoff") if isinstance(cfg.get("backoff"), dict) else {}
        ident = cfg.get("identification") if isinstance(cfg.get("identification"), dict) else {}
        statuses = frozenset(int(s) for s in (back.get("statuses") or (429, 503))
                             if str(s).isdigit() and 400 <= int(s) <= 599)
        user_agent, origins = "", frozenset()
        if ident.get("enabled") is True:
            label = str(ident.get("label") or DEFAULT_LABEL).strip()
            if not label.isascii() or not _LABEL_RE.match(label):
                log.warning("transport.identification.label %r is not a short token; using %r",
                            label, DEFAULT_LABEL)
                label = DEFAULT_LABEL
            reference = str(ident.get("reference") or "").strip()
            problem = reference_problem(reference)
            if problem:
                log.warning("transport.identification.reference dropped: %s", problem)
                reference = ""
            user_agent = (f"{label} (authorized security assessment; ref {reference})"
                          if reference else f"{label} (authorized security assessment)")
            origins = frozenset(o for o in map(exact_origin, ident.get("origins") or ()) if o)
            dropped = len(list(ident.get("origins") or ())) - len(origins)
            if dropped > 0:
                log.warning("transport.identification.origins: %d entr%s not an exact "
                            "scheme://host[:port] origin, ignored", dropped,
                            "y is" if dropped == 1 else "ies are")
        return cls(
            backoff=back.get("enabled") is True,
            statuses=statuses or frozenset({429, 503}),
            initial_s=_num(back.get("initial_seconds"), 1.0),
            max_s=_num(back.get("max_seconds"), 60.0),
            max_retry_after_s=_num(back.get("max_retry_after_seconds"), 600.0),
            max_wait_s=_num(back.get("max_wait_seconds"), 30.0),
            max_retries=int(_num(back.get("max_retries"), 2.0)),
            max_in_flight=int(_num(cfg.get("max_in_flight_per_origin"), 0.0)),
            user_agent=user_agent, identify_origins=origins)


_OFF = Policy()


def policy(ctx) -> Policy:
    """The run's politeness policy, parsed once per `transport` config object."""
    cfg = (getattr(ctx, "config", None) or {}).get("transport")
    if not cfg:
        return _OFF
    cached = getattr(ctx, "_politeness_cache", None)
    if cached is not None and cached[0] is cfg:
        return cached[1]
    built = Policy.from_transport(cfg)
    try:
        ctx._politeness_cache = (cfg, built)
    except AttributeError:   # a slotted stand-in: parse each time
        pass
    return built


def _origin(url: str) -> str:
    parsed = scope_lock.parse_scope_url(url)
    return parsed.origin if parsed else ""


def _health(ctx):
    health = getattr(ctx, "health", None)
    return health if hasattr(health, "host_observed") else None


def retry_after_seconds(value, now_wall: float | None = None) -> float | None:
    """A Retry-After header as seconds from now: delta seconds or an HTTP date
    (a past date is 0). None when absent or unreadable."""
    text = str(value or "").strip()
    if not text:
        return None
    if text.isdigit():
        return float(text)
    try:
        when = email.utils.parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError):
        return None
    if when is None or when.tzinfo is None:
        return None
    return max(0.0, when.timestamp() - (_wall() if now_wall is None else now_wall))


def _header(headers, name: str):
    for key, value in (headers or {}).items():
        if str(key).lower() == name:
            return value
    return None


async def before_send(ctx, url: str, capability: str, *,
                      allow_cancelled_cleanup: bool = False) -> tuple[str, str] | None:
    """Wait out `url`'s origin pause when it fits the wait bound. None: send.
    Otherwise (outcome, reason) for a send refused unsent."""
    pol = policy(ctx)
    if not pol.backoff or capability in RAW_ORACLE_CAPABILITIES or global_throttle._UNPACED.get():
        return None
    origin = _origin(url)
    if not origin:
        return None
    throttle, health, waited = global_throttle.throttle, _health(ctx), 0.0
    while True:
        remaining = throttle.origin_pause_remaining(origin, _clock())
        if remaining <= 0.0:
            break
        if waited + remaining > pol.max_wait_s:
            if health is not None:
                health.host_observed(origin, waited_s=waited, refused=True)
            return HOST_PAUSED, (f"{origin} asked the harness to slow down (HTTP 429/503); "
                                 f"its pause has {remaining:.1f}s left, longer than the "
                                 f"{pol.max_wait_s:g}s a send may wait")
        step = min(remaining, _WAIT_SLICE_S)
        await _sleep(step)
        waited += step
        if ctx.cancel.cancelled and not allow_cancelled_cleanup:
            if health is not None:
                health.host_observed(origin, waited_s=waited)
            return "cancelled", "the run was cancelled while the send waited out a host pause"
    if waited and health is not None:
        health.host_observed(origin, waited_s=waited)
    return None


@contextlib.asynccontextmanager
async def in_flight(ctx, url: str, capability: str, *, burst: bool = False):
    """Hold a send until its origin has fewer than `max_in_flight_per_origin` in
    flight. An oracle burst is counted but never held, and so is every copy of a
    synchronised burst (`burst`, transport_burst): a copy held back would wait on
    its own siblings, which wait for it to be primed before any is released."""
    cap = policy(ctx).max_in_flight
    origin = _origin(url) if cap > 0 and not global_throttle._UNPACED.get() else ""
    if not origin:
        yield
        return
    throttle = global_throttle.throttle
    force = burst or capability in RAW_ORACLE_CAPABILITIES
    while not throttle.enter_origin(origin, cap, force=force):
        await _slot_sleep(_SLOT_POLL_S)
    try:
        yield
    finally:
        throttle.leave_origin(origin)


def identify(ctx, url: str, headers: dict) -> dict:
    """`headers` with the assessment User-Agent when `url`'s origin is listed."""
    pol = policy(ctx)
    if not pol.user_agent or _origin(url) not in pol.identify_origins:
        return headers
    out = {k: v for k, v in headers.items() if str(k).lower() != "user-agent"}
    out["User-Agent"] = pol.user_agent
    return out


def observe(ctx, url: str, capability: str, status: int, headers) -> None:
    """Feed one response into its origin's backoff (no-op while backoff is off)."""
    pol = policy(ctx)
    origin = _origin(url) if pol.backoff and not global_throttle._UNPACED.get() else ""
    if not origin:
        return
    throttle = global_throttle.throttle
    if status not in pol.statuses:
        throttle.origin_answered(origin)
        return
    grew = throttle.pause_origin(
        origin, _clock(), retry_after=retry_after_seconds(_header(headers, "retry-after")),
        initial=pol.initial_s, maximum=pol.max_s, cap=pol.max_retry_after_s,
        escalate=capability not in RAW_ORACLE_CAPABILITIES)
    health = _health(ctx)
    if grew > 0.0 and health is not None:
        health.host_observed(origin, paused_s=grew, status=status)


def should_retry(ctx, request, capability: str, outcome, attempt: int) -> bool:
    """True when `outcome` (a sent 429/503) may be sent again: backoff is on, the
    request is a bodiless GET/HEAD/OPTIONS from a leg that does not need the raw
    429, retries remain, and the origin's pause fits the wait bound."""
    pol = policy(ctx)
    if (not pol.backoff or attempt >= pol.max_retries or capability in RAW_ORACLE_CAPABILITIES
            or getattr(outcome, "outcome", "") != "ok"
            or getattr(outcome, "status", None) not in pol.statuses
            or (request.method or "GET").upper() not in RETRY_METHODS or request.body):
        return False
    origin = _origin(getattr(outcome, "final_url", "") or request.url)
    remaining = global_throttle.throttle.origin_pause_remaining(origin, _clock())
    return bool(origin) and remaining <= pol.max_wait_s


async def with_retries(ctx, request, capability: str, send):
    """`await send()` once, then again while should_retry allows (the resend goes
    through before_send, so it waits out the pause that the 429/503 started)."""
    attempt = 0
    while True:
        outcome = await send()
        if not should_retry(ctx, request, capability, outcome, attempt):
            return outcome
        attempt += 1
