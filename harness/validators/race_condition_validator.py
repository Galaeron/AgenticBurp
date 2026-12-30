"""
Race Condition Validator

Active validator: fires many copies of the same request concurrently and
checks how many of them came back looking like a "clean success"
rather than a rejection. If a check-then-act operation is meant to
succeed at most once (or some other bounded amount), seeing multiple
concurrent requests all succeed cleanly is direct evidence the
check-then-act window isn't atomic.

This can't know the application's exact success/rejection vocabulary
in advance, so it uses a heuristic: a response counts as a "clean
success" if its status code matches the original captured response's
status AND its body doesn't contain any of a small set of common
rejection-language markers. This is necessarily approximate --
flagged as such in the result -- but a burst producing several
identical-looking successes to an operation whose own response text
implies it should be limited is strong circumstantial evidence
regardless of the exact wording used.

The burst: when the target speaks HTTP/2 (harness/wire_raw.py), all copies go
on one connection and every copy's final frame leaves in a single write (the
single-packet technique), so network jitter cannot spread them; otherwise the
copies are fully prepared and released together on an asyncio gather.

Repeated success alone is still only a LEAD, never a confirmation: plenty of
mutating operations are legitimately repeatable. Confirming needs a state
read-back showing more effects than a one-time limit allows. Without one the
generic burst reports not_confirmed with the burst as lead evidence
(``limitation`` names the gap). Session/token-issuing endpoints (login, token
grants) are skipped as not applicable -- concurrent logins succeeding is the
designed behaviour.

Generic state read-back (oracle gap): when the request names an object (an
id-like body key or path segment), a GET that reads it -- a same-origin GET the
run captured whose answer carries the id, else the object under the request URL
or its parent, the path up to an id segment, or the request URL itself -- is
read twice before the burst (fields that differ between the two reads are
volatile and dropped), once after it, and once after ONE sequential repeat of
the request (kept inside the gate's burst allowance). The burst confirms when
that object recorded the effect 2..N times (a counter moved, an array grew,
ideally by a duplicate entry), the sequential repeat was then refused, and
the object itself shows the excess: a duplicate entry, or a counter beyond a limit
the object names or below zero. Without that, N effects fit an operation that
correctly allows N, so the lead stays and names the limit that would prove it. A read-back showing exactly
one effect is a negative (the limit held); a repeat that is accepted and moves the state again means the operation is
repeatable, and the lead stays a lead, as it does with no reader at all. The
email-race path keeps its own account read-back.

How the burst is released (`transport.burst_sync`): `gather` (default) parks
one execute() per copy on a shared Event (_fire_together); `last_byte` and
`single_packet` hand the prepared copies to TargetTransport.execute_burst, which
admits each through the transport's policy, primes them on pre-opened connections
and releases their final bytes (or HTTP/2 frames) together. The dispatch record in
the raw output then names the mode run, any single_packet fallback, the release
spread (first to last final-byte write) and each response's time after release.
The verdict rules are the same in every mode.
"""

from __future__ import annotations
import asyncio
import html
import logging
import re
import time
import uuid
from dataclasses import dataclass, field
from functools import partial
from typing import TYPE_CHECKING, Any, Callable
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit

import httpx

from .routing import LabelRule
from .base import IMPACT_CONCURRENT_CLEAN, Validator, ValidationResult
from . import effects as fx
from .send_failures import (SendFailures, attach_guardrail, burst_guardrail, case_of, ceiling_guardrail,
                            refusal_guardrail, within_ceiling, write_shortfall)
from harness import guardrails, origin_quiet
from harness.intermediary_block import throttled

if TYPE_CHECKING:
    from harness.models import Finding, HttpExchange

log = logging.getLogger("harness.validators.race_condition")

_REJECTION_MARKERS = re.compile(
    r"already (used|redeemed|claimed|applied|exists)|"
    r"expired|invalid (code|token)|insufficient|limit reached|"
    r"too many|rate limit|not found|forbidden|unauthorized",
    re.IGNORECASE,
)

_BURST_SIZE = 12


def looks_clean(status_code: int, body: str, original_status: int | None) -> bool:
    """One burst answer that looks like a clean success: the captured response's
    status (when known), below 400, no rejection wording. Pure; the Burp plane's
    posted burst (plane_observations) is judged with it."""
    return ((original_status is None or status_code == original_status) and status_code < 400
            and not _REJECTION_MARKERS.search(body or ""))

# Path segments of endpoints that ISSUE a session or token. Logging in (or
# minting a token) N times concurrently and getting N successes is the designed
# behaviour, not a one-time limit being exceeded.
_SESSION_ISSUING_SEGMENT = re.compile(
    r"^(?:log-?in|log-?on|sign-?in|authenticate|oauth2?|token|tokens"
    r"|refresh(?:-?token)?|access-?token)$", re.IGNORECASE)
_GRANT_TYPE = re.compile(r"[\"']?grant_type[\"']?\s*[:=]", re.IGNORECASE)


def is_session_issuing(exchange) -> bool:
    """True for a login / token-issuance request: a path segment naming a
    session-issuing operation, or an OAuth-style grant_type body."""
    path = urlsplit(exchange.url or "").path or ""
    if any(_SESSION_ISSUING_SEGMENT.match(seg) for seg in path.split("/") if seg):
        return True
    return bool(_GRANT_TYPE.search(exchange.request_body or ""))


# The generic state read-back lives in race_readback; these names are what this
# module's code reads, or what callers import from it.
from .race_readback import (_assigned_names, _beyond_bound, _change, _find, _json_doc, _MAX_READER_PROBES, locate_object, object_refs, reader_candidates, state_effects, state_fields)

# A sequential repeat answered with one of these never exercised the limit.
_CONTROL_UNDECIDED = {401, 407, 408, 425, 429}


@dataclass
class _ReadBack:
    """The pre-burst read of the object a request names."""
    url: str
    anchor: tuple[str, str]
    read: Callable
    stable: dict
    baseline_artifact: str = ""
    volatile: list = field(default_factory=list)
    control: bool = False

    @property
    def where(self) -> str:
        return urlsplit(self.url).path or "/"


@dataclass
class _ReadbackCase:
    """One post-burst read-back judgement: its inputs, then what each step read or sent."""
    rb: _ReadBack
    finding: Finding
    exchange: HttpExchange
    headers: dict
    completed: int
    clean: int
    evidence: str
    raw: dict
    after: dict = field(default_factory=dict)
    after_result: Any = None
    n: int = 0
    dups: int = 0
    name: str = ""
    excess: str = ""   # how the object itself shows a limit the burst went beyond
    change: str = ""
    anchor: str = ""
    control: Any = None
    status: int = 0
    refused: bool = False
    final_result: Any = None


@dataclass(frozen=True)
class _RaceBurst:
    """One fired burst: the copies sent, the answered responses, the dispatch timing and its note."""
    copies: int
    responses: list
    dispatch: dict
    dispatch_note: str


@dataclass
class _EmailRace:
    """One email-race check's session and addresses, and what its rounds have sent and seen."""
    finding: Finding
    exchange: HttpExchange
    executor: Any
    session_ref: Any
    request_headers: dict
    mailbox_host: str
    controlled: str
    account_url: str
    current_pairs: list[tuple[str, str]]
    seen_links: set[str] = field(default_factory=set)
    rounds: int = 0
    unpaid: dict | None = None      # the ceiling that left rounds out
    sent_pairs: int = 0
    pair_spreads: list[float | None] = field(default_factory=list)
    # last_byte / single_packet: each pair's burst record (mode, fallback, spread).
    pair_sync: list[dict] = field(default_factory=list)
    failures: SendFailures = field(default_factory=SendFailures)

    def spread_note(self) -> str:
        """The widest pair dispatch spread seen, as a sentence; empty when none was measured."""
        known = [s for s in self.pair_spreads if s is not None]
        note = f" Max pair dispatch spread {max(known):.3f} ms." if known else ""
        if self.pair_sync:
            modes = sorted({d.get("mode", "") for d in self.pair_sync})
            fallback = next((d["fallback"] for d in self.pair_sync if d.get("fallback")), "")
            note += (f" Pairs sent with burst_sync {'/'.join(modes)} (spread = first to last "
                     f"final-byte write)" + (f"; fallback: {fallback}" if fallback else "") + ".")
        return note

    def raw(self, **fields) -> str:
        """The raw output's fields, with each synchronised pair's burst record when there is one."""
        return str(fields | ({"burst_sync": self.pair_sync} if self.pair_sync else {}))

    def answered(self, result):
        """A synchronised burst's outcome, counted as _email_execute counts one."""
        self.failures.attempted += 1
        self.failures.outcome(SendFailures.label(self.exchange.method, self.exchange.url), result)
        return result

    def body_for(self, email_value: str) -> str:
        """The current form body with `email_value` in its email field."""
        return urlencode([(k, email_value if k.lower() == "email" else v)
                          for k, v in self.current_pairs])


def _links_from(base: str, text: str) -> list[str]:
    """Every href and bare http(s) URL in an HTML-unescaped page, resolved against `base`."""
    decoded = html.unescape(text or "")
    values = re.findall(r'''(?:href=["']([^"']+)|
                             (https?://[^\s<>"']+))''', decoded, re.I | re.X)
    return [urljoin(base, a or b).rstrip(".,)") for a, b in values]


@dataclass
class RaceConditionTestResult:
    test_name: str
    passed: bool
    severity: str
    detail: str
    evidence: str
    vulnerable: bool = False
    checked: bool = True

    def to_dict(self) -> dict:
        return {
            "test": self.test_name, "passed": self.passed, "severity": self.severity,
            "detail": self.detail, "evidence": self.evidence,
            "vulnerable": self.vulnerable, "checked": self.checked,
        }


def _burst_guardrail(fn):
    """The leg's result carries a burst the gate clamped below 2 copies (the
    burst is still sent as before; the result keeps its verdict)."""
    import functools

    @functools.wraps(fn)
    async def wrapper(self, finding, exchange):
        held: list = []
        result = await fn(self, finding, exchange, held=held)
        for g in held:
            attach_guardrail(result, g, "the concurrent burst (clamped below 2 copies)",
                             run_context=self.run_context, method=exchange.method, url=exchange.url,
                             capability=self.get_name())
        return result
    return wrapper


class RaceConditionValidator(Validator):
    """Validator for check-then-act race conditions via a concurrent request burst."""

    name = "race_condition_validator"
    # Engagement-path labels this leg confirms (validators/routing.py).
    engagement_labels = LabelRule(phrases=("race_condition", "race condition"))
    finding_classes = {"race_condition", "race condition", "toctou", "time of check to time of use"}
    active = True
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS, fx.BURST})

    def __init__(self, timeout: float = 15.0, max_redirects: int = 0,
                 burst_size: int = _BURST_SIZE, run_context=None,
                 target_email: str | None = None,
                 mailbox_url: str | None = None,
                 email_race_rounds: int = 6,
                 clock=None):
        self.timeout = timeout
        self.max_redirects = max_redirects
        self.burst_size = burst_size
        self.run_context = run_context
        self.target_email = target_email
        self.mailbox_url = mailbox_url
        self.email_race_rounds = max(1, min(int(email_race_rounds), 12))
        # Injectable monotonic clock for burst dispatch timing.
        self._clock = clock or time.perf_counter
        self.user_agent = (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
        )

    def get_name(self) -> str:
        return "race_condition_validator"

    def get_capability(self) -> str:
        return "race_condition_validation"

    def get_execution_plane(self) -> str:
        return "local_tool"

    def plan(self, finding: Finding, exchange: HttpExchange) -> Any:
        from harness.models import TestPlan
        from harness.categories import canonicalize
        import hashlib
        import json

        # Plan ID must incorporate the FULL exchange, not just the URL --
        # see cors_validator.py's plan() for the real, live-reproduced
        # collision this fixes (two different real requests to the same
        # URL producing the same plan_id and clobbering each other).
        exchange_hash = hashlib.sha256(
            json.dumps(exchange.model_dump(), sort_keys=True).encode()
        ).hexdigest()[:16]
        plan_id = f"race_test_{finding.vulnerability_class}_{exchange_hash}"

        return TestPlan(
            id=plan_id,
            capability=self.get_capability(),
            finding_class=finding.vulnerability_class,
            category=canonicalize(finding.vulnerability_class),
            source_exchange_url=exchange.url,
            execution_plane=self.get_execution_plane(),
            mutation={"burst_size": str(self.burst_size)},
            rationale=f"Race condition validation for {finding.vulnerability_class}",
            success_signals=[f"Fire {self.burst_size} concurrent copies of this request and count clean successes"],
            source_exchange_hash=exchange_hash,
        )

    @_burst_guardrail
    async def validate(self, finding: Finding, exchange: HttpExchange, held: list | None = None) -> Any:
        held = [] if held is None else held
        try:
            return await self._race_validate(finding, exchange, held)
        except Exception as e:  # boundary: error outcome recorded
            log.error(f"Race condition validation error: {e}")
            return ValidationResult(
                validator=self.get_name(), status="error",
                finding_class=finding.vulnerability_class, confidence=0.0,
                summary=f"Race condition validation failed: {e}", evidence="", raw_output=str(e),
            )

    async def _race_validate(self, finding: Finding, exchange: HttpExchange, held: list) -> Any:
        """The burst check: applicability, the gate's burst size, the burst, the verdict."""
        skipped = self._race_not_applicable(finding, exchange)
        if skipped is not None:
            return skipped

        if self._is_email_race(exchange):
            return await self._validate_email_race(finding, exchange)

        headers = {k: v for k, v in (exchange.request_headers or {}).items()
                   if k.lower() not in ("content-length", "host")}
        headers.setdefault("User-Agent", self.user_agent)

        gate = self.run_context.gate
        gate_decision = gate.authorize_burst(
            validator_name=self.get_name(), method=exchange.method, url=exchange.url,
            requested_burst_size=self.burst_size, body=exchange.request_body,
        )
        if not gate_decision.allowed:
            return ValidationResult(
                validator=self.get_name(), status="blocked",
                finding_class=finding.vulnerability_class, confidence=0.0,
                summary=f"Blocked by safety gate: {gate_decision.reason}",
                evidence="", raw_output="[]", guardrail=refusal_guardrail(gate_decision),
            )
        effective_burst_size = gate_decision.allowed_burst_size
        case_ref = case_of(finding)
        short = write_shortfall(self.run_context, self.name, case_ref, exchange.method, effective_burst_size,
                                f"a burst of {effective_burst_size}")
        if short is not None:
            return self._unpaid(finding, short)
        clamped = guardrails.burst_clamped(gate_decision, self.burst_size)
        if clamped is not None:
            held.append(clamped)
        # Read the named object back before the burst; when a reader exists, one
        # copy of the authorized allowance is kept for the sequential repeat
        # (the control), so the leg never sends more than the gate allowed.
        readback = await self._open_readback(exchange, headers)
        burst_copies = effective_burst_size
        if readback is not None and effective_burst_size >= 3:
            burst_copies = effective_burst_size - 1
            readback.control = True

        failures = SendFailures(case_ref=case_ref)
        label = SendFailures.label(exchange.method, exchange.url)
        raw_responses, dispatch = await self._race_fire(exchange, headers, burst_copies, failures, label)
        burst = _RaceBurst(burst_copies, [r for r in raw_responses if r is not None], dispatch,
                           self._dispatch_note(dispatch))
        if len(burst.responses) < 2:
            if failures.refused or (burst.responses and failures.failures):
                return failures.result(self.get_name(), finding.vulnerability_class, "Race burst")
            return ValidationResult(
                validator=self.get_name(), status="error",
                finding_class=finding.vulnerability_class, confidence=0.0,
                summary=f"Only {len(burst.responses)}/{burst_copies} burst requests completed -- "
                        "too few to draw a conclusion, target may be rate-limiting the burst itself",
                evidence=burst.dispatch_note, raw_output="[]",
            )
        return await self._race_verdict(finding, exchange, headers, readback, failures, burst)

    def _unpaid(self, finding: Finding, short: tuple) -> ValidationResult:
        """The finding's write ceiling does not pay for the check: nothing was sent."""
        return ValidationResult(
            validator=self.get_name(), status="skipped", finding_class=finding.vulnerability_class,
            confidence=0.0, summary=short[0], evidence="", raw_output="[]", guardrail=short[1].to_dict())

    def _race_not_applicable(self, finding: Finding, exchange: HttpExchange) -> ValidationResult | None:
        """The skip for a GET or a session-issuing endpoint; None when the burst applies."""
        if exchange.method.upper() == "GET":
            return ValidationResult(
                validator=self.get_name(), status="skipped",
                finding_class=finding.vulnerability_class, confidence=0.0,
                summary="GET requests are (should be) idempotent -- no check-then-act state "
                        "change to race. This validator only tests mutating methods.",
                evidence="", raw_output="[]",
            )

        if is_session_issuing(exchange):
            return ValidationResult(
                validator=self.get_name(), status="skipped",
                finding_class=finding.vulnerability_class, confidence=0.0,
                summary="Not applicable: this endpoint issues a session or token. Repeated "
                        "concurrent logins/token grants are expected to succeed; they are not "
                        "a single-use operation whose limit a race could exceed.",
                evidence="", raw_output="[]",
            )
        return None

    async def _race_fire(self, exchange: HttpExchange, headers: dict, burst_copies: int,
                         failures: SendFailures, label: str) -> tuple[list, dict]:
        """Send the burst: HTTP/2 frames sent together when available, else concurrently released sends."""
        def send_failed(e: Exception) -> None:
            failures.exception(label, e)

        # Every copy is fully prepared (session binding, typed
        # request, client) BEFORE the shared release, so the copies'
        # sends are separated only by event-loop scheduling, not by
        # per-copy setup. The overlap is the point: all N requests are
        # genuinely in flight together. effective_burst_size, not
        # self.burst_size: the gate may have clamped it down to the
        # operator's or the hard ceiling.
        # Only through the run (Validator's no-run guard).
        executor = self.run_context.executor()
        from harness import transport_burst
        # transport.burst_sync names a release mode: that one, instead of the automatic choice.
        automatic = transport_burst.mode_for(self.run_context) == transport_burst.GATHER
        fired = (await self._fire_h2(exchange, headers, burst_copies, failures, label)
                 if automatic else None)
        if fired is None:
            sends = [self._race_prepare_one(exchange, headers, failures, label, executor)
                     for _ in range(burst_copies)]
            fired = await self._release(sends, partial(self._race_answered, failures, label),
                                        on_error=send_failed, case_ref=failures.case_ref)
        return fired

    def _race_prepare_one(self, exchange: HttpExchange, headers: dict, failures: SendFailures,
                          label: str, executor):
        """One burst copy, bound and typed ahead of the release; None when preparing it failed."""
        from types import SimpleNamespace
        from harness.run_context import TypedRequest
        from .transport import bind_session
        failures.attempted += 1
        try:
            session_ref, request_headers = bind_session(self.run_context, headers)
            typed = TypedRequest(exchange.method, exchange.url,
                                 headers=request_headers,
                                 body=exchange.request_body or None)
        except Exception as e:  # boundary: logged at debug
            failures.exception(label, e)
            log.debug(f"Burst request preparation failed: {e}")
            return None

        async def send():
            return self._race_answered(failures, label, await executor.execute(
                typed, capability=self.get_name(), session_ref=session_ref, case_ref=failures.case_ref))
        setattr(send, "prepared", (typed, session_ref))
        return send

    @staticmethod
    def _race_answered(failures: SendFailures, label: str, result):
        """One copy's outcome as the response the verdict reads; None (counted) when it failed."""
        from types import SimpleNamespace
        if not result.ok:
            failures.outcome(label, result)
            return None
        return SimpleNamespace(status_code=result.status, text=result.body, headers=result.headers)

    async def _race_verdict(self, finding: Finding, exchange: HttpExchange, headers: dict,
                            readback: _ReadBack | None, failures: SendFailures,
                            burst: _RaceBurst) -> Any:
        """Count the clean successes; a read-back may decide it, else a lead or not_confirmed."""
        responses, dispatch_note = burst.responses, burst.dispatch_note
        original_status = exchange.response_status
        clean_successes = 0
        status_counts: dict[int, int] = {}
        for r in responses:
            status_counts[r.status_code] = status_counts.get(r.status_code, 0) + 1
            if looks_clean(r.status_code, r.text or "", original_status):
                clean_successes += 1

        # Repeated success is only a LEAD: many operations are legitimately
        # repeatable. Confirmation needs a state read-back showing more effects
        # than a one-time limit allows; without a reader the burst never confirms.
        repeated = clean_successes >= 2
        if failures.failures and not repeated:
            return failures.result(self.get_name(), finding.vulnerability_class, "Race burst")
        limited = next((throttled(s) for s in status_counts if throttled(s)), "")
        if limited and not repeated:   # the burst met the rate limiter, not the operation
            return ValidationResult(
                validator=self.get_name(), status="inconclusive",
                finding_class=finding.vulnerability_class, confidence=0.0,
                summary=f"Race burst not decided: copies were not answered by the application "
                        f"({limited}); not a negative result",
                evidence=f"Status code distribution across burst: {status_counts}; {dispatch_note}")
        readback_note = ""
        if readback is not None and repeated:
            verdict = await self._readback_verdict(
                readback, finding, exchange, headers, completed=len(responses),
                clean=clean_successes,
                evidence=f"Status code distribution across burst: {status_counts}; {dispatch_note}",
                raw={"burst_size": burst.copies, "requested_burst_size": self.burst_size,
                     "completed": len(responses), "clean_successes": clean_successes,
                     "status_counts": status_counts, "dispatch": burst.dispatch})
            if isinstance(verdict, ValidationResult):
                return verdict
            readback_note = verdict
        return self._race_lead(finding, readback, burst, clean_successes, status_counts,
                               readback_note)

    def _race_lead(self, finding: Finding, readback: _ReadBack | None, burst: _RaceBurst,
                   clean_successes: int, status_counts: dict[int, int],
                   readback_note: str) -> ValidationResult:
        """not_confirmed: a lead when two or more copies looked like clean successes."""
        responses, dispatch_note = burst.responses, burst.dispatch_note
        repeated = clean_successes >= 2
        limitation = ""
        if repeated:
            detail = (
                f"{clean_successes} of {len(responses)} concurrent requests came back looking like "
                f"a clean success (status matching the original, no rejection-language markers) -- "
                f"if this operation is meant to succeed at most once, this is evidence the "
                f"check-then-act isn't atomic"
            )
            limitation = (
                "Lead only: repeated success does not show a one-time limit was exceeded. "
                + (f"The state read-back did not decide it: {readback_note}." if readback_note else
                   "No state read-back of the operation's effect (balance, redemption count, "
                   "stock) was available to prove more effects than allowed."))
        else:
            detail = (
                f"{clean_successes} of {len(responses)} concurrent requests looked like clean "
                f"successes -- no evidence of a race condition from this heuristic (note: this "
                f"can't distinguish a well-locked operation from one that simply doesn't have a "
                f"'succeed once' business rule at all)"
            )

        return ValidationResult(
            validator=self.get_name(),
            status="not_confirmed",
            finding_class=finding.vulnerability_class,
            confidence=0.3 if repeated else 0.2,
            summary=(f"Lead, not confirmed ("
                     f"{'state read-back not decisive' if readback_note else 'no state read-back'}"
                     f"): {detail}" if repeated else detail),
            limitation=limitation,
            manual_verification=(
                "Read back the operation's effect (e.g. balance, coupon use count, stock) "
                "after the burst; confirm only if it exceeds the one-time limit."
                if repeated else ""),
            evidence=(f"Status code distribution across burst: {status_counts}; {dispatch_note}"
                      + (f"; read-back {readback.where}: {readback_note}"
                         if readback_note and readback is not None else "")),
            raw_output=str({"burst_size": burst.copies, "requested_burst_size": self.burst_size,
                             "completed": len(responses),
                             "clean_successes": clean_successes, "status_counts": status_counts,
                             "dispatch": burst.dispatch}
                           | ({"readback": readback.where} if readback is not None else {})),
        )

    async def _open_readback(self, exchange: HttpExchange, headers: dict) -> _ReadBack | None:
        """Read the object the request names before the burst, through the run's
        transport and the request's own session: the first reader candidate whose
        JSON answer holds the object, read a second time so fields that move on
        their own are dropped. None when the request names no object or no
        candidate answers with it (the burst then stays a lead)."""
        refs = object_refs(exchange)
        if not refs:
            return None
        from harness.run_context import TypedRequest
        from .transport import bind_session
        context = getattr(self.run_context, "experiment_context", None)
        captured = (context.get("captured") if isinstance(context, dict) else None) or ()
        try:
            session_ref, bound = bind_session(self.run_context, headers)
            executor = self.run_context.executor()
        except Exception as e:  # boundary: logged at debug
            log.debug(f"Read-back preparation failed: {e}")
            return None
        read_headers = {k: v for k, v in bound.items() if k.lower() not in ("content-type", "accept")}
        read_headers["Accept"] = "application/json, */*;q=0.5"

        async def read(url: str):
            try:
                result = await executor.execute(TypedRequest("GET", url, headers=read_headers),
                                                capability=self.get_name(), session_ref=session_ref)
            except Exception as e:  # boundary: logged at debug
                log.debug(f"Read-back GET failed: {e}")
                return None, None
            if not getattr(result, "ok", False) or not 200 <= (result.status or 0) < 300:
                return None, result
            return _json_doc(result.body), result

        for url in reader_candidates(exchange, refs, captured)[:_MAX_READER_PROBES]:
            doc, _first = await read(url)
            obj, anchor = locate_object(doc, refs)
            if obj is None:
                continue
            doc2, second = await read(url)
            again = _find(doc2, anchor)
            if again is None:
                continue
            first_fields, second_fields = state_fields(obj), state_fields(again)
            stable = {k: v for k, v in first_fields.items() if second_fields.get(k) == v}
            if stable:
                return _ReadBack(url=url, anchor=anchor, read=read, stable=stable,
                                 baseline_artifact=getattr(second, "artifact_id", "") or "",
                                 volatile=sorted(set(first_fields) - set(stable)))
        return None

    async def _readback_verdict(self, rb: _ReadBack, finding: Finding, exchange: HttpExchange,
                                headers: dict, *, completed: int, clean: int, evidence: str,
                                raw: dict):
        """A confirmation, or a negative, from the object read back after the burst
        and after one sequential repeat; else a note on why the read-back could not
        decide (the caller keeps the lead). A driver over the effects, repeat and
        final-read steps, sharing one per-call _ReadbackCase."""
        rc = _ReadbackCase(rb, finding, exchange, headers, completed, clean, evidence, raw)
        note = await self._readback_effects(rc)
        if note is not None:
            return note
        if rc.n == 1:
            return self._readback_once(rc)
        if not rb.control:
            return (f"the object recorded the effect {rc.n} times ({rc.change}), but the gate's burst "
                    f"allowance left no sequential repeat to show the operation is once-only")
        note = await self._readback_repeat(rc)
        if note is None:
            note = await self._readback_final(rc)
        if note is not None:
            return note
        return self._readback_confirmed(rc)

    async def _readback_effects(self, rc: _ReadbackCase) -> str | None:
        """Read the object after the burst and find its accumulated effects; a note
        when there are none to judge."""
        rb, completed = rc.rb, rc.completed
        doc, rc.after_result = await rb.read(rb.url)
        after_obj = _find(doc, rb.anchor)
        if after_obj is None:
            return f"the read of {rb.where} after the burst no longer returned the object"
        rc.after = after = state_fields(after_obj)
        # A field the request itself assigns changes by assignment, not by
        # accumulated effects, so it never counts.
        assigned = _assigned_names(rc.exchange)
        effects = [e for e in state_effects(rb.stable, after, completed)
                   if e[0].rsplit(".", 1)[-1].lower() not in assigned]
        if not effects:
            moved = [k for k, v in rb.stable.items() if after.get(k) != v]
            if moved:
                return (f"fields of the object moved by more than the {completed} completed copies "
                        f"explain ({', '.join(moved[:3])})")
            return ("the object's counters and arrays did not change, so they may not record "
                    "this operation")
        name, rc.n, rc.dups, _is_array = effects[0]
        rc.name = name
        rc.change = _change(name, rb.stable[name], after[name], rc.dups)
        rc.anchor = f"{rb.anchor[0]}={rb.anchor[1]}"
        rc.raw = dict(rc.raw, readback=rb.where, anchor=rc.anchor, effects=rc.n, duplicates=rc.dups,
                      volatile=rb.volatile)
        return None

    def _readback_once(self, rc: _ReadbackCase) -> ValidationResult:
        """not_confirmed: the object recorded the effect once, as a single request would."""
        where = rc.rb.where
        return ValidationResult(
            validator=self.get_name(), status="not_confirmed",
            finding_class=rc.finding.vulnerability_class, confidence=0.2,
            summary=(f"{rc.clean} of {rc.completed} concurrent copies looked successful, but the object "
                     f"read back from {where} recorded the effect once ({rc.change}): no more "
                     f"effects than a single request makes, so no limit was exceeded."),
            evidence=f"{rc.evidence}; read-back {where} ({rc.anchor}): {rc.change}",
            raw_output=str(rc.raw))

    async def _readback_repeat(self, rc: _ReadbackCase) -> str | None:
        """Send the request once more, sequentially; a note when its answer cannot
        exercise the limit, else None with the answer and its refusal on `rc`."""
        from harness.run_context import TypedRequest
        from .transport import bind_session
        exchange, n, change = rc.exchange, rc.n, rc.change
        try:
            session_ref, bound = bind_session(self.run_context, rc.headers)
            rc.control = control = await self.run_context.executor().execute(
                TypedRequest(exchange.method, exchange.url, headers=bound,
                             body=exchange.request_body or None),
                capability=self.get_name(), session_ref=session_ref, case_ref=case_of(rc.finding))
        except Exception as e:  # boundary: returns the failure in the summary; not a negative
            return (f"the object recorded the effect {n} times ({change}), but the sequential "
                    f"repeat failed ({e.__class__.__name__})")
        rc.status = status = getattr(control, "status", None) or 0
        if not getattr(control, "ok", False) or not status:
            return (f"the object recorded the effect {n} times ({change}), but the sequential "
                    f"repeat went unanswered")
        if status in _CONTROL_UNDECIDED or status >= 500 or 300 <= status < 400:
            return (f"the object recorded the effect {n} times ({change}), but the sequential "
                    f"repeat answered HTTP {status}, which does not exercise the limit")
        rc.refused = status >= 400 or bool(_REJECTION_MARKERS.search(getattr(control, "body", "") or ""))
        return None

    async def _readback_final(self, rc: _ReadbackCase) -> str | None:
        """Read the object after the sequential repeat; a note unless the repeat was
        refused and the object stayed as the burst left it."""
        rb, n, change, status, refused = rc.rb, rc.n, rc.change, rc.status, rc.refused
        doc3, rc.final_result = await rb.read(rb.url)
        final_obj = _find(doc3, rb.anchor)
        if final_obj is None:
            return (f"the object recorded the effect {n} times ({change}), but the read after "
                    f"the sequential repeat no longer returned it")
        final = state_fields(final_obj)
        moved = [k for k in rb.stable if final.get(k) != rc.after.get(k)]
        if moved and refused:
            return (f"the object recorded the effect {n} times ({change}), but it moved again "
                    f"while the sequential repeat was refused ({', '.join(moved[:3])}), so other "
                    f"activity may explain the change")
        if moved:
            return (f"the object recorded the effect {n} times ({change}), and the sequential "
                    f"repeat was accepted (HTTP {status}) and changed it again: the operation is "
                    f"repeatable, so {n} effects do not exceed a limit")
        if not refused:
            # An accepted repeat that changes nothing may be an idempotent "set"
            # (the burst assigned a value rather than accumulating effects).
            return (f"the object recorded the effect {n} times ({change}); the sequential repeat "
                    f"was accepted (HTTP {status}) and changed nothing, which does not show the "
                    f"app limits the operation to once")
        rc.excess = _beyond_bound(rb.stable, rc.after, rc.name)
        if not rc.dups and not rc.excess:
            return (f"the object recorded the effect {n} times ({change}) and then refused one more, which an "
                    f"operation that correctly allows {n} does too. A limit below {n} would prove the race: "
                    f"a field of the object that names it (such as a maximum beside `{rc.name}`), "
                    f"or the documented number of times this operation is allowed")
        return None

    def _readback_confirmed(self, rc: _ReadbackCase) -> ValidationResult:
        """confirmed: the burst recorded more effects than the refused repeat allows."""
        rb, n, change, status = rc.rb, rc.n, rc.change, rc.status
        where, how = rb.where, f"was refused (HTTP {status})"
        limit = "The same entry was recorded more than once" if rc.dups else rc.excess
        result = ValidationResult(
            validator=self.get_name(), status="confirmed",
            finding_class=rc.finding.vulnerability_class, confidence=0.9 if rc.dups else 0.8,
            summary=(f"Race condition confirmed by state read-back: {rc.clean} of {rc.completed} concurrent "
                     f"copies looked successful and the object read back from {where} recorded the "
                     f"effect {n} times ({change}), while one sequential repeat afterwards {how}. "
                     f"{limit}: the burst exceeded the operation's limit (the check and the update "
                     f"are not atomic)."),
            evidence=(f"{rc.evidence}; read-back {where} ({rc.anchor}) twice before the burst, once after "
                      f"it and once after the sequential repeat: {change}; the repeat {how} and "
                      f"left the object unchanged."
                      + (f" Volatile fields ignored: {', '.join(rb.volatile[:5])}." if rb.volatile
                         else "")),
            raw_output=str(dict(rc.raw, control_status=status, control_refused=rc.refused)),
            # Measured impact: clean successes of the copies the burst fired.
            impact_hits=rc.clean, impact_trials=int(rc.raw["burst_size"]),
            impact_unit=IMPACT_CONCURRENT_CLEAN)
        result.baseline_artifact_id = rb.baseline_artifact
        result.attack_artifact_id = getattr(rc.after_result, "artifact_id", "") or ""
        result.control_artifact_ids = tuple(
            a for a in (getattr(rc.control, "artifact_id", "") or "",
                        getattr(rc.final_result, "artifact_id", "") or "") if a)
        return result

    async def _release(self, sends: list, answered, on_error=None, case_ref: str = "") -> tuple[list, dict]:
        """Release the prepared burst. `transport.burst_sync: gather` (the default):
        _fire_together, one execute() per copy. last_byte / single_packet: one
        synchronised TargetTransport.execute_burst of the copies' prepared requests
        (each send's `prepared` (request, session_ref)); `answered` maps each outcome,
        and the dispatch record names the mode that ran and its release spread."""
        from harness import transport_burst
        mode = transport_burst.mode_for(self.run_context)
        if mode == transport_burst.GATHER:
            url = next((s.prepared[0].url for s in sends if getattr(s, "prepared", None)), "")
            async with origin_quiet.together(self.run_context, url):
                return await self._fire_together(sends, on_error=on_error)
        live = [(i, s.prepared) for i, s in enumerate(sends) if s is not None]
        results: list = [None] * len(sends)
        try:
            outcomes = await self.run_context.executor().execute_burst(
                [typed for _i, (typed, _ref) in live], capability=self.get_name(),
                session_refs=[ref for _i, (_typed, ref) in live], sync=mode, case_ref=case_ref)
        except Exception as e:  # boundary: counted by on_error; the burst has no answers
            if on_error is not None:
                on_error(e)
            log.debug(f"Synchronised burst failed: {e}")
            return results, {"mode": mode, "copies": len(sends), "sent": 0, "spread_ms": None,
                             "complete_ms": [], "error": type(e).__name__}
        for (i, _prepared), outcome in zip(live, outcomes):
            results[i] = answered(outcome)
        dispatch = dict(outcomes.dispatch)
        dispatch["copies"] = len(sends)
        return results, dispatch

    async def _fire_together(self, sends: list, on_error=None) -> tuple[list, dict]:
        """Release already-prepared sends together and time each one.

        ``sends`` holds zero-argument coroutine functions (or None for a copy
        whose preparation failed, which yields None without sending). Every
        task parks on one shared Event; the event is set only after all of
        them are parked, so no send starts before every copy is prepared and
        waiting. A send that raises yields None and is passed to ``on_error``
        (the caller's send-failure accounting). Times are ms relative to the
        release; ``send_start`` is the moment the copy enters its send call,
        ``complete`` when that call returns.
        """
        clock = getattr(self, "_clock", None) or time.perf_counter
        n = len(sends)
        release = asyncio.Event()
        all_parked = asyncio.Event()
        parked = 0
        starts: list[float | None] = [None] * n
        completes: list[float | None] = [None] * n

        async def run(i, send):
            nonlocal parked
            parked += 1
            if parked == n:
                all_parked.set()
            await release.wait()
            if send is None:
                return None
            starts[i] = clock()
            try:
                return await send()
            except Exception as e:  # boundary: logged at debug
                if on_error is not None:
                    on_error(e)
                log.debug(f"Burst request failed: {e}")
                return None
            finally:
                completes[i] = clock()

        tasks = [asyncio.ensure_future(run(i, s)) for i, s in enumerate(sends)]
        try:
            if n:
                await all_parked.wait()
            released_at = clock()
            release.set()
            results = list(await asyncio.gather(*tasks))
        finally:
            for t in tasks:
                if not t.done():
                    t.cancel()

        def rel(v):
            return None if v is None else round((v - released_at) * 1000.0, 3)

        sent = [s for s in starts if s is not None]
        spread = round((max(sent) - min(sent)) * 1000.0, 3) if sent else None
        dispatch = {
            "copies": n, "sent": len(sent), "spread_ms": spread,
            "send_start_ms": [rel(v) for v in starts],
            "complete_ms": [rel(v) for v in completes],
        }
        return results, dispatch

    async def _fire_h2(self, exchange: HttpExchange, headers: dict, copies: int,
                       failures: SendFailures, label: str):
        """The burst as one HTTP/2 single-packet send (harness/wire_raw.py): every
        copy's final frame leaves in one write, so the server starts them
        together. (responses, dispatch), or None when the target does not speak
        h2 or nothing was sent (the caller fires its asyncio burst instead)."""
        from types import SimpleNamespace
        from harness import wire_raw
        from .transport import bind_session
        if not wire_raw.h2_candidate(self.run_context, exchange.url):
            return None
        session_ref, request_headers = bind_session(self.run_context, headers)
        body = (exchange.request_body or "").encode()
        request = wire_raw.WireRequest(exchange.method, exchange.url,
                                       tuple(request_headers.items()), body)
        result = await wire_raw.send_h2_single_packet(
            self.run_context, [request] * copies, capability=self.get_name(),
            session_ref=session_ref, timeout=self.timeout, case_ref=failures.case_ref)
        if not result.executed:
            log.debug("h2 single-packet burst not used: %s", result.error or result.mode)
            return None
        responses: list[SimpleNamespace | None] = []
        for outcome in result.outcomes:
            failures.attempted += 1
            if not outcome.ok:
                failures.outcome(label, outcome)
                responses.append(None)
            else:
                responses.append(SimpleNamespace(status_code=outcome.status, text=outcome.body,
                                                 headers=outcome.headers))
        return responses, result.dispatch

    @staticmethod
    def _dispatch_note(dispatch: dict) -> str:
        if dispatch.get("mode") == "h2_single_packet":
            done = [v for v in dispatch.get("complete_ms", []) if v is not None]
            return (f"dispatch: HTTP/2 single packet -- {dispatch['sent']}/{dispatch['copies']} "
                    f"requests on one connection, every final frame in one "
                    f"{dispatch.get('final_write_bytes')}-byte write; last response at "
                    f"{max(done) if done else None} ms after that write")
        spread = dispatch.get("spread_ms")
        if spread is None:
            return f"dispatch: 0/{dispatch.get('copies', 0)} copies sent"
        done = [v for v in dispatch.get("complete_ms", []) if v is not None]
        last = max(done) if done else None
        mode = dispatch.get("mode")
        if mode in ("last_byte", "single_packet"):
            fallback = dispatch.get("fallback") or ""
            return (f"burst_sync {mode}"
                    + (f" (single_packet fell back: {fallback})" if fallback else "")
                    + f": release spread {spread:.3f} ms across {dispatch['sent']}/"
                    f"{dispatch['copies']} copies (first to last final-byte write on "
                    f"{dispatch.get('connections', 0)} pre-opened connection(s)); last response "
                    f"at {last} ms after release")
        return (f"dispatch spread {spread:.3f} ms across {dispatch['sent']}/{dispatch['copies']} "
                f"sends released together after preparation (send start = transport call "
                f"entry; last response at {last} ms after release)")

    def _is_email_race(self, exchange: HttpExchange) -> bool:
        if not (self.target_email and self.mailbox_url and self.run_context):
            return False
        if (exchange.method or "GET").upper() not in ("POST", "PUT", "PATCH"):
            return False
        return any(k.lower() == "email" for k, _ in parse_qsl(
            exchange.request_body or "", keep_blank_values=True))

    async def _validate_email_race(self, finding: Finding,
                                   exchange: HttpExchange) -> ValidationResult:
        """Prove a single-endpoint email race with an independent readback.

        Two fresh values are submitted concurrently: an operator-declared target
        address and a controlled address at an operator-declared mailbox.  A
        confirmation link received by the controlled mailbox is followed, then
        the authenticated account page is read back.  Confirmation requires that
        the account contains the *target* address, so ordinary repeatable 200s and
        an ordinary controlled-address confirmation are both negative controls.
        """
        race = self._email_race_setup(finding, exchange)
        if isinstance(race, ValidationResult):
            return race
        for _ in range(race.rounds):
            confirmed = await self._email_race_round(race)
            if confirmed is not None:
                return confirmed

        if race.failures.failures:
            return race.failures.result(self.get_name(), finding.vulnerability_class, "Email race")
        return attach_guardrail(ValidationResult(
            validator=self.get_name(), status="not_confirmed",
            finding_class=finding.vulnerability_class, confidence=0.1,
            summary=("Bounded concurrent email changes did not produce a controlled-mailbox "
                     "confirmation whose account readback contained the target address."),
            evidence=(f"Tried {race.sent_pairs} request pair(s); no target-address readback."
                      + race.spread_note()),
            raw_output=race.raw(pairs=race.sent_pairs, readback=False,
                                pair_spread_ms=race.pair_spreads)), race.unpaid,
            f"{self.email_race_rounds - race.rounds} more pair(s)")

    def _email_race_setup(self, finding: Finding,
                          exchange: HttpExchange) -> _EmailRace | ValidationResult:
        """The session, controlled address and account page the rounds share; or the skip/block result."""
        from .transport import bind_session

        pairs = parse_qsl(exchange.request_body or "", keep_blank_values=True)
        if not any(k.lower() == "email" for k, _ in pairs):
            return ValidationResult(
                validator=self.get_name(), status="skipped",
                finding_class=finding.vulnerability_class, confidence=0.0,
                summary="No email field was present in the request.",
                evidence="", raw_output="[]")

        gate = self.run_context.gate
        decision = gate.authorize_burst(
            validator_name=self.get_name(), method=exchange.method, url=exchange.url,
            requested_burst_size=2, body=exchange.request_body)
        if not decision.allowed or decision.allowed_burst_size < 2:
            return ValidationResult(
                validator=self.get_name(), status="blocked",
                finding_class=finding.vulnerability_class, confidence=0.0,
                summary=f"Blocked by safety gate: {decision.reason}",
                evidence="", raw_output="[]", guardrail=burst_guardrail(decision, 2))

        # Each pair is two writes: as many pairs as the finding's ceiling pays for.
        run, case_ref, method = self.run_context, case_of(finding), exchange.method or "POST"
        short = write_shortfall(run, self.name, case_ref, method, 2, "one pair of email changes")
        if short is not None:
            return self._unpaid(finding, short)
        pairs_paid, _ = within_ceiling(run, self.name, case_ref, method,
                                       [("pair", n) for n in range(self.email_race_rounds)], lambda n: 2 * n)
        unpaid = (None if len(pairs_paid) == self.email_race_rounds else ceiling_guardrail(
            run.gate, case_ref, self.name, 2 * self.email_race_rounds).to_dict())

        headers = {k: v for k, v in (exchange.request_headers or {}).items()
                   if k.lower() not in ("content-length", "host")}
        headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
        session_ref, request_headers = bind_session(self.run_context, headers)
        executor = self.run_context.executor()
        mailbox_host = urlsplit(self.mailbox_url).hostname or ""
        controlled = f"race-{uuid.uuid4().hex[:12]}@{mailbox_host}"
        account_url = urljoin(exchange.url, "/my-account")
        return _EmailRace(finding, exchange, executor, session_ref, request_headers, mailbox_host,
                          controlled, account_url, list(pairs), rounds=len(pairs_paid), unpaid=unpaid,
                          failures=SendFailures(case_ref=case_ref))

    async def _email_execute(self, race: _EmailRace, request, **kwargs):
        """One send, counted in the race's failures; a raised send answers ok=False."""
        race.failures.attempted += 1
        label = SendFailures.label(request.method, request.url)
        try:
            result = await race.executor.execute(request, case_ref=race.failures.case_ref, **kwargs)
        except Exception as e:  # boundary: error recorded in failures; answer ok=False
            race.failures.exception(label, e)
            from types import SimpleNamespace
            return SimpleNamespace(ok=False, body="")
        race.failures.outcome(label, result)
        return result

    def _email_prepare_change(self, race: _EmailRace, email_value: str):
        """The email-change send for `email_value`, built before the shared release."""
        from harness.run_context import TypedRequest
        exchange = race.exchange
        # Build the typed request before the shared release.
        typed = TypedRequest(exchange.method, exchange.url,
                             headers=race.request_headers, body=race.body_for(email_value))

        async def send():
            return await self._email_execute(
                race, typed, capability=self.get_name(), session_ref=race.session_ref)
        setattr(send, "prepared", (typed, race.session_ref))
        return send

    async def _email_fetch(self, race: _EmailRace, url: str, *, bound: bool = False):
        """A GET, in the request's session when `bound`, else with no credentials."""
        from harness.run_context import TypedRequest
        return await self._email_execute(
            race, TypedRequest("GET", url, headers=race.request_headers if bound else {}),
            capability=self.get_name(), session_ref=race.session_ref if bound else None)

    async def _email_race_round(self, race: _EmailRace) -> ValidationResult | None:
        """One fresh form, one concurrent pair, then the mailbox's confirmation links followed."""
        await self._email_refresh_form(race)
        responses, dispatch = await self._release(
            [self._email_prepare_change(race, self.target_email),
             self._email_prepare_change(race, race.controlled)], race.answered,
            case_ref=race.failures.case_ref)
        race.pair_spreads.append(dispatch["spread_ms"])
        if dispatch.get("mode") in ("last_byte", "single_packet"):
            race.pair_sync.append({k: dispatch.get(k) for k in (
                "mode", "requested_mode", "fallback", "spread_ms", "release_ms", "complete_ms")})
        race.sent_pairs += 1
        if not any(r is not None and getattr(r, "ok", False)
                   for r in responses):
            return None
        pages = await self._email_mailbox_pages(race)
        if pages is None:
            return None
        return await self._email_follow_confirmations(race, self._email_confirmation_links(race, pages))

    async def _email_refresh_form(self, race: _EmailRace) -> None:
        """Stateful feature crawling submitted this form once to capture its
        shape, so its anti-CSRF value may already be spent.  Mint a fresh
        session-bound form immediately before every pair."""
        exchange = race.exchange
        form_page = await self._email_fetch(race, race.account_url, bound=True)
        if form_page.ok:
            from harness.feature_workflow import extract_forms
            wanted_path = urlsplit(exchange.url).path
            form = next((f for f in extract_forms(form_page.body or "", race.account_url)
                         if urlsplit(f.action).path == wanted_path
                         and f.method.upper() == (exchange.method or "POST").upper()), None)
            if form is not None:
                fresh_pairs = parse_qsl(form.body(), keep_blank_values=True)
                if any(k.lower() == "email" for k, _ in fresh_pairs):
                    race.current_pairs = fresh_pairs

    async def _email_mailbox_pages(self, race: _EmailRace) -> list[tuple[Any, str]] | None:
        """The mailbox page and each new same-host message it links; None when the mailbox did not answer."""
        mailbox = await self._email_fetch(race, self.mailbox_url)
        if not mailbox.ok:
            return None
        pages = [(self.mailbox_url, mailbox.body or "")]
        for link in _links_from(self.mailbox_url, mailbox.body or ""):
            if urlsplit(link).hostname == race.mailbox_host and link not in race.seen_links:
                race.seen_links.add(link)
                message = await self._email_fetch(race, link)
                if message.ok:
                    pages.append((link, message.body or ""))
        return pages

    def _email_confirmation_links(self, race: _EmailRace, pages: list[tuple[Any, str]]) -> list[str]:
        """The application's confirm/change-email links on the pages that name the controlled address."""
        confirmation_links: list[str] = []
        app_host = urlsplit(race.exchange.url).hostname
        for page_url, text in pages:
            if race.controlled.lower() not in text.lower() and page_url != self.mailbox_url:
                continue
            for link in _links_from(page_url, text):
                if (urlsplit(link).hostname == app_host
                        and ("confirm" in link.lower()
                             or "change-email" in link.lower())):
                    confirmation_links.append(link)
        return confirmation_links

    async def _email_follow_confirmations(self, race: _EmailRace,
                                          confirmation_links: list[str]) -> ValidationResult | None:
        """Follow each new link, then read the account back: confirmed when it shows the target address."""
        for link in confirmation_links:
            if link in race.seen_links:
                continue
            race.seen_links.add(link)
            await self._email_fetch(race, link, bound=True)
            readback = await self._email_fetch(race, race.account_url, bound=True)
            visible = html.unescape(re.sub(r"<[^>]+>", " ", readback.body or ""))
            visible = " ".join(visible.lower().split())
            target_is_current = (
                f"your email is: {self.target_email.lower()}" in visible)
            if readback.ok and target_is_current:
                return ValidationResult(
                    validator=self.get_name(), status="confirmed",
                    finding_class=race.finding.vulnerability_class, confidence=0.95,
                    summary=("Concurrent email changes crossed their validation state: "
                             "a link delivered to the controlled mailbox changed the "
                             "authenticated account to the independently declared target address."),
                    evidence=(f"Independent account readback contained target address after "
                              f"{race.sent_pairs} bounded request pair(s); mailbox/token values redacted."
                              + race.spread_note()),
                    raw_output=race.raw(pairs=race.sent_pairs, readback=True,
                                        controlled_mailbox="[REDACTED]",
                                        pair_spread_ms=race.pair_spreads))
        return None
