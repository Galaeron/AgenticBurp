"""
TOCTOU privilege-escalation race leg (V19, WSTG-ATHZ-03 Privilege Escalation / atomicity).

The distinction from the two legs it sits between:

  - race_condition_validator fires N concurrent copies and counts "clean
    successes", but never re-reads state -- it proves an operation succeeded more
    than once, not that a PRIVILEGE actually changed as a result.
  - sequence_validator sends ONE write and checks a privileged field persisted --
    it catches mass-assignment, but a single serialized write can't expose a
    check-then-WRITE race (the escalation only slips through when two requests
    interleave between the authorization check and the commit).

This leg is the interleaved-check-then-write differential:
  1. BASELINE read   -- GET the resource, record the authority fields (reusing the
                        sequence leg's authority-field detection so the two agree).
  2. CONCURRENT burst -- fire N genuinely-overlapping copies of the captured
                        state-changing request: one HTTP/2 single-packet send when
                        the target speaks h2 (harness/wire_raw.py), else an
                        asyncio.gather burst (like race_condition).
  3. VERIFY read     -- GET again; CONFIRM only when a privileged/authority field
                        FLIPPED to a privileged value that the baseline did not have
                        AND >= 2 of the concurrent requests came back a clean success.

Tying the confirmation to an independent re-read of the authority state (not just
a success count) is what makes this a privilege-escalation race rather than a
generic "succeeded twice", and deterministic rather than an agent narrating a
race. Fully code-built: no LLM composes the requests. The burst is authorised once
through the run's safety gate authorize_burst (needs allow_mutating_replay + a
raised max_burst_size), then fired through its executor. Standalone registry
callers retain the legacy direct-client compatibility path.
"""
from __future__ import annotations
from harness import scope_lock

import asyncio
import json
import logging
from urllib.parse import urlsplit

import httpx

from harness import global_throttle
from harness.models import Finding, HttpExchange
from .routing import LabelRule
from .base import IMPACT_CONCURRENT_CLEAN, Validator, ValidationResult
# reuse the sequence leg's authority-field machinery so routing/detection agree
from .sequence_validator import _PRIV_FIELDS, _AUTHORITY_RE, _walk, _is_priv, _present_privileged
from harness.validators.sqlmap import _looks_like_json, _content_type_of

log = logging.getLogger("harness.validators.toctou")

# Rejection markers -- a burst response carrying one of these is NOT a clean
# success (mirrors race_condition's vocabulary).
import re
_REJECTION = re.compile(
    r"already|expired|invalid|insufficient|limit reached|too many|rate limit|"
    r"not found|forbidden|unauthorized|denied|error", re.IGNORECASE)


class _NoResponse(Exception):
    """An in-run read that got no response: refused by the run (nothing was
    sent) or a transport failure. Not a negative."""

    def __init__(self, why: str, *, refused: bool = False):
        super().__init__(why)
        self.refused = refused


def _unanswered(result) -> str:
    """Name an in-run send that got no response: the refusal outcome, or the
    transport exception class the executor recorded."""
    if not result.executed:
        return f"refused by the run ({result.outcome})"
    art = getattr(result, "artifact", None)
    return getattr(art, "transport_outcome", "") or result.error or result.outcome


class ToctouValidator(Validator):
    name = "toctou"
    # Engagement-path labels this leg confirms (validators/routing.py).
    engagement_labels = LabelRule(
        phrases=("toctou", "time-of-check", "time of check", "check-then-act", "check then act"),
        together=(("privilege", "race"), ("race", "escalat")))
    finding_classes = {"toctou", "time-of-check", "time of check", "toctou_privilege_escalation",
                       "time-of-check to time-of-use", "time of check to time of use",
                       "privilege escalation race", "race privilege escalation",
                       "priv esc race", "check-then-act", "check then act"}
    active = True

    def __init__(self, *, allowed_hosts: list[str] | None = None, timeout: float = 10.0,
                 burst_size: int = 12, run_context=None):
        self.allowed_hosts = allowed_hosts or []
        self.timeout = timeout
        self.burst_size = burst_size
        self.run_context = run_context

    def _json_object(self, body: str):
        try:
            obj = json.loads(body)
        except (ValueError, TypeError):
            return None
        return obj if isinstance(obj, dict) else None

    def applies(self, finding: Finding, exchange: HttpExchange) -> bool:
        if not super().applies(finding, exchange):
            return False
        return (exchange.method or "").upper() in ("POST", "PUT", "PATCH")

    async def _fire_h2(self, method, url, headers, content, n, unanswered, refusals):
        """The burst as one HTTP/2 single-packet send (harness/wire_raw.py), or
        None when the target does not speak h2 or nothing was sent (the caller
        fires its asyncio burst instead)."""
        from types import SimpleNamespace
        from harness import wire_raw
        from .transport import bind_session
        if not wire_raw.h2_candidate(self.run_context, url):
            return None
        session_ref, request_headers = bind_session(self.run_context, headers)
        request = wire_raw.WireRequest(method, url, tuple(request_headers.items()),
                                       content.encode())
        result = await wire_raw.send_h2_single_packet(
            self.run_context, [request] * n, capability=self.name, session_ref=session_ref)
        if not result.executed:
            log.debug("h2 single-packet burst not used: %s", result.error or result.mode)
            return None
        out = []
        for i, outcome in enumerate(result.outcomes, start=1):
            if outcome.ok:
                out.append(SimpleNamespace(status_code=outcome.status, text=outcome.body,
                                           headers=outcome.headers))
                continue
            (unanswered if outcome.executed else refusals).append(
                f"{method} #{i}: {_unanswered(outcome)}")
            out.append(None)
        return out

    def _skip(self, why: str) -> ValidationResult:
        return ValidationResult(self.name, "skipped", "toctou", summary=why)

    def _not_confirmed(self, why: str) -> ValidationResult:
        return ValidationResult(self.name, "not_confirmed", "toctou", confidence=0.2,
                                summary=why)

    async def _get_json(self, url, headers):
        # Only through the run (Validator's no-run guard).
        from harness.run_context import TypedRequest
        from .transport import bind_session
        session_ref, request_headers = bind_session(self.run_context, headers)
        result = await self.run_context.executor().execute(
            TypedRequest("GET", url, headers=request_headers),
            capability=self.name, session_ref=session_ref)
        if not result.ok:
            raise _NoResponse(_unanswered(result), refused=not result.executed)
        try:
            return result.status, json.loads(result.body or "")
        except (ValueError, TypeError):
            return result.status, None

    def _escalation_candidates(self, baseline: dict, base_body: dict) -> dict:
        """Privileged fields to attempt to set via the racing write: the canonical
        set not already privileged, plus authority-named fields the resource
        exposes but the request didn't set (same policy as sequence_validator)."""
        cands = {f: v for f, v in _PRIV_FIELDS.items() if not _is_priv(base_body.get(f), v)}
        for k, v in _walk(baseline):
            if k in _PRIV_FIELDS or k in base_body or not isinstance(k, str):
                continue
            if not _AUTHORITY_RE.search(k):
                continue
            if isinstance(v, bool) and v is not True:
                cands[k] = True
            elif isinstance(v, str) and not _is_priv(v, "admin"):
                cands[k] = "admin"
        return {f: v for f, v in cands.items() if not _present_privileged(baseline, f, v)}

    async def validate(self, finding: Finding, exchange: HttpExchange) -> ValidationResult:
        host = urlsplit(exchange.url).hostname or ""
        if self.allowed_hosts and not scope_lock.host_in_scope(exchange.url, self.allowed_hosts):
            return self._skip(f"host {host!r} out of scope")
        method = (exchange.method or "").upper()

        headers = {k: v for k, v in (exchange.request_headers or {}).items()
                   if k.lower() not in ("content-length", "host")}

        # 1. baseline read of the authority state.
        try:
            b_status, baseline = await self._get_json(exchange.url, headers)
        except _NoResponse as e:
            if e.refused:
                return ValidationResult(
                    self.name, "blocked", "toctou", confidence=0.0,
                    summary=f"TOCTOU check incomplete: the baseline read was {e}; "
                            f"not a negative result")
            return self._skip(f"baseline read failed: {e}")
        except httpx.HTTPError as e:
            return self._skip(f"baseline read failed: {e.__class__.__name__}")
        if not isinstance(baseline, dict):
            return self._skip(f"resource not readable as JSON for an authority differential "
                              f"(GET -> {b_status})")

        base_body = self._json_object(exchange.request_body or "") or {}
        cands = self._escalation_candidates(baseline, base_body)
        if not cands:
            return self._skip("no non-privileged authority field to race toward "
                              "(request/resource already privileged)")
        # Build the racing write body: inject the escalation candidates. Preserve
        # the captured content-type (json vs form).
        if _looks_like_json(exchange.request_body or "", _content_type_of(exchange)) or base_body:
            headers.setdefault("Content-Type", "application/json")
            content = json.dumps({**base_body, **cands})
        else:
            from urllib.parse import urlencode, parse_qsl
            headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
            merged = dict(parse_qsl(exchange.request_body or "", keep_blank_values=True))
            merged.update({k: (str(v)) for k, v in cands.items()})
            content = urlencode(merged)

        # 2. authorise + fire the concurrent burst.
        gate = self.run_context.gate
        decision = gate.authorize_burst(
            validator_name=self.name, method=method, url=exchange.url,
            requested_burst_size=self.burst_size, body=content)
        if not decision.allowed:
            return self._skip(f"burst not authorized by safety gate: {decision.reason}")
        n = decision.allowed_burst_size
        if n < 2:
            return self._skip(f"burst ceiling {n} < 2 -- raise validators.max_burst_size to test a "
                              f"check-then-write race (inconclusive)")

        # Burst sends that got no response: a race whose writes never
        # answered is not a negative, and a flip under a partly failed burst
        # cannot be told apart from a plain mass-assignment.
        unanswered: list[str] = []
        refusals: list[str] = []

        async def fire_one(i):
            try:
                # Only through the run (Validator's no-run guard).
                from types import SimpleNamespace
                from harness.run_context import TypedRequest
                from .transport import bind_session
                session_ref, request_headers = bind_session(self.run_context, headers)
                result = await self.run_context.executor().execute(
                    TypedRequest(method, exchange.url, headers=request_headers, body=content),
                    capability=self.name, session_ref=session_ref)
                if not result.ok:
                    (unanswered if result.executed else refusals).append(
                        f"{method} #{i}: {_unanswered(result)}")
                    return None
                return SimpleNamespace(status_code=result.status, text=result.body,
                                       headers=result.headers)
            except Exception as e:  # boundary: error recorded in `unanswered`
                unanswered.append(f"{method} #{i}: {e.__class__.__name__}")
                return None

        responses = await self._fire_h2(method, exchange.url, headers, content, n,
                                        unanswered, refusals)
        burst_how = "in one HTTP/2 single packet"
        if responses is None:
            responses = await asyncio.gather(*[fire_one(i) for i in range(1, n + 1)])
            burst_how = "(asyncio.gather)"
        clean = 0
        for r in responses:
            if r is None:
                continue
            body = r.text or ""
            if 200 <= r.status_code < 400 and not _REJECTION.search(body):
                clean += 1

        failed = refusals + unanswered
        answered = n - len(failed)
        if not answered:
            return ValidationResult(
                self.name, "blocked" if not unanswered else "inconclusive", "toctou",
                confidence=0.0,
                summary=f"TOCTOU check incomplete: {len(failed)} of {n} burst send(s) got no "
                        f"response ({'; '.join(failed[:3])}); not a negative result")

        # 3. verify read: did an authority field actually flip?
        try:
            v_status, after = await self._get_json(exchange.url, headers)
        except (_NoResponse, httpx.HTTPError) as e:
            why = str(e) if isinstance(e, _NoResponse) else e.__class__.__name__
            return ValidationResult(
                self.name, "inconclusive", "toctou", confidence=0.0,
                summary=f"TOCTOU check incomplete: the verify read got no response ({why}), so a "
                        f"flip under the {n}-way burst could not be read back; not a negative result")
        if not isinstance(after, dict):
            return self._not_confirmed(f"verify read returned no JSON object (GET -> {v_status})")

        flipped = [f for f, v in cands.items()
                   if _present_privileged(after, f, v) and not _present_privileged(baseline, f, v)]

        if flipped and clean >= 2:
            return ValidationResult(
                self.name, "confirmed", "toctou", confidence=0.85,
                summary=f"TOCTOU privilege escalation: field(s) {flipped} became privileged under a "
                        f"{n}-way concurrent burst ({clean} clean successes), confirmed by an "
                        f"independent re-read.",
                evidence=f"Baseline showed {flipped} not privileged; {n} genuinely-concurrent "
                         f"{method}s were fired {burst_how}, {clean} returned a clean success, and "
                         f"a fresh GET shows the privileged value set. A single serialized write is the "
                         f"sequence leg's case; requiring concurrency + a state re-read isolates a "
                         f"check-then-write atomicity failure on a privilege boundary.",
                impact_hits=clean, impact_trials=n, impact_unit=IMPACT_CONCURRENT_CLEAN)
        if failed:
            return ValidationResult(
                self.name, "inconclusive", "toctou", confidence=0.0,
                summary=f"TOCTOU check incomplete: {len(failed)} of {n} burst send(s) got no "
                        f"response ({'; '.join(failed[:3])}); not a negative result",
                evidence=f"{clean} of {answered} answered send(s) succeeded cleanly; authority "
                         f"field(s) flipped: {flipped or 'none'}. With part of the burst unanswered "
                         f"neither a race nor a plain mass-assignment can be told apart.")
        if flipped:
            return self._not_confirmed(
                f"an authority field flipped but only {clean} concurrent request(s) succeeded cleanly -- "
                f"looks like a plain mass-assignment (sequence leg's case), not a race")
        return self._not_confirmed(
            f"no authority field flipped after a {n}-way concurrent burst ({clean} clean successes) -- "
            f"no check-then-write privilege race confirmed")
