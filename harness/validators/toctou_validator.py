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
                        state-changing request (asyncio.gather, like race_condition;
                        with transport.burst_sync last_byte / single_packet, one
                        synchronised TargetTransport.execute_burst whose mode and
                        release spread go into the evidence and raw output).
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
from harness import guardrails, scope_lock

import asyncio
import json
import logging
from urllib.parse import urlsplit

import httpx

from harness import global_throttle
from harness.intermediary_block import throttled
from harness.models import Finding, HttpExchange
from harness.safety_gate import get_default_gate
from .base import Validator, ValidationResult
from . import effects as fx
from .send_failures import burst_guardrail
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
    sent) or a transport failure. Not a negative (RV-P P5)."""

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
    finding_classes = {"toctou", "time-of-check", "time of check", "toctou_privilege_escalation",
                       "time-of-check to time-of-use", "time of check to time of use",
                       "privilege escalation race", "race privilege escalation",
                       "priv esc race", "check-then-act", "check then act"}
    active = True
    effects = frozenset({fx.READS, fx.WRITES, fx.USES_CREDENTIALS, fx.BURST})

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

    def _skip(self, why: str, guardrail=None) -> ValidationResult:
        return ValidationResult(self.name, "skipped", "toctou", summary=why, guardrail=guardrail)

    def _not_confirmed(self, why: str) -> ValidationResult:
        return ValidationResult(self.name, "not_confirmed", "toctou", confidence=0.2,
                                confirmed=False, summary=why)

    async def _get_json(self, url, headers):
        if self.run_context is not None:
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
        await global_throttle.acquire()
        async with httpx.AsyncClient(timeout=self.timeout, follow_redirects=False,
                                     verify=False) as client:
            resp = await client.request("GET", url, headers=headers or None)
        try:
            return resp.status_code, json.loads(resp.text or "")
        except (ValueError, TypeError):
            return resp.status_code, None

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
            return self._skip(f"host {host!r} out of scope", guardrails.make("scope").to_dict())
        method = (exchange.method or "").upper()

        headers = {k: v for k, v in (exchange.request_headers or {}).items()
                   if k.lower() not in ("content-length", "host")}

        # 1. baseline read of the authority state.
        try:
            b_status, baseline = await self._get_json(exchange.url, headers)
        except _NoResponse as e:
            if e.refused:
                return ValidationResult(
                    self.name, "blocked", "toctou", confidence=0.0, confirmed=False,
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
        gate = self.run_context.gate if self.run_context is not None else get_default_gate()
        decision = gate.authorize_burst(
            validator_name=self.name, method=method, url=exchange.url,
            requested_burst_size=self.burst_size, body=content)
        if not decision.allowed:
            return self._skip(f"burst not authorized by safety gate: {decision.reason}",
                              burst_guardrail(decision, self.burst_size))
        n = decision.allowed_burst_size
        if n < 2:
            return self._skip(f"burst ceiling {n} < 2 -- raise validators.max_burst_size to test a "
                              f"check-then-write race (inconclusive)", burst_guardrail(decision, self.burst_size))

        # Burst sends that got no response (RV-P P5): a race whose writes never
        # answered is not a negative, and a flip under a partly failed burst
        # cannot be told apart from a plain mass-assignment.
        unanswered: list[str] = []
        refusals: list[str] = []

        async def fire_one(i):
            try:
                if self.run_context is not None:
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
                await global_throttle.acquire()
                async with httpx.AsyncClient(timeout=self.timeout, follow_redirects=False,
                                             verify=False) as client:
                    return await client.request(method, exchange.url, headers=headers,
                                                content=content.encode())
            except Exception as e:
                unanswered.append(f"{method} #{i}: {e.__class__.__name__}")
                return None

        from harness import transport_burst
        sync = transport_burst.mode_for(self.run_context) if self.run_context is not None \
            else transport_burst.GATHER
        dispatch = None
        if sync == transport_burst.GATHER:
            responses = await asyncio.gather(*[fire_one(i) for i in range(1, n + 1)])
        else:
            responses, dispatch = await self._synchronised(method, exchange.url, headers, content,
                                                           n, sync, unanswered, refusals)
        clean = 0
        for i, r in enumerate(responses, 1):
            if r is None:
                continue
            if throttled(r.status_code):   # FIX-429: the rate limiter answered, not the application
                unanswered.append(f"#{i}: {throttled(r.status_code)}")
                continue
            body = r.text or ""
            if 200 <= r.status_code < 400 and not _REJECTION.search(body):
                clean += 1

        failed = refusals + unanswered
        answered = n - len(failed)
        if not answered:
            return ValidationResult(
                self.name, "blocked" if not unanswered else "inconclusive", "toctou",
                confidence=0.0, confirmed=False,
                summary=f"TOCTOU check incomplete: {len(failed)} of {n} burst send(s) got no "
                        f"response ({'; '.join(failed[:3])}); not a negative result")

        # 3. verify read: did an authority field actually flip?
        try:
            v_status, after = await self._get_json(exchange.url, headers)
        except (_NoResponse, httpx.HTTPError) as e:
            why = str(e) if isinstance(e, _NoResponse) else e.__class__.__name__
            return ValidationResult(
                self.name, "inconclusive", "toctou", confidence=0.0, confirmed=False,
                summary=f"TOCTOU check incomplete: the verify read got no response ({why}), so a "
                        f"flip under the {n}-way burst could not be read back; not a negative result")
        if not isinstance(after, dict):
            return self._not_confirmed(f"verify read returned no JSON object (GET -> {v_status})")

        flipped = [f for f, v in cands.items()
                   if _present_privileged(after, f, v) and not _present_privileged(baseline, f, v)]

        sync_note = self._sync_note(dispatch)
        if flipped and clean >= 2:
            return self._with_sync(dispatch, sync_note, ValidationResult(
                self.name, "confirmed", "toctou", confidence=0.85, confirmed=True,
                summary=f"TOCTOU privilege escalation: field(s) {flipped} became privileged under a "
                        f"{n}-way concurrent burst ({clean} clean successes), confirmed by an "
                        f"independent re-read.",
                evidence=f"Baseline showed {flipped} not privileged; {n} genuinely-concurrent "
                         f"{method}s were fired (asyncio.gather), {clean} returned a clean success, and "
                         f"a fresh GET shows the privileged value set. A single serialized write is the "
                         f"sequence leg's case; requiring concurrency + a state re-read isolates a "
                         f"check-then-write atomicity failure on a privilege boundary."))
        if failed:
            return self._with_sync(dispatch, sync_note, ValidationResult(
                self.name, "inconclusive", "toctou", confidence=0.0, confirmed=False,
                summary=f"TOCTOU check incomplete: {len(failed)} of {n} burst send(s) got no "
                        f"response ({'; '.join(failed[:3])}); not a negative result",
                evidence=f"{clean} of {answered} answered send(s) succeeded cleanly; authority "
                         f"field(s) flipped: {flipped or 'none'}. With part of the burst unanswered "
                         f"neither a race nor a plain mass-assignment can be told apart."))
        if flipped:
            return self._with_sync(dispatch, sync_note, self._not_confirmed(
                f"an authority field flipped but only {clean} concurrent request(s) succeeded cleanly -- "
                f"looks like a plain mass-assignment (sequence leg's case), not a race"))
        return self._with_sync(dispatch, sync_note, self._not_confirmed(
            f"no authority field flipped after a {n}-way concurrent burst ({clean} clean successes) -- "
            f"no check-then-write privilege race confirmed"))

    async def _synchronised(self, method, url, headers, content, n, sync, unanswered, refusals):
        """The burst as one TargetTransport.execute_burst (transport.burst_sync last_byte /
        single_packet): N copies admitted by the transport's policy, then released
        together. Returns (responses, dispatch record) shaped like the gather path."""
        from types import SimpleNamespace
        from harness.run_context import TypedRequest
        from .transport import bind_session
        prepared = [bind_session(self.run_context, headers) for _ in range(n)]
        outcomes = await self.run_context.executor().execute_burst(
            [TypedRequest(method, url, headers=hdrs, body=content) for _ref, hdrs in prepared],
            capability=self.name, session_refs=[ref for ref, _hdrs in prepared], sync=sync)
        responses = []
        for i, result in enumerate(outcomes, start=1):
            if not result.ok:
                (unanswered if result.executed else refusals).append(
                    f"{method} #{i}: {_unanswered(result)}")
                responses.append(None)
            else:
                responses.append(SimpleNamespace(status_code=result.status, text=result.body,
                                                 headers=result.headers))
        return responses, outcomes.dispatch

    @staticmethod
    def _sync_note(dispatch) -> str:
        if not dispatch:
            return ""
        fallback = dispatch.get("fallback") or ""
        spread = dispatch.get("spread_ms")
        return (f" Burst sent with burst_sync {dispatch.get('mode')}"
                + (f" (single_packet fell back: {fallback})" if fallback else "")
                + (f": release spread {spread:.3f} ms (first to last final-byte write) across "
                   f"{dispatch.get('sent', 0)}/{dispatch.get('copies', 0)} copies."
                   if spread is not None else ": no copy was released."))

    @staticmethod
    def _with_sync(dispatch, note: str, result: ValidationResult) -> ValidationResult:
        """`result` with the synchronised burst's record (nothing added under gather)."""
        if dispatch:
            result.evidence = (result.evidence or "") + note
            result.raw_output = str({"dispatch": dispatch})
        return result
