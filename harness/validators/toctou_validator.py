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
  2. SINGLE write    -- the racing write once, alone, then a read. A field that flips
                        now needs no race: reported as such, and no burst is sent.
                        It is one of the copies max_burst_size allows.
  3. CONCURRENT burst -- fire N genuinely-overlapping copies of the captured
                        state-changing request: one HTTP/2 single-packet send when
                        the target speaks h2 (harness/wire_raw.py), else an
                        asyncio.gather burst (like race_condition).
  4. VERIFY read     -- GET again; CONFIRM only when a privileged/authority field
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
from harness import guardrails, origin_quiet, scope_lock

import asyncio
import json
import logging
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx

from harness import global_throttle
from harness.intermediary_block import throttled
from harness.models import Finding, HttpExchange
from . import effects as fx
from .send_failures import burst_guardrail, case_of, planned_burst, write_shortfall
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


@dataclass
class _Race:
    """One check-then-write race: the captured write, its racing body and the burst's misses."""
    exchange: HttpExchange
    method: str
    headers: dict
    baseline: dict
    cands: dict
    content: str
    n: int = 0
    case_ref: str = ""     # the finding its writes count against
    # Burst sends that got no response: a race whose writes never
    # answered is not a negative, and a flip under a partly failed burst
    # cannot be told apart from a plain mass-assignment.
    unanswered: list[str] = field(default_factory=list)
    refusals: list[str] = field(default_factory=list)
    dispatch: Any = None   # the synchronised burst's record (transport.burst_sync); None under gather


def _racing_body(exchange: HttpExchange, headers: dict, base_body: dict, cands: dict) -> str:
    """The racing write body: the escalation candidates injected, in the captured
    content type (json vs form); sets that Content-Type on headers when absent."""
    if _looks_like_json(exchange.request_body or "", _content_type_of(exchange)) or base_body:
        headers.setdefault("Content-Type", "application/json")
        return json.dumps({**base_body, **cands})
    from urllib.parse import urlencode, parse_qsl
    headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
    merged = dict(parse_qsl(exchange.request_body or "", keep_blank_values=True))
    merged.update({k: (str(v)) for k, v in cands.items()})
    return urlencode(merged)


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

    async def _fire_h2(self, method, url, headers, content, n, unanswered, refusals, case_ref=""):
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
            self.run_context, [request] * n, capability=self.name, session_ref=session_ref, case_ref=case_ref)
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

    def _skip(self, why: str, guardrail=None) -> ValidationResult:
        return ValidationResult(self.name, "skipped", "toctou", summary=why, guardrail=guardrail)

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
            return self._skip(f"host {host!r} out of scope", guardrails.make("scope").to_dict())
        method = (exchange.method or "").upper()

        headers = {k: v for k, v in (exchange.request_headers or {}).items()
                   if k.lower() not in ("content-length", "host")}

        # The single write and the burst after it, before the first request.
        copies = planned_burst(self.run_context, self.burst_size)
        short = write_shortfall(self.run_context, self.name, case_of(finding), method, copies,
                                f"one single write and a burst of {copies - 1}")
        if short is not None:
            return self._skip(short[0], short[1].to_dict())

        # 1. baseline read of the authority state.
        baseline = await self._race_baseline(exchange, headers)
        if isinstance(baseline, ValidationResult):
            return baseline
        base_body = self._json_object(exchange.request_body or "") or {}
        cands = self._escalation_candidates(baseline, base_body)
        if not cands:
            return self._skip("no non-privileged authority field to race toward "
                              "(request/resource already privileged)")
        race = _Race(exchange, method, headers, baseline, cands,
                     _racing_body(exchange, headers, base_body, cands), case_ref=case_of(finding))

        # 2. authorise + fire the concurrent burst.
        refused = self._race_authorize(race)
        if refused is not None:
            return refused
        single = await self._race_single_write(race)
        if single is not None:
            return single
        responses, burst_how = await self._race_burst(race)
        clean = self._race_clean(race, responses)
        failed = race.refusals + race.unanswered
        if not race.n - len(failed):
            return ValidationResult(
                self.name, "blocked" if not race.unanswered else "inconclusive", "toctou",
                confidence=0.0,
                summary=f"TOCTOU check incomplete: {len(failed)} of {race.n} burst send(s) got no "
                        f"response ({'; '.join(failed[:3])}); not a negative result")

        # 3. verify read: did an authority field actually flip?
        after = await self._race_verify(race)
        if isinstance(after, ValidationResult):
            return after
        return self._race_verdict(race, after, clean, burst_how)

    async def _race_baseline(self, exchange: HttpExchange, headers: dict):
        """The baseline authority state (a JSON object), or the skip/blocked result."""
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
        return baseline

    def _race_authorize(self, race: _Race) -> ValidationResult | None:
        """Authorise the burst once through the safety gate; sets race.n, or returns the skip."""
        gate = self.run_context.gate
        decision = gate.authorize_burst(
            validator_name=self.name, method=race.method, url=race.exchange.url,
            requested_burst_size=self.burst_size, body=race.content)
        if not decision.allowed:
            return self._skip(f"burst not authorized by safety gate: {decision.reason}",
                              burst_guardrail(decision, self.burst_size))
        race.n = n = decision.allowed_burst_size
        if n < 3:
            return self._skip(f"burst ceiling {n} < 3 leaves no room for one single write and a burst of two "
                              f"after it -- raise validators.max_burst_size to test a check-then-write race "
                              f"(inconclusive)", burst_guardrail(decision, self.burst_size))
        race.n = n - 1   # the single write is one of the allowed copies
        return None

    async def _race_single_write(self, race: _Race) -> ValidationResult | None:
        """The racing write once, alone, then a read. None when the authority fields
        stayed: only then can a burst show that concurrency makes the difference."""
        response = await self._race_fire_one(race, 0)
        failed = race.refusals + race.unanswered
        limited = throttled(response.status_code) if response is not None else ""
        if response is None or limited:
            return ValidationResult(
                self.name, "blocked" if race.refusals else "inconclusive", "toctou", confidence=0.0,
                summary=f"TOCTOU check incomplete: the single write before the burst got no answer from the "
                        f"application ({limited or '; '.join(failed)}); no burst was sent; not a negative result")
        after = await self._race_verify(race, "a flip under the single write")
        if isinstance(after, ValidationResult):
            return after
        flipped = self._flipped(race, after)
        if not flipped:
            return None
        return self._not_confirmed(
            f"a single {race.method} already made field(s) {flipped} privileged, so concurrency is not the "
            f"cause: a plain mass-assignment (the sequence leg's case), and no burst was sent. "
            + self._left_changed(race, flipped))

    @staticmethod
    def _flipped(race: _Race, after: dict) -> list[str]:
        return [f for f, v in race.cands.items()
                if _present_privileged(after, f, v) and not _present_privileged(race.baseline, f, v)]

    @staticmethod
    def _left_changed(race: _Race, flipped: list[str]) -> str:
        return (f"LEFT CHANGED: {', '.join(flipped)} on {race.exchange.url} still hold(s) the privileged "
                f"value; put it back by hand.")

    @staticmethod
    def _race_clean(race: _Race, responses) -> int:
        """How many burst sends succeeded cleanly; an answer from the rate limiter,
        not the application, is noted on race.unanswered."""
        clean = 0
        for i, r in enumerate(responses, 1):
            if r is None:
                continue
            if limited := throttled(r.status_code):
                race.unanswered.append(f"#{i}: {limited}")
            elif 200 <= r.status_code < 400 and not _REJECTION.search(r.text or ""):
                clean += 1
        return clean

    async def _race_burst(self, race: _Race):
        """(responses, how the burst was fired): the transport's synchronised burst when
        transport.burst_sync asks for one, else one HTTP/2 single packet when the
        target speaks h2, else an asyncio.gather burst."""
        from harness import transport_burst
        sync = transport_burst.mode_for(self.run_context)
        if sync != transport_burst.GATHER:
            responses, race.dispatch = await self._synchronised(
                race.method, race.exchange.url, race.headers, race.content, race.n, sync,
                race.unanswered, race.refusals, race.case_ref)
            return responses, f"(transport.burst_sync {sync})"
        responses = await self._fire_h2(race.method, race.exchange.url, race.headers, race.content,
                                        race.n, race.unanswered, race.refusals, race.case_ref)
        if responses is not None:
            return responses, "in one HTTP/2 single packet"
        async with origin_quiet.together(self.run_context, race.exchange.url):
            responses = await asyncio.gather(*[self._race_fire_one(race, i) for i in range(1, race.n + 1)])
        return responses, "(asyncio.gather)"

    async def _race_fire_one(self, race: _Race, i: int):
        """One burst send through the run; None (and a note) when it got no response."""
        method = race.method
        try:
            # Only through the run (Validator's no-run guard).
            from types import SimpleNamespace
            from harness.run_context import TypedRequest
            from .transport import bind_session
            session_ref, request_headers = bind_session(self.run_context, race.headers)
            result = await self.run_context.executor().execute(
                TypedRequest(method, race.exchange.url, headers=request_headers, body=race.content),
                capability=self.name, session_ref=session_ref, case_ref=race.case_ref)
            if not result.ok:
                (race.unanswered if result.executed else race.refusals).append(
                    f"{method} #{i}: {_unanswered(result)}")
                return None
            return SimpleNamespace(status_code=result.status, text=result.body,
                                   headers=result.headers)
        except Exception as e:  # boundary: error recorded in `unanswered`
            race.unanswered.append(f"{method} #{i}: {e.__class__.__name__}")
            return None

    async def _race_verify(self, race: _Race, what: str = ""):
        """The authority state after the burst, or the incomplete/not-confirmed result."""
        try:
            v_status, after = await self._get_json(race.exchange.url, race.headers)
        except (_NoResponse, httpx.HTTPError) as e:
            why = str(e) if isinstance(e, _NoResponse) else e.__class__.__name__
            return ValidationResult(
                self.name, "inconclusive", "toctou", confidence=0.0,
                summary=f"TOCTOU check incomplete: the verify read got no response ({why}), so "
                        f"{what or f'a flip under the {race.n}-way burst'} could not be read back; not a negative result")
        if not isinstance(after, dict):
            return self._not_confirmed(f"verify read returned no JSON object (GET -> {v_status})")
        return after

    def _race_verdict(self, race: _Race, after: dict, clean: int, burst_how: str) -> ValidationResult:
        """Confirmed only when an authority field flipped and >= 2 burst sends succeeded cleanly."""
        n, method = race.n, race.method
        failed = race.refusals + race.unanswered
        flipped = self._flipped(race, after)

        dispatch, sync_note = race.dispatch, self._sync_note(race.dispatch)
        if flipped and clean >= 2:
            return self._with_sync(dispatch, sync_note, ValidationResult(
                self.name, "confirmed", "toctou", confidence=0.85,
                summary=f"TOCTOU privilege escalation: field(s) {flipped} became privileged under a "
                        f"{n}-way concurrent burst ({clean} clean successes), confirmed by an "
                        f"independent re-read.",
                evidence=f"Baseline showed {flipped} not privileged, and one single {method} left it so; "
                         f"then {n} genuinely-concurrent "
                         f"{method}s were fired {burst_how}, {clean} returned a clean success, and "
                         f"a fresh GET shows the privileged value set: a check-then-write atomicity "
                         f"failure on a privilege boundary. {self._left_changed(race, flipped)}",
                impact_hits=clean, impact_trials=n, impact_unit=IMPACT_CONCURRENT_CLEAN))
        if failed:
            return self._with_sync(dispatch, sync_note, ValidationResult(
                self.name, "inconclusive", "toctou", confidence=0.0,
                summary=f"TOCTOU check incomplete: {len(failed)} of {n} burst send(s) got no "
                        f"response ({'; '.join(failed[:3])}); not a negative result",
                evidence=f"{clean} of {n - len(failed)} answered send(s) succeeded cleanly; authority "
                         f"field(s) flipped: {flipped or 'none'}. With part of the burst unanswered "
                         f"neither a race nor a plain mass-assignment can be told apart."))
        if flipped:
            return self._with_sync(dispatch, sync_note, self._not_confirmed(
                f"an authority field flipped but only {clean} concurrent request(s) succeeded cleanly -- "
                f"looks like a plain mass-assignment (sequence leg's case), not a race"))
        return self._with_sync(dispatch, sync_note, self._not_confirmed(
            f"no authority field flipped after a {n}-way concurrent burst ({clean} clean successes) -- "
            f"no check-then-write privilege race confirmed"))

    async def _synchronised(self, method, url, headers, content, n, sync, unanswered, refusals, case_ref=""):
        """The burst as one TargetTransport.execute_burst (transport.burst_sync last_byte /
        single_packet): N copies admitted by the transport's policy, then released
        together. Returns (responses, dispatch record) shaped like the gather path."""
        from types import SimpleNamespace
        from harness.run_context import TypedRequest
        from .transport import bind_session
        prepared = [bind_session(self.run_context, headers) for _ in range(n)]
        outcomes = await self.run_context.executor().execute_burst(
            [TypedRequest(method, url, headers=hdrs, body=content) for _ref, hdrs in prepared],
            capability=self.name, session_refs=[ref for ref, _hdrs in prepared], sync=sync, case_ref=case_ref)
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
