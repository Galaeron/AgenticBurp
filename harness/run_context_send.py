"""TargetTransport's per-send policy, split from run_context.py (ARC-9).

One send is admitted, accounted and recorded here, in four steps that
`TargetTransport._execute` (a single send with its manual redirect loop) and
`transport_burst` (a synchronised burst of N copies) both call, so the two send
paths cannot drift apart:

  admit_call    -- once per request: the session checks (unknown, credentials
                   without a session, destination not the session's, expired or
                   stale), the PLANNED_ACTION record, this call's anonymous jar.
  admit_hop     -- once per hop, before anything is sent: cancellation, scope,
                   target_policy, the route circuit, gate.authorize, the host
                   pause, origin pacing, the budget reservation, the credential
                   forwarding rule, ARC-6 header filtering, the User-Agent label
                   and the anonymous-cookie rule. A refusal is an ExecutionOutcome.
  after_response -- what one answered hop feeds back: cookies, sent counts, the
                   route circuit, the backoff, server errors, session health and
                   freshness, the route feed, the run's observations.
  ok_outcome    -- the final ok outcome with its artifact (and self-ownership).

Import these names from harness.run_context; this module reads run_context's
names at call time, so a patch on the facade reaches it.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from harness import guardrails as _guardrails
from harness.target_cookies import CookieCarry


@dataclass
class SendCall:
    """One execute() call's fixed state: who sends it, as whom, for which case."""
    capability: str
    session_ref: str | None
    session: object
    mutation_key: str       # the caller's own case_ref: R16 accounting, finding_ref
    case_ref: str           # the record's case (the enclosing case_scope, if any)
    finding_ref: str
    keeps: bool
    jar: object
    transport_cfg: dict
    carry: object = field(default_factory=CookieCarry)   # an identity's redirect hops, this call only
    allow_cancelled_cleanup: bool = False
    allow_framing_headers: bool = False

    def refuse(self, transport, outcome: str, url: str, kind: str, error: str = "",
               guardrail=None):
        """An outcome for a send refused unsent (`kind` is the artifact's outcome;
        `guardrail`, a harness.guardrails.Guardrail, when a guardrail refused it)."""
        return _rc.ExecutionOutcome(
            outcome=outcome, final_url=url, error=error,
            guardrail=guardrail.to_dict() if guardrail is not None else None,
            artifact=transport._artifact(url, kind, self.session_ref, case_ref=self.case_ref,
                                         finding_ref=self.finding_ref))


@dataclass
class SendHop:
    """One admitted hop: what goes out, and what the answer is fed back against."""
    method: str
    url: str
    body: object
    send_headers: dict
    route_key: tuple
    credential_destination: bool
    anonymous: bool
    sent_generation: object


async def admit_call(transport, request, *, capability: str, session_ref: str | None,
                     case_ref: str, allow_cancelled_cleanup: bool = False,
                     allow_framing_headers: bool = False):
    """The call-level checks; a SendCall, or the refusal's ExecutionOutcome."""
    ctx = transport.ctx
    # R16 accounting and the record's finding_ref: the caller's own case_ref,
    # never ambient. The record's case: the enclosing case_scope, if any.
    mutation_key = case_ref
    case_ref = _rc.current_case_ref() or case_ref
    session = ctx.sessions.get(session_ref)
    call = SendCall(capability=capability, session_ref=session_ref, session=session,
                    mutation_key=mutation_key, case_ref=case_ref,
                    finding_ref=mutation_key or case_ref, keeps=False, jar=None,
                    transport_cfg=ctx.config.get("transport", {}) or {},
                    allow_cancelled_cleanup=allow_cancelled_cleanup,
                    allow_framing_headers=allow_framing_headers)
    url = request.url
    if session_ref and session is None:
        return call.refuse(transport, "unknown_session", url, "unknown_session",
                           f"unknown session reference: {session_ref}")
    if not session_ref and any(_rc.is_identity_credential_header(k) for k in (request.headers or {})):
        # A bug in the calling check, not a policy: an error, never a guardrail (O1).
        return call.refuse(transport, "blocked", url, "credentials_require_session",
                           "credential-bearing request requires an explicit session reference")
    if session and _rc.ScopePolicy.origin_of(url) not in session.allowed_origins:
        # O1 (owner question 1): a fixed guardrail, carried like hard_deny.
        why = "session is not authorized for the requested destination"
        return call.refuse(transport, "blocked", url, "credential_destination_blocked", why,
                           guardrail=_guardrails.make("credential_policy", reason=why))
    if session and session.health in ("expired", "stale"):
        # E5a: the health probe rejected this identity's credentials; nothing is sent.
        # A stale session (session_freshness) is refused the same way, so its
        # denials are never read as the target's access control.
        return call.refuse(transport, "session_expired", url, "session_expired",
                           _rc._session_expired_message(session))
    # P0-1: PLANNED_ACTION, the "what we intend to send" half of a finding's audit
    # trail, once per call before any decision; read-only, never changes the send.
    if case_ref:
        method = (request.method or "GET").upper()
        try:
            from harness import evidence_ledger
            evidence_ledger.emit(
                evidence_ledger.EventType.PLANNED_ACTION, call.finding_ref,
                f"{method} {url}"[:500], data={"request": f"{method} {url}", "capability": capability},
                provenance=evidence_ledger.Provenance.capture(config=ctx.config), case_ref=case_ref)
        except Exception:
            pass
    call.keeps, call.jar = _rc._anon_cookies.send_cookies(session)   # this send's (or flow's) jar
    return call


async def admit_hop(transport, call: SendCall, method: str, url: str, headers: dict, body):
    """Every check one hop passes before it is sent; a SendHop, or the refusal."""
    ctx, capability, session = transport.ctx, call.capability, call.session
    cleanup = call.allow_cancelled_cleanup
    if ctx.cancel.cancelled and not cleanup:
        return call.refuse(transport, "cancelled", url, "cancelled")
    # 1. Scope -- BEFORE any send, so an off-scope (redirect) target is never contacted.
    if not ctx.scope.in_scope(url):
        return call.refuse(transport, "out_of_scope", url, "out_of_scope",
                           guardrail=_guardrails.make("scope", reason="outside the run's scope"))
    reason = ctx.target_policy.denial_reason(url)
    if reason:
        return call.refuse(transport, "blocked", url, "blocked", reason,
                           guardrail=_guardrails.make("target_policy", reason=reason))
    # 1b. E5a route circuit -- a route that has only ever answered 5xx is not
    #     probed further (after the gate-free checks above so an unsent request
    #     spends neither gate nor budget). One send per cooldown is let through.
    route_key = _rc.TransportHealth.route_key_for(method, url, session)
    if ctx.health.route_blocked(route_key, float(
            call.transport_cfg.get("route_circuit_cooldown_seconds", 300))):
        return call.refuse(transport, "route_unavailable", url, "route_unavailable",
                           f"route {route_key[0]} {route_key[2]} answered 5xx to every request; "
                           "paused until its cooldown ends")
    # 2. Gate -- reuse the SafetyGate decision (no contradictory rules). GET is
    #    not treated as universally harmless: scope + budget still bind it, and a
    #    mutating method is gated exactly as the validators' sends are.
    decision = ctx.gate.authorize(validator_name=capability, method=method, url=url,
                                  body=body if isinstance(body, str) else None,
                                  finding_id=call.mutation_key or None)
    if not decision.allowed:
        return call.refuse(transport, "blocked", url, "blocked", decision.reason,
                           guardrail=_guardrails.from_authorization(decision))
    # 2a. Host pause (transport.backoff): wait out a 429/503 pause, or refuse unsent.
    if refused := await _rc.transport_politeness.before_send(
            ctx, url, capability, allow_cancelled_cleanup=cleanup):
        return call.refuse(transport, refused[0], url, refused[0], refused[1])
    # 2b. ARC-3 pace -- one slot from this ORIGIN's process-wide bucket
    #     (global_throttle), shared by every run and concurrent job, so the
    #     configured rate binds the target however many callers send. Each
    #     redirect hop is paced (a burst capability is charged, not delayed).
    #     A spent budget is refused at once, unpaced.
    if getattr(ctx.budget, "remaining", None) != 0:
        # VG-4: wait out this origin's 429/503 park (off unless
        # throttle.adaptive.enabled). Never resends the refused request.
        if not _rc.global_throttle.is_unpaced():
            from harness import adaptive_pacing
            await adaptive_pacing.pause(_rc.ScopePolicy.origin_of(url), ctx.cancel)
        await _rc.global_throttle.acquire_origin(_rc.ScopePolicy.origin_of(url),
                                                 capability=capability)
        if ctx.cancel.cancelled and not cleanup:
            return call.refuse(transport, "cancelled", url, "cancelled")
    # 3. Budget -- reserve atomically before sending; a denial does not count as executed.
    # Only RequestBudget (and the driver child budget forwarding to it) takes a label.
    if not (ctx.budget.reserve(1, label=capability) if hasattr(ctx.budget, "by_label")
            else ctx.budget.reserve(1)):
        # G1: the run's request ceiling (runs.max_requests) is a guardrail; a share
        # the run holds back for a later stage is its own scheduling, not one.
        ceiling = (type(ctx.budget).__name__ == "RequestBudget" and not getattr(ctx.budget, "_held", 0))
        return call.refuse(transport, "budget_exhausted", url, "budget_exhausted",
                           guardrail=_guardrails.make("run_budget", reason="the run's request ceiling "
                                                      "is spent") if ceiling else None)
    # 3b. I05-B: the run's clients pin the CONNECT target (AddressPins): one address
    #     per name per run; scope, gate and credentials keep keying on the name.
    # 4. Credential-forwarding rule: attach the session's auth headers ONLY
    #    when this hop is the session's own origin. Cross-origin -> no creds.
    credential_destination = bool(
        session and _rc.ScopePolicy.origin_of(url) in session.allowed_origins)
    # Without a session only identity credentials are withheld (and those
    # were refused above); a CSRF/idempotency header goes out as before H1.
    # A session's hop off its own origin drops every credential header.
    withheld = _rc.is_identity_credential_header if session is None else _rc.is_credential_header
    send_headers = {k: v for k, v in headers.items()
                    if credential_destination or not withheld(k)}
    if session and credential_destination:
        for k, v in session.headers.items():
            send_headers.setdefault(k, v)
    send_headers = _rc.transport_politeness.identify(ctx, url, _rc._drop_transport_controlled(
        send_headers, allow_framing=call.allow_framing_headers))
    anonymous = not (call.keeps and credential_destination)   # on the default client
    send_headers = _rc._anon_cookies.with_jar_cookies(call.jar, anonymous, method, url, send_headers)
    if not anonymous and not _rc._anon_cookies.private_jar(session):
        send_headers = call.carry.apply(url, send_headers)   # FIX-COOKIE: this call's hops only
    # The credentials this send carries. A send that raced a refresh (another
    # coroutine replaced them while it was in flight) answers for the old
    # login, so its status says nothing about the session as it now is.
    return SendHop(method=method, url=url, body=body, send_headers=send_headers,
                   route_key=route_key, credential_destination=credential_destination,
                   anonymous=anonymous,
                   sent_generation=session.generation if session else None)


def client_for(transport, call: SendCall, hop: SendHop):
    """The client this hop goes out on: the session's own, or the run's
    default client for an anonymous hop."""
    ctx = transport.ctx
    if hop.anonymous:
        return ctx.default_client(destination=hop.url)
    use_http2 = bool(call.transport_cfg.get("http2", False))
    return call.session.client(ctx.timeout, http2=use_http2, trust_policy=ctx.tls_policy,
                               destination=hop.url, address_pins=ctx.address_pins)


def send_failed(transport, call: SendCall, url: str, exc: BaseException):
    """The outcome of a hop whose send raised (DestinationBlocked: nothing was sent)."""
    if isinstance(exc, _rc.DestinationBlocked):
        return call.refuse(transport, "blocked", url, "destination_blocked", str(exc),
                           guardrail=_guardrails.make("destination_blocked", reason=str(exc)))
    # transport error -> honest error artifact, never a crash
    return call.refuse(transport, "error", url, f"error:{type(exc).__name__}", str(exc))


async def after_response(transport, call: SendCall, hop: SendHop, resp) -> None:
    """Feed one answered hop back into the run (cookies, counts, health, observers)."""
    ctx, capability, session, url = transport.ctx, call.capability, call.session, hop.url
    _rc._anon_cookies.keep_cookies(call.jar, hop.anonymous, resp)
    if not hop.anonymous:
        call.carry.observe(url, resp.headers)
    transport.sent_count += 1
    for counter in _rc._ambient_send_counters.get():
        counter[0] += 1
    ctx.health.route_observed(hop.route_key, resp.status_code,
                              int(call.transport_cfg.get("route_5xx_threshold", 8)))
    _rc.transport_politeness.observe(ctx, url, capability, resp.status_code, resp.headers)
    if not _rc.global_throttle.is_unpaced():
        from harness import adaptive_pacing
        if adaptive_pacing.pacer.enabled:   # disabled: resp is not even read
            adaptive_pacing.pacer.observe(_rc.ScopePolicy.origin_of(url), resp.status_code,
                                          resp.headers.get("retry-after"))
    if capability != _rc._HEALTH_CAPABILITY and ctx.server_errors is not None:
        # Passive: a 5xx body is scanned for the follow-up; never raises.
        ctx.server_errors.observe(
            method=hop.method, url=url, status=resp.status_code, capability=capability,
            body_fn=lambda: getattr(resp, "text", ""), request_body=hop.body,
            content_type=next((v for k, v in hop.send_headers.items()
                               if (k or "").lower() == "content-type"), ""))
    if (session and hop.credential_destination and capability != _rc._HEALTH_CAPABILITY
            and session.generation == hop.sent_generation):
        await transport._session_feedback(session, resp.status_code, url)
        await transport._freshness_feedback(session, hop.method, url, resp.status_code)
    if ctx.route_feed is not None:
        # route_feed: a route this run first saw now, in any response, goes
        # back to the engagement's worklist (engagement.recrawl; off by default).
        try:
            ctx.route_feed.observe_response(
                capability=capability, method=hop.method, url=url,
                status=resp.status_code, request_headers=hop.send_headers,
                request_body=hop.body, response_headers=dict(resp.headers),
                response_body=lambda: getattr(resp, "text", ""),
                session=session if session and hop.credential_destination else None)
        except Exception:   # feedback is additive; never fail the send
            pass
    observations = getattr(ctx, "observations", None)
    if observations is not None and capability != _rc._HEALTH_CAPABILITY:
        # Passive, before any redirect is followed: an off-scope follow is
        # refused, so this hop is the only place its Location is seen.
        try:
            observations.observe(method=hop.method, url=url, status=resp.status_code,
                                 headers=dict(resp.headers),
                                 body_fn=lambda: getattr(resp, "text", ""))
        except Exception:   # feedback is additive; never fail the send
            pass


def ok_outcome(transport, call: SendCall, hop: SendHop, resp, elapsed_ms: float):
    """The final hop's ok outcome, with the full request/response artifact."""
    ctx, session, body = transport.ctx, call.session, hop.body
    if ctx.self_ownership is not None:
        ctx.self_ownership.observe(
            source="transport", method=hop.method, url=hop.url, status=resp.status_code,
            principal_id=session.principal_id if session and hop.credential_destination else "",
            response_body=resp.text, request_body=body if isinstance(body, str) else None)
    return _rc.ExecutionOutcome(
        outcome="ok", status=resp.status_code, body=resp.text, headers=dict(resp.headers),
        final_url=hop.url,
        artifact=transport._artifact(
            hop.url, "ok", call.session_ref, status=resp.status_code, case_ref=call.case_ref,
            finding_ref=call.finding_ref, method=hop.method, req_headers=hop.send_headers,
            req_body=body if isinstance(body, str) else None,
            resp_headers=dict(resp.headers), resp_body=resp.text,
            capability=call.capability, elapsed_ms=elapsed_ms,
            size_bytes=_rc._response_size(resp)))


# Bound last (run_context imports this module): read only at call time.
from harness import run_context as _rc  # noqa: E402
