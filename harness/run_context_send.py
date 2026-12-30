"""TargetTransport's per-send policy, split from run_context.py.

One send is admitted, accounted and recorded here, in four steps that
`TargetTransport._execute` (a single send with its manual redirect loop) and
`transport_burst` (a synchronised burst of N copies) both call, so the two send
paths cannot drift apart:

  admit_call    -- once per request: the session checks (unknown, credentials
                   without a session, destination not the session's, expired or
                   stale), the PLANNED_ACTION record, this call's anonymous jar.
  admit_hop     -- once per hop, before anything is sent: cancellation, scope,
                   target_policy, masked values, the route circuit, gate.authorize, the host
                   pause, origin pacing, the budget reservation, the credential
                   forwarding rule, header filtering, the User-Agent label
                   and the anonymous-cookie rule. A refusal is an ExecutionOutcome.
  after_response -- what one answered hop feeds back: cookies, sent counts, the
                   route circuit, the backoff, server errors, session health and
                   freshness, the route feed, the run's observations.
  ok_outcome    -- the final ok outcome with its artifact (and self-ownership).

Import these names from harness.run_context. This module never imports that
facade; it takes the transport and reads its run (`transport.ctx`).
"""
from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field, replace
from typing import Any

from harness import (adaptive_pacing, answer_limits, global_throttle, grpc_web, guardrails as _guardrails, listed_accounts, masked_values, origin_quiet,
                     practice_targets, private_sends, reach_addresses, run_context_cookies, scope_lock, security, traffic_marker, transport_politeness, withheld_values)
from harness.run_context_destination import DestinationBlocked
from harness.run_context_requests import ExecutionOutcome, case_ref_of, without_unearned_note
from harness.run_context_scope import ScopePolicy
from harness.run_context_sessions import TransportHealth
from harness.target_cookies import CookieCarry

# Request headers the HTTP client derives from the request itself. Host comes
# from the URL; the hop-by-hop set (RFC 9110 7.6.1, plus every Proxy-* name) and the
# framing pair are computed for the bytes actually sent. A caller-supplied copy is
# dropped here (a replayed exchange's `Connection: keep-alive` loses nothing) and
# refused outright when a model proposes one (iterative_agent). Names match
# case-insensitively after surrounding whitespace is stripped.
_HOP_BY_HOP_HEADERS = frozenset({"connection", "keep-alive", "te", "trailer", "trailers",
                                 "upgrade"})
_FRAMING_HEADERS = frozenset({"content-length", "transfer-encoding"})
TRANSPORT_CONTROLLED_HEADERS = frozenset({"host"}) | _HOP_BY_HOP_HEADERS | _FRAMING_HEADERS


def is_transport_controlled_header(name) -> bool:
    """True for a header name only the transport may set."""
    n = str(name or "").strip().lower()
    return n in TRANSPORT_CONTROLLED_HEADERS or n.startswith("proxy-")


def _drop_transport_controlled(headers: dict, *, allow_framing: bool) -> dict:
    """`headers` without the transport-controlled names. `allow_framing` (one call's
    explicit opt-in, see TargetTransport.send) keeps the framing and connection
    headers a desync probe must send as written; Host and Proxy-* go regardless."""
    kept = {}
    for k, v in headers.items():
        n = str(k or "").strip().lower()
        if allow_framing and n in (_HOP_BY_HOP_HEADERS | _FRAMING_HEADERS):
            kept[k] = v
        elif not is_transport_controlled_header(n):
            kept[k] = v
    return kept


# The capability of the session health probe itself (its sends give no session feedback).
_HEALTH_CAPABILITY = "session_health"
# hidden_inputs' own searches: many made-up names per request. What they find is handed on by
# hidden_inputs itself, so a guess never becomes a new route or a server-error lead.
_SEARCH_CAPABILITIES = frozenset({"hidden_params", "hidden_bodies", "hidden_vhosts"})


def _response_size(resp) -> int:
    """Body bytes of a response; a stub client's response may carry only `.text`."""
    content = getattr(resp, "content", None)
    return len(content if content is not None else str(getattr(resp, "text", "")).encode("utf-8"))


def _case_attribution(ctx, case_ref: str):
    """The LedgerAttribution registered on the run for `case_ref`, or None (a send
    outside an analysis' validation, or a run object without the map)."""
    return (getattr(ctx, "case_attribution", None) or {}).get(case_ref) if case_ref else None


def _session_expired_message(session) -> str:
    return (f"session {session.name} is expired: its credentials were rejected by the health "
            "probe; refresh or re-authenticate this identity to resume its tests")


@dataclass
class SendCall:
    """One execute() call's fixed state: who sends it, as whom, for which case."""
    capability: str
    session_ref: str | None
    session: Any
    mutation_key: str       # the caller's own case_ref: accounting, finding_ref
    case_ref: str           # the record's case (the enclosing case_scope, if any)
    finding_ref: str
    keeps: bool
    jar: Any
    transport_cfg: Any   # the run's typed `transport` section
    carry: CookieCarry = field(default_factory=CookieCarry)   # an identity's redirect hops, this call only
    allow_cancelled_cleanup: bool = False
    allow_framing_headers: bool = False
    cleanup: bool = False       # the request restores what an earlier one changed
    host_name: str = ""         # the Host header sent instead of the URL's (host_name_refusal)
    answer_note: Any = None     # what is kept of an answer with other people's data (TypedRequest)
    raw_body: bytes | None = None       # the bytes of a body that is no text (TypedRequest)

    def refuse(self, transport, outcome: str, url: str, kind: str, error: str = "",
               guardrail=None):
        """An outcome for a send refused unsent (`kind` is the artifact's outcome;
        `guardrail`, a harness.guardrails.Guardrail, when a guardrail refused it)."""
        return ExecutionOutcome(
            outcome=outcome, final_url=url, error=error,
            guardrail=guardrail.to_dict() if guardrail is not None else None,
            artifact=transport._artifact(url, kind, self.session_ref, case_ref=self.case_ref,
                                         finding_ref=self.finding_ref))


# Checks that ask with a host name of their own that exists nowhere (RFC 2606, `.invalid`): the reset flow
# reads whether the mailed link takes it. The request still goes to the URL's address, without credentials.
_OWN_HOST_CAPABILITIES = frozenset({"reset_flow"})


def host_name_refusal(ctx, request, session_ref, capability: str = "") -> str:
    """Why `request.host_name` is not sent as the Host header, or "". The name must be in
    scope itself and pass the target policy, as its own URL would. A random name used for
    comparison names no site: it needs a name in scope within the same domain instead."""
    name, base = request.host_name, scope_lock.parse_scope_url(request.url)
    if base is None or "." not in name or scope_lock.canonical_host(name) != name:
        return "not a plain host name"
    if session_ref:
        return "another host name is asked for without credentials only"
    if request.random_name and name.endswith(".invalid") and capability in _OWN_HOST_CAPABILITIES:
        return ""
    url = replace(base, host=name).origin + "/"
    if ctx.scope.in_scope(url):
        return ctx.target_policy.denial_reason(url)
    if not request.random_name:
        return "host name outside the run's scope"
    domain = name.partition(".")[2]     # of the name in scope, or that name itself
    entries = getattr(ctx.scope, "hosts", None) or ctx.scope.allowed_hosts
    known = {entry.host for entry in map(scope_lock.parse_scope_entry, filter(None, entries)) if entry}
    if scope_lock.is_protected_host(name) or "." not in domain or not any(
            h and domain in (h, h.partition(".")[2]) for h in known):
        return "random host name in a domain the scope does not name"
    return ""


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
    sent_generation: Any


async def admit_call(transport, request, *, capability: str, session_ref: str | None,
                     case_ref: str, allow_cancelled_cleanup: bool = False,
                     allow_framing_headers: bool = False):
    """The call-level checks; a SendCall, or the refusal's ExecutionOutcome."""
    ctx = transport.ctx
    request = without_unearned_note(request, capability)
    # accounting and the record's finding_ref: the caller's own case_ref,
    # never ambient. The record's case: the enclosing case_scope, if any.
    mutation_key = case_ref
    case_ref = case_ref_of(ctx) or case_ref
    session = ctx.sessions.get(session_ref)
    call = SendCall(capability=capability, session_ref=session_ref, session=session,
                    mutation_key=mutation_key, case_ref=case_ref,
                    finding_ref=mutation_key or case_ref, keeps=False, jar=None,
                    transport_cfg=ctx.transport_settings(),
                    allow_cancelled_cleanup=allow_cancelled_cleanup,
                    allow_framing_headers=allow_framing_headers,
                    cleanup=bool(getattr(request, "restore_ref", "")),
                    host_name=getattr(request, "host_name", ""),
                    answer_note=getattr(request, "answer_note", None), raw_body=getattr(request, "raw_body", None))
    url = request.url
    if call.host_name:
        why = host_name_refusal(ctx, request, session_ref, capability)
        if why:
            return call.refuse(transport, "out_of_scope", url, "out_of_scope", why,
                               guardrail=_guardrails.make("scope", reason=why))
    if session_ref and session is None:
        return call.refuse(transport, "unknown_session", url, "unknown_session",
                           f"unknown session reference: {session_ref}")
    if not session_ref and any(security.is_identity_credential_header(k) for k in (request.headers or {})):
        # A bug in the calling check, not a policy: an error, never a guardrail.
        return call.refuse(transport, "blocked", url, "credentials_require_session",
                           "credential-bearing request requires an explicit session reference")
    if session and ScopePolicy.origin_of(url) not in session.allowed_origins:
        # O1: a fixed guardrail, carried like hard_deny.
        why = "session is not authorized for the requested destination"
        return call.refuse(transport, "blocked", url, "credential_destination_blocked", why,
                           guardrail=_guardrails.make("credential_policy", reason=why))
    if session and session.health in ("expired", "stale"):
        # the health probe rejected this identity's credentials; nothing is sent.
        # A stale session (session_freshness) is refused the same way, so its
        # denials are never read as the target's access control.
        return call.refuse(transport, "session_expired", url, "session_expired",
                           _session_expired_message(session))
    # PLANNED_ACTION, the "what we intend to send" half of a finding's audit
    # trail, once per call before any decision; read-only, never changes the send.
    if case_ref:
        method = (request.method or "GET").upper()
        try:
            from harness import evidence_ledger
            url = security.redact_secrets_in_url(private_sends.shown_url(url))
            evidence_ledger.emit(
                evidence_ledger.EventType.PLANNED_ACTION, call.finding_ref,
                f"{method} {url}"[:500], data={"request": f"{method} {url}", "capability": capability},
                provenance=evidence_ledger.Provenance.capture(config=ctx.config), case_ref=case_ref,
                run_id=ctx.run_id, attribution=_case_attribution(ctx, case_ref))
        except Exception:  # boundary: evidence-ledger bookkeeping; never changes the send
            pass
    call.keeps, call.jar = run_context_cookies.send_cookies(session)   # this send's (or flow's) jar
    return call


async def _take_send(transport, call: SendCall, method: str, url: str, headers: dict, body):
    """The last two limits before a hop leaves: None when it may go, else the refusal.

    An unsafe agent run's admission step (unsafe_agent.admission) applies the run's pause,
    rules, phase, operator answers and own send budget to the request as it leaves, the
    session's headers included. Then one send of the run's request budget is reserved
    atomically; a denial does not count as executed."""
    ctx, session = transport.ctx, call.session
    admission = getattr(ctx, "admission", None)
    if admission is not None:
        refused = await admission.admit(
            method, url, {**(session.headers if session else {}), **headers}, body,
            capability=call.capability, identity=call.session_ref or "",
            cleanup=call.allow_cancelled_cleanup or call.cleanup)
        if refused is not None:
            return call.refuse(transport, refused.outcome, url, "not_admitted", refused.reason)
    # Only RequestBudget (and the driver child budget forwarding to it) takes a label.
    if (ctx.budget.reserve(1, label=call.capability) if hasattr(ctx.budget, "by_label")
            else ctx.budget.reserve(1)):
        return None
    if admission is not None:
        admission.give_back()
    # the run's request ceiling (runs.max_requests) is a guardrail; a share
    # the run holds back for a later stage is its own scheduling, not one.
    ceiling = (type(ctx.budget).__name__ == "RequestBudget" and not getattr(ctx.budget, "_held", 0))
    return call.refuse(transport, "budget_exhausted", url, "budget_exhausted",
                       guardrail=_guardrails.make("run_budget", reason="the run's request ceiling "
                                                  "is spent") if ceiling else None)


def _headers_to_send(transport, call: SendCall, method: str, url: str, headers: dict) -> tuple[dict, bool, bool]:
    """(the headers an admitted hop goes out with, whether its address may see the session's
    credentials, whether it goes out on the run's default client)."""
    ctx, session = transport.ctx, call.session
    # Credential-forwarding rule: attach the session's auth headers ONLY
    #    when this hop is the session's own origin. Cross-origin -> no creds.
    credential_destination = bool(
        session and ScopePolicy.origin_of(url) in session.allowed_origins)
    # Without a session only identity credentials are withheld (and those
    # were refused above); a CSRF/idempotency header goes out as supplied.
    # A session's hop off its own origin drops every credential header.
    withheld = security.is_identity_credential_header if session is None else security.is_credential_header
    send_headers = {k: v for k, v in headers.items()
                    if credential_destination or not withheld(k)}
    if session and credential_destination:
        for k, v in session.headers.items():
            send_headers.setdefault(k, v)
    send_headers = transport_politeness.identify(ctx, url, traffic_marker.of(ctx).apply(
        _drop_transport_controlled(send_headers, allow_framing=call.allow_framing_headers)))
    anonymous = not (call.keeps and credential_destination)   # on the default client
    send_headers = run_context_cookies.with_jar_cookies(call.jar, anonymous, method, url, send_headers)
    if not anonymous and not run_context_cookies.private_jar(session):
        send_headers = call.carry.apply(url, send_headers)   # this call's hops only
    if call.host_name:
        send_headers = {k: v for k, v in send_headers.items() if k.lower() != "host"} | {"Host": call.host_name}
    return send_headers, credential_destination, anonymous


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
    reason = ctx.target_policy.denial_reason(url, [*(session.headers if session else {}).items(), *headers.items()])
    if reason:
        return call.refuse(transport, "blocked", url, "blocked", reason,
                           guardrail=_guardrails.make("target_policy", reason=reason))
    # 1a. a placeholder the model repeated (masked_values) is never sent as a value.
    read = grpc_web.for_policy(headers, body)
    masked = masked_values.refusal(url, headers, read)
    if masked:
        return call.refuse(transport, "blocked", url, "masked_value", masked,
                           guardrail=_guardrails.make("policy_other", reason=masked))
    # 1a. practice targets -- a check that may run there only is asked at every send, redirects included.
    if why := practice_targets.send_refusal(ctx, capability, url):
        return call.refuse(transport, "blocked", url, "blocked", why, guardrail=_guardrails.make("policy_other", reason=why))
    # 1a. an address inside the request: never one of a cloud's credentials, and for the checks of what an SSRF
    #     reaches only one of a fixed list.
    if why := reach_addresses.refusal(ctx, capability, url, headers, read):
        return call.refuse(transport, "blocked", url, "blocked", why, guardrail=_guardrails.make("policy_other", reason=why))
    # 1b. withheld values -- a request built from a sanitised capture gets the session's
    #     live values; one whose withheld field the session has no value for is not sent.
    live = session.headers if session and ScopePolicy.origin_of(url) in session.allowed_origins else None
    filled = withheld_values.fill(url, headers, body, live)
    if filled.missing:
        ctx.withheld_refusals.append(filled.reason)
        return call.refuse(transport, "blocked", url, "withheld_value", f"not sent: {filled.reason}")
    url, headers, body = filled.url, filled.headers, filled.body
    # A body that is no text goes out as its own bytes, or not at all: policy must have read their text.
    if call.raw_body is not None and isinstance(body, str) and body != call.raw_body.decode("utf-8", "replace"):
        return call.refuse(transport, "blocked", url, "body_changed", "not sent: the text policy read is not that of the request's bytes")
    if listed := listed_accounts.refusal(ctx, capability, url, grpc_web.for_policy(headers, body)):
        return call.refuse(transport, "blocked", url, "listed_account", listed, guardrail=_guardrails.make("policy_other", reason=listed))
    # 1c. route circuit -- a route that has only ever answered 5xx is not
    #     probed further (after the gate-free checks above so an unsent request
    #     spends neither gate nor budget). One send per cooldown is let through.
    route_key = TransportHealth.route_key_for(method, url, session)
    if call.host_name:      # another site at this address: its errors are not this route's
        route_key = (*route_key, call.host_name)
    if ctx.health.route_blocked(route_key, float(
            call.transport_cfg.route_circuit_cooldown_seconds)):
        return call.refuse(transport, "route_unavailable", url, "route_unavailable",
                           f"route {route_key[0]} {route_key[2]} answered 5xx to every request; "
                           "paused until its cooldown ends")
    # 2. Gate -- reuse the SafetyGate decision (no contradictory rules). GET is
    #    not treated as universally harmless: scope + budget still bind it, and a
    #    mutating method is gated exactly as the validators' sends are.
    decision = ctx.gate.authorize(validator_name=capability, method=method, url=url,
                                  body=body if isinstance(body, str) else None,
                                  finding_id=call.mutation_key or None,
                                  **({"undo": True} if call.cleanup else {}))
    if not decision.allowed:
        return call.refuse(transport, "blocked", url, "blocked", decision.reason,
                           guardrail=_guardrails.from_authorization(decision))
    # 2a. Host pause (transport.backoff): wait out a 429/503 pause, or refuse unsent.
    if refused := await transport_politeness.before_send(
            ctx, url, capability, allow_cancelled_cleanup=cleanup):
        return call.refuse(transport, refused[0], url, refused[0], refused[1])
    # 2b. pace -- one slot from this ORIGIN's process-wide bucket
    #     (global_throttle), shared by every run and concurrent job, so the
    #     configured rate binds the target however many callers send. Each
    #     redirect hop is paced (a burst capability is charged, not delayed).
    #     A spent budget is refused at once, unpaced.
    #     A pacing-exempt run (the leg self-test's loopback fixture) is not.
    if getattr(ctx.budget, "remaining", None) != 0 and not global_throttle.pacing_exempt(ctx):
        # Wait out this origin's 429/503 park (off unless throttle.adaptive.enabled).
        # Never resends the refused request.
        await adaptive_pacing.pause(ScopePolicy.origin_of(url), ctx.cancel)
        await global_throttle.acquire_origin(ScopePolicy.origin_of(url),
                                                 capability=capability)
        if ctx.cancel.cancelled and not cleanup:
            return call.refuse(transport, "cancelled", url, "cancelled")
    # 3. the admission step of an unsafe agent run, then the request budget.
    if (refused := await _take_send(transport, call, method, url, headers, body)) is not None:
        return refused
    # 3b. the run's clients pin the CONNECT target (AddressPins): one address
    #     per name per run; scope, gate and credentials keep keying on the name.
    # 4. what the request carries.
    send_headers, credential_destination, anonymous = _headers_to_send(transport, call, method, url, headers)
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
    use_http2 = call.transport_cfg.http2 is True
    return call.session.client(ctx.timeout, http2=use_http2, trust_policy=ctx.tls_policy,
                               destination=hop.url, address_pins=ctx.address_pins)


# The clock a timed send is measured with (a test patches it).
_send_clock = time.perf_counter
_CANCEL_POLL_S = 0.05


async def timed_send(transport, client, hop: SendHop, wait_seconds: float):
    """(response, milliseconds) of one send of a proof by delay. The time runs from the
    first byte of the request to the last of the answer, as the HTTP layer reports them:
    waiting for a connection, a TLS handshake and the harness's own queues are outside it.
    A cancel of the run ends it at once (origin_quiet.RunCancelled)."""
    marks: dict[str, float] = {}

    async def trace(event: str, info) -> None:
        if event.endswith("send_request_headers.started"):
            marks["sent"] = _send_clock()
            marks.pop("answered", None)
        elif event.endswith("receive_response_body.complete"):
            marks["answered"] = _send_clock()
    started = _send_clock()
    task = asyncio.ensure_future(client.request(
        hop.method, hop.url, headers=hop.send_headers or None,
        content=hop.body if isinstance(hop.body, str) else None,
        timeout=float(transport.ctx.timeout) + wait_seconds, extensions={"trace": trace}))
    try:
        while not task.done():
            await asyncio.wait({task}, timeout=_CANCEL_POLL_S)
            if transport.ctx.cancel.cancelled and not task.done():
                raise origin_quiet.RunCancelled("the run was cancelled while the target held the answer", sent=True)
        response = task.result()
    finally:
        if not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
    return response, (marks.get("answered", _send_clock()) - marks.get("sent", started)) * 1000.0


async def first_bytes_send(client, hop: SendHop, limit: int):
    """The answer of a bodiless read with at most `limit` bytes of its body; the rest is never read. No packed
    answer is asked for: a packed one would open into more than was read."""
    import httpx
    headers = {**{k: v for k, v in (hop.send_headers or {}).items() if k.lower() != "accept-encoding"},
               "Accept-Encoding": "identity"}
    kept = b""
    async with client.stream(hop.method, hop.url, headers=headers) as resp:
        async for chunk in resp.aiter_raw():
            kept += chunk
            if len(kept) >= limit:
                break
        fields = [(k, v) for k, v in resp.headers.multi_items()
                  if k.lower() not in ("content-encoding", "transfer-encoding", "content-length")]
        return httpx.Response(resp.status_code, headers=fields, content=kept[:limit], request=resp.request)


def send_failed(transport, call: SendCall, url: str, exc: BaseException):
    """The outcome of a hop whose send raised (DestinationBlocked: nothing was sent)."""
    if isinstance(exc, DestinationBlocked):
        return call.refuse(transport, "blocked", url, "destination_blocked", str(exc),
                           guardrail=_guardrails.make("destination_blocked", reason=str(exc)))
    if isinstance(exc, origin_quiet.RunCancelled) and not exc.sent:
        return call.refuse(transport, "cancelled", url, "cancelled", str(exc))
    if isinstance(exc, answer_limits.AnswerCut):
        answer_limits.note(transport.ctx, str(exc), lost=True)
    # transport error -> honest error artifact, never a crash
    # (the text of a protocol error can quote the answer: a withheld one gives its kind only)
    return call.refuse(transport, "error", url, f"error:{type(exc).__name__}",
                       private_sends.shown_text(str(exc)) if call.answer_note is None or isinstance(exc, answer_limits.AnswerCut)
                       else f"no readable answer ({type(exc).__name__})")


async def after_response(transport, call: SendCall, hop: SendHop, resp) -> None:
    """Feed one answered hop back into the run (cookies, counts, health, observers)."""
    ctx, capability, session, url = transport.ctx, call.capability, call.session, hop.url
    run_context_cookies.keep_cookies(call.jar, hop.anonymous, resp)
    run_context_cookies.note_attributes(ctx, url, resp)
    if not hop.anonymous:
        call.carry.observe(url, resp.headers)
    transport.sent_count += 1
    for counter in getattr(ctx, "send_counters", ()):
        counter[0] += 1
    ctx.health.route_observed(hop.route_key, resp.status_code,
                              call.transport_cfg.route_5xx_threshold)
    transport_politeness.observe(ctx, url, capability, resp.status_code, resp.headers)
    if not global_throttle.pacing_exempt(ctx):
        if adaptive_pacing.pacer.enabled:   # disabled: resp is not even read
            adaptive_pacing.pacer.observe(ScopePolicy.origin_of(url), resp.status_code,
                                          resp.headers.get("retry-after"))
    observations = getattr(ctx, "observations", None)
    if observations is not None:
        observations.observe_certificate(url, resp)
        if not call.host_name:
            observations.note_asked(hop.method, url, resp.status_code)
    if call.host_name:      # the rest describes the URL's own site
        global_throttle.observe_response(ScopePolicy.origin_of(url), resp.status_code, dict(resp.headers))
        return
    if call.answer_note is not None:    # nobody else may read the body
        return
    if (capability != _HEALTH_CAPABILITY and capability not in _SEARCH_CAPABILITIES
            and ctx.server_errors is not None):
        # Passive: a 5xx body is scanned for the follow-up; never raises.
        ctx.server_errors.observe(
            method=hop.method, url=url, status=resp.status_code, capability=capability,
            body_fn=lambda: getattr(resp, "text", ""), request_body=hop.body,
            content_type=next((v for k, v in hop.send_headers.items()
                               if (k or "").lower() == "content-type"), ""))
    if (session and hop.credential_destination and capability != _HEALTH_CAPABILITY
            and session.generation == hop.sent_generation):
        await transport._session_feedback(session, resp.status_code, url)
        await transport._freshness_feedback(session, hop.method, url, resp.status_code)
    if ctx.route_feed is not None and capability not in _SEARCH_CAPABILITIES:
        # route_feed: a route this run first saw now, in any response, goes
        # back to the engagement's worklist (engagement.recrawl; off by default).
        try:
            ctx.route_feed.observe_response(
                capability=capability, method=hop.method, url=url,
                status=resp.status_code, request_headers=hop.send_headers,
                request_body=hop.body, response_headers=dict(resp.headers),
                response_body=lambda: getattr(resp, "text", ""),
                session=session if session and hop.credential_destination else None)
        except Exception:  # boundary: feedback is additive; never fail the send
            pass
    if observations is not None and capability != _HEALTH_CAPABILITY:
        # Passive, before any redirect is followed: an off-scope follow is
        # refused, so this hop is the only place its Location is seen.
        try:
            observations.observe(method=hop.method, url=url, status=resp.status_code,
                                 headers=dict(resp.headers),
                                 body_fn=lambda: getattr(resp, "text", ""))
        except Exception:  # boundary: feedback is additive; never fail the send
            pass


WITHHELD = "[body withheld: it may hold other people's data] "


def _kept_answer(call: SendCall, resp) -> str:
    """The body evidence stores of an answer: all of it, or WITHHELD and the caller's note."""
    if call.answer_note is None:
        return resp.text
    try:
        why = getattr(call.answer_note, "withheld", WITHHELD)       # the caller's own reason
        return why + str(call.answer_note(resp.status_code, resp.text))
    except Exception:  # boundary: an answer nobody could read is not stored either
        return WITHHELD + "(unreadable)"


def ok_outcome(transport, call: SendCall, hop: SendHop, resp, elapsed_ms: float):
    """The final hop's ok outcome, with the full request/response artifact."""
    ctx, session, body = transport.ctx, call.session, hop.body
    kept_body = _kept_answer(call, resp)
    if ctx.self_ownership is not None and call.answer_note is None:
        ctx.self_ownership.observe(
            source="transport", method=hop.method, url=hop.url, status=resp.status_code,
            principal_id=session.principal_id if session and hop.credential_destination else "",
            response_body=resp.text, request_body=body if isinstance(body, str) else None)
    content = getattr(resp, "content", None)
    if cut := str((getattr(resp, "extensions", None) or {}).get(answer_limits.CUT) or ""):
        answer_limits.note(ctx, cut, lost=False)
    return ExecutionOutcome(
        cut=cut, outcome="ok", status=resp.status_code, body=resp.text, headers=dict(resp.headers),
        final_url=hop.url, elapsed_ms=elapsed_ms, body_bytes=content if isinstance(content, bytes) else None,
        artifact=transport._artifact(
            hop.url, "ok", call.session_ref, status=resp.status_code, case_ref=call.case_ref,
            finding_ref=call.finding_ref, method=hop.method, req_headers=hop.send_headers,
            req_body=body if isinstance(body, str) else None,
            resp_headers=dict(resp.headers), resp_body=kept_body,
            capability=call.capability, elapsed_ms=elapsed_ms,
            size_bytes=_response_size(resp)))

