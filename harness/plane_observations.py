"""Burp-plane observations judged in Python.

The Burp plane EXECUTES a plan (Burp's session, its scope check, its identity
pool, Collaborator) and posts what it observed to
POST /test-plans/{plan_id}/observations, under the same single-use dispatch
nonce as /validation-results. Python decides the verdict with the judge its own
validator for that capability uses, records it through
store.persist_plane_submission, and returns it; the extension shows it. A
capability whose Java arm posts observations has no Java verdict class.

The body is typed per capability: exactly one observation field is set, the one
for the plan's capability (OBSERVATION_FIELD). Anything else is refused as
"observation_mismatch" before the nonce is touched.

Evidence-only capabilities (store.capability_can_confirm is False) never return
"confirmed": a positive judgement is recorded as "supported".

Every Burp arm posts observations. POST /validation-results takes only a
plumbing status (accepts_verdict: no typed executor, a refused send, a failed
arm); a verdict there is refused "observations_required".
"""
from __future__ import annotations

from typing import Callable, Optional

from pydantic import BaseModel, Field

from harness.models import PlaneValidationSubmission
from harness.plane_arms import (CollaboratorObservation, DeserializationObservation, FileUploadObservation,
                                IdentityCompareObservation, LogoutInvalidationObservation, OAuthObservation,
                                SessionFixationObservation, SmugglingObservation, SqlInjectionObservation,
                                SubdomainTakeoverObservation, WorkflowReplayObservation, judge_collaborator,
                                judge_deserialization, judge_file_upload, judge_identity_compare,
                                judge_logout_invalidation, judge_oauth, judge_session_fixation, judge_smuggling,
                                judge_sql_injection, judge_subdomain_takeover, judge_workflow_replay)
from harness.plane_verdict import PlaneVerdict as PlaneVerdict
from harness.plane_verdict import from_result as _from_result


class CspClickjackingObservation(BaseModel):
    """csp_clickjacking_validation: the captured response's framing headers.
    A header the response did not carry is null."""
    response_status: Optional[int] = None
    content_type: Optional[str] = None
    content_security_policy: Optional[str] = None
    content_security_policy_report_only: Optional[str] = None
    x_frame_options: Optional[str] = None


class InfoDisclosureObservation(BaseModel):
    """info_disclosure_scan: the captured response. Headers with one name are
    joined by a newline, as in HttpExchange."""
    response_status: Optional[int] = None
    response_headers: dict[str, str] = Field(default_factory=dict)
    response_body: str = ""


class CryptoTransportObservation(BaseModel):
    """crypto_transport_validation: the captured exchange's transport posture.
    No TLS handshake is made by the plane; that check stays local."""
    scheme: str = Field(default="", max_length=16)
    strict_transport_security: Optional[str] = None
    set_cookies: list[str] = Field(default_factory=list)
    request_carries_credentials: bool = False


class WebCachePoisoningObservation(BaseModel):
    """web_cache_poisoning_detection: an X-Forwarded-Host probe carrying `marker`,
    then a clean follow-up. Reflection is in the body or the Location header; an
    unanswered send is posted as not received (an unanswered probe is never a negative)."""
    marker: str = Field(default="", max_length=200)
    probe_received: bool = False
    probe_reflected: bool = False
    followup_received: bool = False
    followup_reflected: bool = False
    followup_cache_status: Optional[str] = None
    followup_age: Optional[str] = None
    not_run: str = Field(default="", max_length=500)    # why the header was not sent; "" when it was


class HeaderInjectionObservation(BaseModel):
    """header_injection_validation: one CRLF probe that appended
    "%0d%0a<marker_header>: <marker_value>" to `parameter`."""
    parameter: str = Field(default="", max_length=200)
    marker_header: str = Field(default="", max_length=200)
    marker_value: str = Field(default="", max_length=200)
    baseline_has_marker: bool = False
    response_received: bool = False
    response_marker_value: Optional[str] = None


class OpenRedirectObservation(BaseModel):
    """open_redirect_validation: one probe that set `parameter` to `injected_url`
    (an off-origin URL), sent without following redirects."""
    parameter: str = Field(default="", max_length=200)
    injected_url: str = Field(default="", max_length=2048)
    response_received: bool = False
    status_code: Optional[int] = None
    location: Optional[str] = Field(default=None, max_length=8192)


class CsrfReadBackObservation(BaseModel):
    """The page showing the state, read before the forged request and twice after;
    *_has_marker: whether that read's body carried the change marker."""
    target: str = Field(default="", max_length=2048)
    field: str = Field(default="", max_length=200)
    before_status: int = -1
    before_has_marker: bool = False
    after_status: int = -1
    after_has_marker: bool = False
    again_status: int = -1
    again_has_marker: bool = False


class CsrfObservation(BaseModel):
    """csrf_validation: the forged request (token removed or invalidated, headers
    a cross-site page cannot send removed, a foreign Origin, cookie kept), the
    no-cookie control and the read-back. A status of -1 = not sent."""
    method: str = Field(default="", max_length=16)
    content_type: Optional[str] = Field(default=None, max_length=200)
    cookie_auth_present: bool = False
    token_carriers: list[str] = Field(default_factory=list)
    removed_headers: list[str] = Field(default_factory=list)
    cross_site_headers: list[str] = Field(default_factory=list)
    set_cookies: list[str] = Field(default_factory=list)
    original_status: int = -1
    text_plain_status: int = -1
    forged_status: int = -1
    anonymous_status: int = -1
    marked_field: Optional[str] = Field(default=None, max_length=200)
    read_back: Optional[CsrfReadBackObservation] = None
    read_back_note: str = Field(default="", max_length=1000)


class SstiProbeObservation(BaseModel):
    """One ssti_validation probe: `payload` (nonce + template expression + nonce)
    set as `parameter`. *_in_response: whether the response body carried the
    evaluated marker (nonce + product + nonce) and the raw payload."""
    parameter: str = Field(default="", max_length=200)
    payload: str = Field(default="", max_length=200)
    response_received: bool = False
    evaluated_in_response: bool = False
    payload_in_response: bool = False


class SstiObservation(BaseModel):
    """ssti_validation: the probes sent, in order (the arm stops after the first
    probe whose response shows the evaluated marker without the raw payload)."""
    probes: list[SstiProbeObservation] = Field(default_factory=list)


class NoSqlObservation(BaseModel):
    """nosql_validation: one probe that set `parameter` to `payload` (a NoSQL
    operator value). baseline_status: the captured response's (-1 = none)."""
    parameter: str = Field(default="", max_length=200)
    payload: str = Field(default="", max_length=200)
    baseline_status: int = -1
    response_received: bool = False
    status_code: Optional[int] = None
    response_body: str = Field(default="", max_length=65536)


class CommandInjectionProbeObservation(BaseModel):
    """One sleep payload `template` ({N} = seconds) sent twice: asking for the
    short and the long sleep. *_ms: wall-clock time; *_received: a response came."""
    template: str = Field(default="", max_length=200)
    short_ms: int = -1
    short_received: bool = False
    long_ms: int = -1
    long_received: bool = False


class CommandInjectionObservation(BaseModel):
    """command_injection_validation: a timing differential on `parameter`, the
    captured request replayed once as the baseline, then each probe."""
    parameter: str = Field(default="", max_length=200)
    short_seconds: int = 0
    long_seconds: int = 0
    baseline_ms: int = -1
    baseline_received: bool = False
    probes: list[CommandInjectionProbeObservation] = Field(default_factory=list)


class CorsObservation(BaseModel):
    """cors_misconfiguration_detection: the captured request resent once with the
    foreign Origin `probe_origin`; the response's CORS header values (None =
    absent)."""
    probe_origin: str = Field(default="", max_length=2048)
    response_received: bool = False
    status_code: Optional[int] = None
    access_control_allow_origin: Optional[str] = Field(default=None, max_length=2048)
    access_control_allow_credentials: Optional[str] = Field(default=None, max_length=200)


class JwtSendObservation(BaseModel):
    """One jwt_validation send. status_code -1 = no response; body capped at
    65536 characters, body_length is the full length."""
    variant: str = Field(default="", max_length=200)
    status_code: int = -1
    body_length: int = 0
    body: str = Field(default="", max_length=65536)


class JwtObservation(BaseModel):
    """jwt_validation: the token's carrier ("" = no JWT on the request) and every
    send, each with no credential but the token under test (removed_headers).
    alg_none and garbled carry forged tokens; no_token is the control, sent once
    a forged token got a 2xx. token_alone_status: the original token alone, sent
    once the garbled token was refused (the captured status when that is the
    captured request; -1 = not sent). When that too was refused, the probes are
    repeated with the non-credential cookies kept (kept_cookie_names):
    token_with_kept_status, then kept_forged (the last answered forged send) and
    kept_no_token (the kept cookies alone, sent once kept_forged got a 2xx)."""
    carrier: str = Field(default="", max_length=300)
    removed_headers: list[str] = Field(default_factory=list, max_length=50)
    original_status: int = 0
    original_body_length: int = 0
    alg_none: Optional[JwtSendObservation] = None
    garbled: Optional[JwtSendObservation] = None
    no_token: Optional[JwtSendObservation] = None
    token_alone_status: int = -1
    kept_cookie_names: list[str] = Field(default_factory=list, max_length=50)
    token_with_kept_status: int = -1
    kept_forged: Optional[JwtSendObservation] = None
    kept_no_token: Optional[JwtSendObservation] = None


class XssProbeObservation(BaseModel):
    """One reflection probe: the payload `template` with `canary` in its __C__ slot,
    set as `parameter`. `body` is the response body (first 65536 characters) when the
    canary came back anywhere in it, else empty; `canary_in_body` is that check over
    the whole body."""
    parameter: str = Field(default="", max_length=200)
    template: str = Field(default="", max_length=200)
    canary: str = Field(default="", max_length=100)
    response_received: bool = False
    canary_in_body: bool = False
    body: str = Field(default="", max_length=65536)
    body_truncated: bool = False


class XssObservation(BaseModel):
    """reflection_context_validation: every payload sent, per mutable parameter."""
    probes: list[XssProbeObservation] = Field(default_factory=list, max_length=400)


class RateLimitSendObservation(BaseModel):
    """One send of the captured request. status_code -1 = no response; `body` is
    the response body's first 16384 characters (Python looks for throttle wording)."""
    status_code: int = -1
    retry_after_present: bool = False
    body: str = Field(default="", max_length=16384)


class RateLimitObservation(BaseModel):
    """bounded_rate_limit_probe: the captured request replayed `burst` times
    back-to-back (Burp's MAX_BURST), every send in order."""
    burst: int = Field(default=0, ge=0, le=100)
    sends: list[RateLimitSendObservation] = Field(default_factory=list, max_length=100)


class WebsocketObservation(BaseModel):
    """websocket_cswsh_validation: whether the captured request is a WebSocket
    handshake (Upgrade: websocket) and carries a Cookie / Authorization; the
    handshake replayed once with the foreign Origin `probe_origin` (status_code
    -1 = not sent or no response)."""
    is_websocket_upgrade: bool = False
    carries_credentials: bool = False
    probe_origin: str = Field(default="", max_length=2048)
    status_code: int = -1


class MassAssignmentSendObservation(BaseModel):
    """One api_security_validation send. status_code -1 = not sent or no
    response; body capped at 65536 characters."""
    sent: bool = False
    status_code: int = -1
    body: str = Field(default="", max_length=65536)


class MassAssignmentObservation(BaseModel):
    """api_security_validation (mass assignment): the captured write resent with
    `"field_name": field_value_json` added to its JSON object body, with a read
    of the resource before and after it. A create-style write (a POST whose
    captured response named the object it created) reads the captured object
    before and the probe's created object after (`read_targets` says which)."""
    method: str = Field(default="", max_length=20)
    body_is_json_object: bool = False
    field_name: str = Field(default="", max_length=200)
    field_value_json: str = Field(default="", max_length=200)
    field_already_in_request: bool = False
    captured_response_body: str = Field(default="", max_length=65536)
    create_style: bool = False
    read_targets: str = Field(default="", max_length=2048)
    before: MassAssignmentSendObservation = Field(default_factory=MassAssignmentSendObservation)
    write: MassAssignmentSendObservation = Field(default_factory=MassAssignmentSendObservation)
    after: MassAssignmentSendObservation = Field(default_factory=MassAssignmentSendObservation)


class RaceAttemptObservation(BaseModel):
    """One concurrent replay: status_code -1 = no response; body capped at 16384."""
    status_code: int = -1
    body: str = Field(default="", max_length=16384)


class RaceObservation(BaseModel):
    """race_condition_validation: the captured request (its method, its body
    capped at 16384, its captured response status) replayed concurrently, every
    attempt."""
    method: str = Field(default="", max_length=20)
    request_body: str = Field(default="", max_length=16384)
    original_status: Optional[int] = None
    attempts: list[RaceAttemptObservation] = Field(default_factory=list, max_length=100)


class PlaneObservationSubmission(BaseModel):
    """POST /test-plans/{plan_id}/observations: what one Burp-plane run of the
    plan observed. `dispatch_nonce`, `executor` and `source_exchange_hash` are
    checked exactly as for /validation-results."""
    source_exchange_hash: str = Field(default="", max_length=128)
    executor: str = Field(default="", max_length=200)
    dispatch_nonce: str = Field(default="", max_length=128)
    csp_clickjacking: Optional[CspClickjackingObservation] = None
    info_disclosure: Optional[InfoDisclosureObservation] = None
    crypto_transport: Optional[CryptoTransportObservation] = None
    web_cache_poisoning: Optional[WebCachePoisoningObservation] = None
    header_injection: Optional[HeaderInjectionObservation] = None
    open_redirect: Optional[OpenRedirectObservation] = None
    csrf: Optional[CsrfObservation] = None
    ssti: Optional[SstiObservation] = None
    nosql: Optional[NoSqlObservation] = None
    command_injection: Optional[CommandInjectionObservation] = None
    cors: Optional[CorsObservation] = None
    jwt: Optional[JwtObservation] = None
    xss: Optional[XssObservation] = None
    rate_limit: Optional[RateLimitObservation] = None
    websocket: Optional[WebsocketObservation] = None
    mass_assignment: Optional[MassAssignmentObservation] = None
    race: Optional[RaceObservation] = None
    file_upload: Optional[FileUploadObservation] = None
    deserialization: Optional[DeserializationObservation] = None
    oauth: Optional[OAuthObservation] = None
    smuggling: Optional[SmugglingObservation] = None
    sql_injection: Optional[SqlInjectionObservation] = None
    workflow_replay: Optional[WorkflowReplayObservation] = None
    identity_compare: Optional[IdentityCompareObservation] = None
    session_fixation: Optional[SessionFixationObservation] = None
    logout_invalidation: Optional[LogoutInvalidationObservation] = None
    collaborator: Optional[CollaboratorObservation] = None
    subdomain_takeover: Optional[SubdomainTakeoverObservation] = None


def _judge_csp(obs: CspClickjackingObservation, plan: dict, can_confirm: bool) -> PlaneVerdict:
    from harness.models import HttpExchange
    from harness.validators.csp_validator import CspValidator, FetchedHeaders
    url = plan.get("url") or ""
    headers = {name: value for name, value in (
        ("Content-Type", obs.content_type),
        ("Content-Security-Policy", obs.content_security_policy),
        ("Content-Security-Policy-Report-Only", obs.content_security_policy_report_only),
        ("X-Frame-Options", obs.x_frame_options)) if value is not None}
    fetched = FetchedHeaders(headers)
    fetched.status, fetched.final_url = obs.response_status, url
    result = CspValidator().judge_headers(plan.get("finding_class") or "clickjacking",
                                          HttpExchange(url=url, method="GET"), fetched, "burp")
    return _from_result(result, can_confirm)


def _judge_info_disclosure(obs: InfoDisclosureObservation, plan: dict, can_confirm: bool) -> PlaneVerdict:
    from harness.models import HttpExchange
    from harness.error_disclosure import scan_exchange
    from harness.validators.verbose_error_validator import claims_verbose_error_text, judge_scan
    finding_class = plan.get("finding_class") or ""
    matches = scan_exchange(HttpExchange(url=plan.get("url") or "", method="GET",
                                         response_status=obs.response_status,
                                         response_headers=obs.response_headers,
                                         response_body=obs.response_body))
    return _from_result(judge_scan(matches, finding_class, claims_verbose_error_text(finding_class)), can_confirm)


def _judge_crypto_transport(obs: CryptoTransportObservation, plan: dict, can_confirm: bool) -> PlaneVerdict:
    from harness.validators.crypto_validator import (CryptoTestResult, check_cleartext, check_cookies,
                                                     check_hsts, judge_transport)
    scheme = obs.scheme.lower()
    cookies = [c for c in obs.set_cookies if c.strip()]
    first = (check_cleartext(scheme, obs.request_carries_credentials or bool(cookies)) if scheme == "http"
             else CryptoTestResult("TLS Configuration", True, "low",
                                   "TLS handshake not checked: the Burp plane posts the exchange only", "",
                                   checked=False))
    tests = [first, check_hsts(scheme, obs.strict_transport_security), check_cookies(cookies)]
    return _from_result(judge_transport(tests, plan.get("finding_class") or ""), can_confirm)


def _judge_cache_poisoning(obs: WebCachePoisoningObservation, plan: dict, can_confirm: bool) -> PlaneVerdict:
    from harness.validators.web_cache_poisoning_validator import judge_unkeyed_header
    if not obs.marker.strip():
        return PlaneVerdict("inconclusive", 0.0, "No probe marker was observed for the cache-poisoning check.", "")
    if obs.not_run:
        return PlaneVerdict("inconclusive", 0.0, f"Web cache poisoning check not run: {obs.not_run}.", "")
    test = judge_unkeyed_header(obs.marker, obs.probe_received and obs.probe_reflected,
                                obs.followup_received and obs.followup_reflected,
                                obs.followup_cache_status, obs.followup_age)
    if not test.vulnerable and not obs.probe_received:
        # The leg's rule: a probe that never reached the target cannot show a primitive.
        # An unanswered follow-up changes nothing: the leg sends it only after a reflected probe,
        # which is already a candidate, and a probe that was not reflected is a negative.
        return PlaneVerdict("inconclusive", 0.0, "Web cache poisoning check incomplete: the poisoning probe got no "
                                                 "response; not a negative result.", "")
    if not test.vulnerable:
        return PlaneVerdict("rejected", 0.1, f"No unkeyed-input cache poisoning primitive observed: {test.detail}", "")
    # The validator never confirms this class (no second-client retrieval proof):
    # a primitive is a candidate, recorded as supported evidence.
    return PlaneVerdict("supported", 0.4,
                        f"Web cache poisoning CANDIDATE (not confirmed): {test.test_name}: {test.detail}",
                        f"{test.evidence} ({test.severity})")


def _judge_header_injection(obs: HeaderInjectionObservation, plan: dict, can_confirm: bool) -> PlaneVerdict:
    from harness.validators.header_injection_validator import judge_header_probe
    if not obs.parameter:
        return PlaneVerdict("invalid", 0.0, "Not applicable: no URL/redirect-shaped parameter on this request to "
                                            "carry the CRLF probe.", "")
    if not (obs.marker_header and obs.marker_value):
        return PlaneVerdict("inconclusive", 0.0, "No CRLF probe marker was observed.", "")
    if not obs.response_received:
        return PlaneVerdict("inconclusive", 0.0, "No response was received for the header injection probe.", "")
    test = judge_header_probe(obs.parameter, obs.marker_header, obs.marker_value, obs.baseline_has_marker,
                              obs.response_marker_value)
    if not test.checked:
        return PlaneVerdict("invalid", 0.0, test.detail, "")
    if test.vulnerable:
        status = "confirmed" if can_confirm else "supported"
        return PlaneVerdict(status, 0.9, f"Header injection: {test.test_name}: {test.detail}", test.evidence)
    return PlaneVerdict("rejected", 0.2, test.detail, f"param={obs.parameter}")


def _judge_open_redirect(obs: OpenRedirectObservation, plan: dict, can_confirm: bool) -> PlaneVerdict:
    from urllib.parse import urlsplit
    from harness.validators.open_redirect_validator import judge_redirect_response
    if not obs.parameter:
        return PlaneVerdict("invalid", 0.0, "Not applicable: no redirect-shaped parameter on this request to point "
                                            "off-origin.", "")
    sentinel = (urlsplit(obs.injected_url.strip()).hostname or "").lower()
    if not sentinel:
        return PlaneVerdict("inconclusive", 0.0, "No off-origin probe URL was observed for the open redirect check.", "")
    if not obs.response_received or obs.status_code is None:
        return PlaneVerdict("inconclusive", 0.0, "No response was received for the open redirect probe.", "")
    location = obs.location or ""
    evidence = f"param={obs.parameter} | Injected: {obs.injected_url} | HTTP {obs.status_code} | Location: {location}"
    outcome = judge_redirect_response(obs.status_code, location, plan.get("url") or "", sentinel)
    if outcome == "confirmed":
        return PlaneVerdict("confirmed" if can_confirm else "supported", 0.9,
                            f"Open redirect confirmed: parameter {obs.parameter!r} controls the Location the server "
                            f"redirects to (off-origin host {sentinel!r}).", evidence)
    if outcome == "no_location":
        return PlaneVerdict("invalid", 0.0, f"HTTP {obs.status_code} is a redirect but carried no Location header: "
                                            "nothing to judge.", evidence)
    if outcome == "candidate":
        # The probe host reached Location, but a browser would not leave the site.
        return PlaneVerdict("supported", 0.3, "Open-redirect candidate (unconfirmed): the parameter reaches the "
                                              "Location header, but no redirect to the off-origin host was observed.",
                            evidence)
    return PlaneVerdict("rejected", 0.2, f"No off-origin redirect: parameter {obs.parameter!r} does not control the "
                                         "redirect target.", evidence)


def _judge_csrf(obs: CsrfObservation, plan: dict, can_confirm: bool) -> PlaneVerdict:
    from harness.validators.csrf_validator import (CsrfProbe, CsrfReadBack, judge_csrf_probe, preflight_reason,
                                                   session_cookie_samesite)
    rb = obs.read_back
    # The body went as text/plain (a no-cors fetch() sends that) and was accepted:
    # no preflight stands between a foreign page and the request.
    text_plain_accepted = 200 <= obs.text_plain_status < 300
    probe = CsrfProbe(
        method=obs.method, cookie_auth_present=obs.cookie_auth_present, token_found=bool(obs.token_carriers),
        original_status=obs.original_status, forged_status=obs.forged_status,
        anonymous_status=obs.anonymous_status,
        read_back=CsrfReadBack(rb.target, rb.field, rb.before_status, rb.before_has_marker, rb.after_status,
                               rb.after_has_marker, rb.again_status, rb.again_has_marker) if rb else None,
        read_back_note=obs.read_back_note,
        preflight=None if text_plain_accepted else preflight_reason(obs.method, obs.content_type),
        samesite=session_cookie_samesite(obs.set_cookies))
    judged = judge_csrf_probe(probe)
    if obs.text_plain_status >= 0:
        variant = ("the body was sent as text/plain, as a cross-site no-cors fetch() can send it"
                   if text_plain_accepted else
                   f"the body sent as text/plain was refused (status {obs.text_plain_status}), so it was sent "
                   f"as captured (Content-Type {obs.content_type})")
    else:
        variant = ""
    probe_note = " | ".join(part for part in (
        f"token carriers: {', '.join(obs.token_carriers) or 'none'}",
        f"removed (a cross-site page cannot send them): {', '.join(obs.removed_headers) or 'none'}",
        f"sent as a cross-site form: {', '.join(obs.cross_site_headers)}, no Referer",
        variant,
        f"change marker appended to field '{obs.marked_field}'" if obs.marked_field else "") if part)
    status = judged.status
    if status == "confirmed" and not can_confirm:
        status = "supported"
    confidence = 0.0 if status == "invalid" else judged.confidence
    return PlaneVerdict(status, confidence, judged.summary,
                        f"{judged.detail} | {probe_note}" if judged.detail else probe_note)


def _judge_ssti(obs: SstiObservation, plan: dict, can_confirm: bool) -> PlaneVerdict:
    from harness.validators.ssti_validator import evaluated_marker, judge_ssti_probe
    probes = [p for p in obs.probes if evaluated_marker(p.payload)]
    if not obs.probes:
        return PlaneVerdict("invalid", 0.0, "Not applicable: no mutable URL/body parameter on this request to "
                                            "carry a template probe.", "")
    if not probes:
        return PlaneVerdict("invalid", 0.0, "No SSTI probe to judge: none of the posted probes has the leg's "
                                            "nonce-wrapped shape.", "")
    answered = [p for p in probes if p.response_received]
    outcomes = [(p, judge_ssti_probe(p.evaluated_in_response, p.payload_in_response)) for p in answered]
    for wanted, status, confidence, text in (
            ("confirmed", "confirmed" if can_confirm else "supported", 0.95,
             "a template expression was evaluated server-side: the response carried the product between the "
             "probe's nonce boundaries, not the raw expression"),
            ("candidate", "supported", 0.5,
             "the evaluated product appeared, but the raw template expression survived too (partial evaluation "
             "or a coincidence): worth a manual check, not a confirmation")):
        hit = next((p for p, outcome in outcomes if outcome == wanted), None)
        if hit is not None:
            marker = evaluated_marker(hit.payload)
            return PlaneVerdict(status, confidence, f"SSTI in parameter {hit.parameter!r}: {text}.",
                                f"param={hit.parameter} | payload={hit.payload} | evaluated={marker}")
    params = sorted({p.parameter for p in probes})
    if len(answered) < len(probes):
        return PlaneVerdict("inconclusive", 0.0,
                            f"SSTI check incomplete: {len(probes) - len(answered)} of {len(probes)} probe(s) got "
                            "no response; not a negative result.", f"params={', '.join(params)}")
    return PlaneVerdict("rejected", 0.7,
                        f"No template evaluation was observed across {len(probes)} probe(s) of "
                        f"{len(params)} parameter(s).", f"params={', '.join(params)}")


def _judge_nosql(obs: NoSqlObservation, plan: dict, can_confirm: bool) -> PlaneVerdict:
    from harness.validators.nosql_validator import judge_operator_probe
    if not obs.parameter:
        return PlaneVerdict("invalid", 0.0, "Not applicable: no non-cookie parameter on this request to carry a "
                                            "NoSQL operator.", "")
    status_code = obs.status_code if obs.response_received else None
    outcome, signature = judge_operator_probe(obs.baseline_status, status_code, obs.response_body)
    evidence = (f"param={obs.parameter} | payload={obs.payload} | baseline={obs.baseline_status} "
                f"injected={status_code if status_code is not None else 'none'}")
    positive = "confirmed" if can_confirm else "supported"
    if outcome == "no_response":
        return PlaneVerdict("inconclusive", 0.0, "No response was received for the NoSQL operator-injection probe.",
                            evidence)
    if outcome == "error":
        return PlaneVerdict(positive, 0.85,
                            f"A NoSQL operator in parameter {obs.parameter!r} produced a database/driver error "
                            f"(signature {signature!r}): the value reaches a NoSQL query unsanitised.",
                            f"{evidence} | signature={signature}")
    if outcome == "flip":
        return PlaneVerdict(positive, 0.8,
                            f"A NoSQL operator in parameter {obs.parameter!r} turned a denied request "
                            f"({obs.baseline_status}) into a success ({status_code}).", evidence)
    return PlaneVerdict("rejected", 0.65, f"The NoSQL operator in parameter {obs.parameter!r} produced neither a "
                                          "database error nor a status flip.", evidence)


def _judge_command_injection(obs: CommandInjectionObservation, plan: dict, can_confirm: bool) -> PlaneVerdict:
    from harness.validators.command_injection_validator import judge_sleep_timing
    if not obs.parameter:
        return PlaneVerdict("invalid", 0.0, "Not applicable: no mutable URL/body parameter on this request to "
                                            "carry a sleep payload.", "")
    if not 0 < obs.short_seconds < obs.long_seconds or not obs.probes:
        return PlaneVerdict("invalid", 0.0, "No usable timing probe to judge (no probe, or the short and long "
                                            "sleeps are not two increasing durations).", "")
    timings = f"short={obs.short_seconds}s long={obs.long_seconds}s baseline={obs.baseline_ms}ms"
    # A send with no response (a timeout looks slow) carries no timing evidence.
    answered = [p for p in obs.probes if p.short_received and p.long_received] if obs.baseline_received else []
    judged = [(p, judge_sleep_timing(obs.baseline_ms, p.short_ms, p.long_ms, obs.short_seconds, obs.long_seconds))
              for p in answered]
    for wanted, confidence, text in (
            ("timing", 0.75, "the response-time delta tracks the requested sleep difference, consistent with "
                             "the injected sleep running server-side"),
            ("slow", 0.4, "both sleep probes were slower than the baseline, but the delta did not track the "
                          "requested difference: imprecise timing or unrelated slowness")):
        hit = next((p for p, outcome in judged if outcome == wanted), None)
        if hit is not None:
            return PlaneVerdict("confirmed" if can_confirm and wanted == "timing" else "supported", confidence,
                                f"Command injection timing signal for parameter {obs.parameter!r}: {text}.",
                                f"param={obs.parameter} | payload={hit.template} | {timings} | "
                                f"short_ms={hit.short_ms} long_ms={hit.long_ms}")
    if len(answered) < len(obs.probes):
        return PlaneVerdict("inconclusive", 0.0, "Command injection timing check incomplete: a send got no "
                                                 "response, so its timing proves nothing; not a negative result.",
                            f"param={obs.parameter} | {timings}")
    return PlaneVerdict("rejected", 0.7, f"No timing evidence of command injection for parameter {obs.parameter!r} "
                                         f"across {len(obs.probes)} payload(s).", f"param={obs.parameter} | {timings}")


def _judge_cors(obs: CorsObservation, plan: dict, can_confirm: bool) -> PlaneVerdict:
    from harness.validators.cors_validator import judge_origin_response
    origin = obs.probe_origin.strip()
    if not origin:
        return PlaneVerdict("inconclusive", 0.0, "No foreign probe Origin was observed for the CORS check.", "")
    if not obs.response_received:
        return PlaneVerdict("inconclusive", 0.0, "No response was received for the CORS probe request.", "")
    test = judge_origin_response(origin, obs.access_control_allow_origin, obs.access_control_allow_credentials)
    if test.vulnerable:
        return PlaneVerdict("confirmed" if can_confirm else "supported", 0.95,
                            f"CORS misconfiguration CONFIRMED: {test.test_name}: {test.detail}", test.evidence)
    note = "" if test.passed else f" Informational, unconfirmed: {test.test_name}: {test.detail}."
    return PlaneVerdict("rejected", 0.2, "No exploitable CORS misconfiguration: the probe origin is not granted "
                                         f"access (only Origin reflection was probed by the Burp plane).{note}",
                        test.evidence)


def _jwt_send(send: Optional[JwtSendObservation]) -> tuple[int | None, str] | None:
    if send is None:
        return None
    return (send.status_code if send.status_code >= 0 else None, send.body)


def _judge_jwt(obs: JwtObservation, plan: dict, can_confirm: bool) -> PlaneVerdict:
    from harness.validators.jwt_forge_validator import judge_forged_token, token_accepted
    if not obs.carrier.strip():
        return PlaneVerdict("invalid", 0.0, "No JWT was found on this request for jwt_validation to target: not as "
                                            "an Authorization bearer token, in another header, or in a cookie. "
                                            "jwt_validation only applies to JWTs, not opaque tokens.", "")
    carried = (f"token carrier={obs.carrier} | removed from the probes: "
               f"{', '.join(obs.removed_headers) or 'none'}")

    def detail(*sends: Optional[JwtSendObservation]) -> str:
        parts = [f"original status={obs.original_status} len={obs.original_body_length}"]
        parts += [f"{s.variant} status={s.status_code} len={s.body_length}" for s in sends if s is not None]
        return " | ".join(parts + [carried])

    def judged(send: JwtSendObservation, control: Optional[JwtSendObservation]) -> tuple[str, float, str]:
        return judge_forged_token(send.variant or "forged", obs.original_status, obs.original_body_length,
                                  (send.status_code if send.status_code >= 0 else None, send.body),
                                  send.body_length, _jwt_send(control))

    def verdict(outcome: str, confidence: float, summary: str, evidence: str) -> PlaneVerdict:
        if outcome == "confirmed" and not can_confirm:
            outcome = "supported"
        return PlaneVerdict(outcome, 0.0 if outcome == "inconclusive" else confidence, summary, evidence)

    alg = obs.alg_none
    if alg is not None and token_accepted(alg.status_code, alg.body):
        return verdict(*judged(alg, obs.no_token), detail(alg, obs.no_token))
    garbled = obs.garbled
    if garbled is None or garbled.status_code < 0:
        return PlaneVerdict("inconclusive", 0.0, "No response was received for the garbled-signature probe.",
                            carried)
    outcome, confidence, summary = judged(garbled, obs.no_token)
    evidence = detail(alg, garbled, obs.no_token)
    if token_accepted(garbled.status_code, garbled.body):
        return verdict(outcome, confidence, summary, evidence)
    # The forged tokens were refused. That shows the signature is checked only
    # if the original token alone (same carrier, no other credential) is accepted.
    if 200 <= obs.token_alone_status < 300:
        return verdict(outcome, confidence, summary, evidence)
    summary = (f"The forged token was refused, but so was the original token alone (status "
               f"{obs.token_alone_status}) once the request's other credentials were removed: the request needs "
               "more than the token, so the refusal does not show that the signature is verified.")
    evidence = f"{evidence} | original token alone status={obs.token_alone_status}"
    if not obs.kept_cookie_names:
        return verdict("inconclusive", 0.3, summary, evidence)
    # Repeated with the cookies that look like no credential kept.
    evidence += (f" | cookies kept (not credential-like): {', '.join(obs.kept_cookie_names)} | original token "
                 f"with them status={obs.token_with_kept_status}")
    if not 200 <= obs.token_with_kept_status < 300:
        return verdict("inconclusive", 0.3, f"{summary} With the cookies that do not look like credentials kept, "
                                            f"the original token was refused too (status "
                                            f"{obs.token_with_kept_status}).", evidence)
    kept = obs.kept_forged
    if kept is None or kept.status_code < 0:
        return verdict("inconclusive", 0.3, "The original token was accepted with the non-credential cookies "
                                            "kept, but no forged probe with them was answered.", evidence)
    outcome, confidence, summary = judged(kept, obs.kept_no_token)
    evidence = f"{evidence} | {kept.variant} with them status={kept.status_code} len={kept.body_length}"
    if outcome == "confirmed":
        # A kept cookie may still be what authenticates (a name rule cannot know).
        return PlaneVerdict("supported", 0.6, f"{summary} But the probes kept cookies the request needs, and one "
                                              "of them may still be what authenticates it, so this is a lead to "
                                              "check by hand, not a confirmed signature bypass.", evidence)
    return verdict(outcome, confidence, summary, evidence)


_XSS_MIN_CANARY = 8


def _judge_xss(obs: XssObservation, plan: dict, can_confirm: bool) -> PlaneVerdict:
    """The former XssPayloadLogic.classify, per probe (validators.reflection_context):
    the first probe whose payload executes where it landed confirms; a canary that came
    back without an executable payload is supported; no canary at all is rejected."""
    from harness.validators import reflection_context as rc
    if not obs.probes:
        return PlaneVerdict("inconclusive", 0.0,
                            "No mutable URL/body parameter was available for reflection validation.", "")
    probes = [p for p in obs.probes if len(p.canary) >= _XSS_MIN_CANARY and rc.CANARY_SLOT in p.template]
    if not probes:
        return PlaneVerdict("invalid", 0.0, "None of the posted reflection probes carries a payload template "
                                            f"with a {rc.CANARY_SLOT} slot and a canary of {_XSS_MIN_CANARY}+ "
                                            "characters.", "")
    answered = [p for p in probes if p.response_received]
    echoed = None
    for p in answered:
        verdict = rc.classify(p.template, p.canary, p.body)
        if verdict == rc.CONFIRMED:
            return PlaneVerdict("confirmed" if can_confirm else "supported", 0.9,
                                "The injected payload, unique canary included, came back unescaped where it "
                                f"executes ({rc.payload_context(p.template)}) for parameter {p.parameter!r}.",
                                f"param={p.parameter} payload={p.template}")
        if echoed is None and (verdict == rc.SUPPORTED or p.canary_in_body):
            echoed = p
    templates = len({p.template for p in probes})
    params = sorted({p.parameter for p in probes})
    unanswered = len(probes) - len(answered)
    note = f" ({unanswered} of {len(probes)} probe(s) got no response)" if unanswered else ""
    if echoed is not None:
        truncated = " | body truncated at 65536 characters: a reflection past it was not inspected" \
            if echoed.body_truncated else ""
        return PlaneVerdict("supported", 0.6,
                            f"Content was reflected for parameter {echoed.parameter!r} but no breakout payload came "
                            f"back unescaped in an executable context across {templates} tried{note} -- this does "
                            "not by itself prove executable XSS.",
                            f"param={echoed.parameter} payload={echoed.template}{truncated}")
    if not answered:
        return PlaneVerdict("inconclusive", 0.0, f"No reflection probe got a response ({len(probes)} sent); "
                                                 "not a negative result.", f"params={', '.join(params)}")
    return PlaneVerdict("rejected", 0.72, f"No reflection was observed for any of {templates} payloads across "
                                          f"{len(params)} parameter(s){note}.", f"params={', '.join(params)}")


def _judge_rate_limit(obs: RateLimitObservation, plan: dict, can_confirm: bool) -> PlaneVerdict:
    """rate_limit_validator's polarity (the hypothesis is a MISSING rate limit): a
    throttle signal on any send means the endpoint IS limited (rejected); no
    throttle across the burst is an observation only (supported at most, never
    confirmed: a valid-request burst cannot establish a missing limit)."""
    from harness.validators.rate_limit_validator import is_throttle_signal
    sends = obs.sends
    statuses = [s.status_code for s in sends]
    for i, send in enumerate(sends, 1):
        if send.status_code >= 0 and is_throttle_signal(send.status_code, send.retry_after_present, send.body):
            return PlaneVerdict("rejected", 0.2, f"Rate limiting engaged after {i} of {len(sends)} request(s) "
                                                 "-- the endpoint IS limited (429/503, Retry-After or throttle "
                                                 "wording).", f"statuses={statuses}")
    answered = [s for s in sends if s.status_code >= 0]
    if len(answered) < 2:
        return PlaneVerdict("inconclusive", 0.0, f"Only {len(answered)} of {len(sends)} burst request(s) got a "
                                                 "response -- too few for any claim.", f"statuses={statuses}")
    if len(answered) < len(sends):
        return PlaneVerdict("inconclusive", 0.0, f"Rate-limit check incomplete: {len(sends) - len(answered)} of "
                                                 f"{len(sends)} request(s) got no response; an unanswered request "
                                                 "may itself have been throttled or dropped. Not a negative result.",
                            f"statuses={statuses}")
    return PlaneVerdict("supported", 0.3 if len(answered) >= 5 else 0.15,
                        f"OBSERVATION (not confirmed): {len(answered)} back-to-back replays of the captured request "
                        f"drew no 429/503, Retry-After or throttle wording. A {len(answered)}-request burst is weak evidence: it "
                        "cannot establish a missing rate limit or lockout (that needs an invalid-credential burst "
                        "against an explicit policy window).", f"statuses={statuses}")


def _judge_websocket(obs: WebsocketObservation, plan: dict, can_confirm: bool) -> PlaneVerdict:
    """websocket_validator's rule: a completed upgrade (101) for a spoofed Origin is
    the CSWSH finding (0.85) whether or not the handshake carried credentials (the
    summary says which); any other status is rejected (0.2); no response is not a
    negative result."""
    if not obs.is_websocket_upgrade:
        return PlaneVerdict("invalid", 0.0, "This request is not a WebSocket handshake (no Upgrade: websocket) "
                                            "-- websocket_cswsh_validation does not apply.", "")
    evidence = f"Origin: {obs.probe_origin} -> status {obs.status_code}; credentials on the handshake: " \
               f"{'yes' if obs.carries_credentials else 'no'}"
    if obs.status_code < 0 or not obs.probe_origin.strip():
        return PlaneVerdict("inconclusive", 0.0, "The foreign-Origin handshake replay got no response; not a "
                                                 "negative result.", evidence)
    if obs.status_code == 101:
        auth = ("on a handshake that carried the captured Cookie/Authorization, so an attacker page can open an "
                "authenticated socket as the victim (Cross-Site WebSocket Hijacking)" if obs.carries_credentials
                else "but the captured handshake carried no Cookie/Authorization, so impact depends on whether the "
                     "socket is authenticated by ambient credentials")
        return PlaneVerdict("confirmed" if can_confirm else "supported", 0.85,
                            f"The server completed the WebSocket upgrade (101) despite a spoofed Origin, {auth}.",
                            evidence)
    return PlaneVerdict("rejected", 0.2, f"The server did not upgrade the connection for a spoofed Origin (status "
                                         f"{obs.status_code}) -- consistent with Origin validation, though another "
                                         "handshake requirement may also be the reason.", evidence)


def _json_or_none(text: str):
    import json
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        return None


def _judge_mass_assignment(obs: MassAssignmentObservation, plan: dict, can_confirm: bool) -> PlaneVerdict:
    """api_security_validator's mass-assignment rule over the posted reads: only a
    controlled change (a 2xx read before the write without the value, an accepted
    write, a 2xx read after it with the value) is the finding; a stored value with
    no clean baseline, an echo or a value already set is a candidate
    (inconclusive); an accepted write whose read-back got no response is
    incomplete; anything else is no evidence (rejected 0.2). Java's extra guard
    stays: the captured response already carrying the value counts as "already
    set". Values compare as parsed JSON, type included (1 is not true)."""
    from harness.validators.api_security_validator import field_values
    method = obs.method.upper()
    if method not in ("POST", "PUT", "PATCH"):
        return PlaneVerdict("invalid", 0.0, "api_security_validation's mass-assignment probe only applies to "
                                            f"create/update requests (POST/PUT/PATCH); this request is {method}.", "")
    if not obs.body_is_json_object:
        return PlaneVerdict("invalid", 0.0, "Request body is not a JSON object ({...}) -- the mass-assignment "
                                            "probe requires an object-shaped body to inject a field into.", "")
    field = obs.field_name
    if obs.field_already_in_request:
        return PlaneVerdict("invalid", 0.0, f"The field {field!r} was already present in the original request body "
                                            "-- not a useful probe for blind mass assignment.", "")
    value = _json_or_none(obs.field_value_json)
    if not field or value is None:
        return PlaneVerdict("invalid", 0.0, "The posted probe names no field or no JSON value.", "")

    def holds(body: str) -> bool:
        return any(type(v) is type(value) and v == value for v in field_values(_json_or_none(body), field))

    def ok(send: MassAssignmentSendObservation) -> bool:
        return 200 <= send.status_code < 300

    before, write, after = obs.before, obs.write, obs.after
    shown = f"{field}={obs.field_value_json}"
    evidence = (f"read before status={before.status_code} | write status={write.status_code} | read after "
                f"status={after.status_code}" + (f" | {obs.read_targets}" if obs.read_targets else ""))
    if write.status_code < 0:
        return PlaneVerdict("inconclusive", 0.0, "No response was received for the mass-assignment probe request.",
                            evidence)
    already = (ok(before) and holds(before.body)) or holds(obs.captured_response_body)
    stored = ok(after) and holds(after.body)
    baseline = ok(before) and _json_or_none(before.body) is not None   # a readable JSON baseline
    candidate = "Candidate only, not confirmed: "
    if stored and baseline and not already:
        return PlaneVerdict("confirmed" if can_confirm else "supported", 0.75,
                            f"An unexpected field ({shown}), absent from a baseline read, was sent in an accepted "
                            f"write (status {write.status_code}), and an independent read-back shows the submitted "
                            "value -- the endpoint binds request-body fields it does not expect into the stored "
                            "object, without an allowlist of settable fields.", evidence)
    if stored:
        why = "the value was already set before the write" if already else "no JSON baseline could be read"
        return PlaneVerdict("inconclusive", 0.0, f"{candidate}the read-back shows {shown} after an accepted write, "
                                                 f"but {why}, so no controlled change was shown.", evidence)
    if holds(write.body):
        return PlaneVerdict("inconclusive", 0.0, f"{candidate}the write's response (status {write.status_code}) "
                                                 f"echoed {shown}, but no independent read-back showed it stored -- "
                                                 "an echo alone is not mass assignment (a validation error naming "
                                                 "the field echoes it too).", evidence)
    if already:
        return PlaneVerdict("inconclusive", 0.0, f"{candidate}{shown} was already set before the write, and the "
                                                 "write did not show the field being bound.", evidence)
    if ok(write) and after.sent and after.status_code < 0:
        return PlaneVerdict("inconclusive", 0.0, f"The write was accepted (status {write.status_code}) but its "
                                                 f"read-back got no response, so whether {field} was stored is "
                                                 "unknown; not a negative result.", evidence)
    return PlaneVerdict("rejected", 0.2, f"Unexpected field {shown} not reflected back (status {write.status_code}) "
                                         "and not seen persisted -- no evidence of mass assignment from this probe.",
                        evidence)


def _judge_race(obs: RaceObservation, plan: dict, can_confirm: bool) -> PlaneVerdict:
    """race_condition_validator's generic burst rule: GET and session/token-issuing
    requests do not apply; two or more clean successes are a LEAD only (repeated
    success does not show a one-time limit was exceeded, and the plane has no state
    read-back): supported 0.3 at most, never confirmed; fewer is no evidence."""
    from types import SimpleNamespace
    from harness.validators.race_condition_validator import is_session_issuing, looks_clean
    method = obs.method.upper()
    if method == "GET":
        return PlaneVerdict("invalid", 0.0, "GET requests are (should be) idempotent -- no check-then-act state "
                                            "change to race.", "")
    if is_session_issuing(SimpleNamespace(url=plan.get("url") or "", request_body=obs.request_body)):
        return PlaneVerdict("invalid", 0.0, "Not applicable: this endpoint issues a session or token; repeated "
                                            "concurrent logins/token grants are expected to succeed.", "")
    answered = [a for a in obs.attempts if a.status_code >= 0]
    counts: dict[int, int] = {}
    for a in answered:
        counts[a.status_code] = counts.get(a.status_code, 0) + 1
    evidence = f"Status code distribution across the burst of {len(obs.attempts)}: {counts}"
    if len(answered) < 2:
        return PlaneVerdict("inconclusive", 0.0, f"Only {len(answered)}/{len(obs.attempts)} burst requests got a "
                                                 "response -- too few to draw a conclusion.", evidence)
    clean = sum(1 for a in answered if looks_clean(a.status_code, a.body, obs.original_status))
    if clean >= 2:
        return PlaneVerdict("supported", 0.3, f"Lead, not confirmed (no state read-back): {clean} of {len(answered)} "
                                              "concurrent requests came back looking like a clean success (status "
                                              "matching the original, no rejection wording). Repeated success does "
                                              "not show a one-time limit was exceeded: read back the operation's "
                                              "effect (balance, use count, stock) to confirm.", evidence)
    if len(answered) < len(obs.attempts):
        return PlaneVerdict("inconclusive", 0.0, f"Race burst incomplete: {len(obs.attempts) - len(answered)} of "
                                                 f"{len(obs.attempts)} send(s) got no response; not a negative "
                                                 "result.", evidence)
    return PlaneVerdict("rejected", 0.2, f"{clean} of {len(answered)} concurrent requests looked like clean "
                                         "successes -- no evidence of a race condition from this burst.", evidence)


# capability -> (body field, judge(observation, plan row, can_confirm)).
_JUDGES: dict[str, tuple[str, Callable[..., PlaneVerdict]]] = {
    "csp_clickjacking_validation": ("csp_clickjacking", _judge_csp),
    "info_disclosure_scan": ("info_disclosure", _judge_info_disclosure),
    "crypto_transport_validation": ("crypto_transport", _judge_crypto_transport),
    "web_cache_poisoning_detection": ("web_cache_poisoning", _judge_cache_poisoning),
    "header_injection_validation": ("header_injection", _judge_header_injection),
    "open_redirect_validation": ("open_redirect", _judge_open_redirect),
    "csrf_validation": ("csrf", _judge_csrf),
    "ssti_validation": ("ssti", _judge_ssti),
    "nosql_validation": ("nosql", _judge_nosql),
    "command_injection_validation": ("command_injection", _judge_command_injection),
    "cors_misconfiguration_detection": ("cors", _judge_cors),
    "jwt_validation": ("jwt", _judge_jwt),
    "reflection_context_validation": ("xss", _judge_xss),
    "bounded_rate_limit_probe": ("rate_limit", _judge_rate_limit),
    "websocket_cswsh_validation": ("websocket", _judge_websocket),
    "api_security_validation": ("mass_assignment", _judge_mass_assignment),
    "race_condition_validation": ("race", _judge_race),
    "file_upload_validation": ("file_upload", judge_file_upload),
    "deserialization_format_confirmation": ("deserialization", judge_deserialization),
    "oauth_flow_validation": ("oauth", judge_oauth),
    "http_request_smuggling_detection": ("smuggling", judge_smuggling),
    "sql_injection_validation": ("sql_injection", judge_sql_injection),
    "workflow_replay_compare": ("workflow_replay", judge_workflow_replay),
    "cross_identity_compare": ("identity_compare", judge_identity_compare),
    "authorization_boundary_compare": ("identity_compare", judge_identity_compare),
    "session_fixation_compare": ("session_fixation", judge_session_fixation),
    "logout_invalidation_compare": ("logout_invalidation", judge_logout_invalidation),
    "controlled_callback_probe": ("collaborator", judge_collaborator),
    "xxe_validation": ("collaborator", judge_collaborator),
    "subdomain_takeover_detection": ("subdomain_takeover", judge_subdomain_takeover),
}

# What any capability may post to /validation-results: plumbing, never a
# judgement. "inconclusive" is the extension's "no typed executor" answer and
# "error" a send the live policy refused (or an arm that failed).
PLUMBING_STATUSES = frozenset({"inconclusive", "error"})


def accepts_verdict(status: str, confirmed: bool) -> bool:
    """Whether /validation-results takes this status: plumbing only (every
    capability posts its judgement as observations)."""
    return status in PLUMBING_STATUSES and not confirmed


# The body field each migrated capability posts (and the Java arm fills).
OBSERVATION_FIELD = {capability: field for capability, (field, _) in _JUDGES.items()}
OBSERVATION_FIELDS = frozenset(OBSERVATION_FIELD.values())


def judge(plan: dict, submission: PlaneObservationSubmission) -> PlaneVerdict | None:
    """The verdict on the plan's observation, or None when the body does not
    carry exactly the observation the plan's capability posts."""
    from harness import store
    capability = plan.get("capability") or ""
    present = [f for f in OBSERVATION_FIELDS if getattr(submission, f) is not None]
    entry = _JUDGES.get(capability)
    if entry is None or present != [entry[0]]:
        return None
    field, judge_fn = entry
    return judge_fn(getattr(submission, field), plan, store.capability_can_confirm(capability))


def as_plane_submission(plan_id: str, submission: PlaneObservationSubmission,
                        verdict: PlaneVerdict) -> PlaneValidationSubmission:
    """The judged observation as the result persist_plane_submission records."""
    return PlaneValidationSubmission(
        plan_id=plan_id, status=verdict.status, confidence=verdict.confidence,  # type: ignore[arg-type]
        confirmed=verdict.confirmed, summary=verdict.summary, evidence=verdict.evidence,
        executor=submission.executor, source_exchange_hash=submission.source_exchange_hash,
        dispatch_nonce=submission.dispatch_nonce)
