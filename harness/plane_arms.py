"""Burp-plane observations and their Python judges (second module).

Same contract as plane_observations (which routes them): the Burp arm executes
and posts what it saw; the judge here applies the rule of the capability's own
Python validator and returns a PlaneVerdict. A judge returns "confirmed" only
when can_confirm (store.capability_can_confirm) and its validator's rule
confirms; otherwise a positive judgement is "supported".
"""
from __future__ import annotations

from typing import Optional

from pydantic import BaseModel, Field

from harness.plane_verdict import PlaneVerdict


class FileUploadObservation(BaseModel):
    """file_upload_validation: the captured multipart upload resent with its first
    file part's content replaced by the EICAR test string, then one fetch-back of
    the URL/path the upload response named. Statuses: -1 = no response."""
    method: str = Field(default="", max_length=20)
    multipart: bool = False
    file_part_found: bool = False
    upload_status: int = -1
    fetch_url: Optional[str] = Field(default=None, max_length=2048)
    fetch_sent: bool = False
    fetch_status: int = -1
    fetch_has_marker: bool = False
    fetch_content_type: Optional[str] = Field(default=None, max_length=500)
    fetch_content_disposition: Optional[str] = Field(default=None, max_length=500)


def judge_file_upload(obs: FileUploadObservation, plan: dict, can_confirm: bool) -> PlaneVerdict:
    """file_upload_validator's rule: an upload refused (>= 400) is rejected; a stored
    copy served back with the marker is the finding only as an ACTIVE context
    (served_active), else a held observation; accepted but not served back is
    rejected; a fetch-back never sent or never answered is no negative."""
    from harness.validators.file_upload_validator import served_active
    if obs.method.upper() not in ("POST", "PUT", "PATCH"):
        return PlaneVerdict("invalid", 0.0, "Not applicable: the endpoint does not accept file uploads "
                                            f"(method {obs.method or 'unknown'}).", "")
    if not obs.multipart:
        return PlaneVerdict("invalid", 0.0, "This request is not a multipart/form-data upload -- "
                                            "file_upload_validation requires an existing file-upload request.", "")
    if not obs.file_part_found:
        return PlaneVerdict("invalid", 0.0, "No file part (a Content-Disposition with filename=) was found in "
                                            "this multipart body to replace.", "")
    if obs.upload_status < 0:
        return PlaneVerdict("inconclusive", 0.0, "No response was received for the file-upload probe.", "")
    if obs.upload_status >= 400:
        return PlaneVerdict("rejected", 0.0, f"Upload rejected with status {obs.upload_status}.",
                            f"upload status={obs.upload_status}")
    evidence = (f"upload status={obs.upload_status} | fetch-back={obs.fetch_url or 'none'} "
                f"status={obs.fetch_status} | content-type={obs.fetch_content_type!r} "
                f"disposition={obs.fetch_content_disposition!r}")
    if not obs.fetch_sent:
        return PlaneVerdict("inconclusive", 0.0, f"File accepted (status {obs.upload_status}) but the upload response "
                                                 "named no serving URL/path to fetch it back from; not a negative "
                                                 "result.", evidence)
    if obs.fetch_status < 0:
        return PlaneVerdict("inconclusive", 0.0, "File-upload check incomplete: the fetch-back got no response; not "
                                                 "a negative result.", evidence)
    if obs.fetch_status >= 400 or not obs.fetch_has_marker:
        return PlaneVerdict("rejected", 0.3, "File accepted but the stored copy was not retrievable with our "
                                             "marker.", evidence)
    if served_active(obs.fetch_content_type, obs.fetch_content_disposition):
        return PlaneVerdict("confirmed" if can_confirm else "supported", 0.9,
                            "File upload bypass: the uploaded file was stored and served back as an active context "
                            f"(content-type: {obs.fetch_content_type}).", evidence)
    attachment = " (attachment)" if "attachment" in (obs.fetch_content_disposition or "").lower() else ""
    return PlaneVerdict("rejected", 0.4, "OBSERVATION (not confirmed): the upload was stored and served, but as "
                                         f"content-type {obs.fetch_content_type!r}{attachment} -- not an active "
                                         "HTML/script execution context, so not a dangerous upload.", evidence)


class DeserializationObservation(BaseModel):
    """deserialization_format_confirmation (passive, nothing sent): the captured
    exchange's request Cookie header, request body and response body (capped)."""
    cookie: Optional[str] = Field(default=None, max_length=16384)
    request_body: str = Field(default="", max_length=65536)
    response_body: str = Field(default="", max_length=20000)


def judge_deserialization(obs: DeserializationObservation, plan: dict, can_confirm: bool) -> PlaneVerdict:
    """deserialization_validator's rule: a format signature in a cookie or either
    body is an informational OBSERVATION, never a confirmation (exploitability is
    the deserialization_oob leg's): supported 0.2; none found is rejected 0.05;
    nothing to fingerprint is inconclusive."""
    from harness.validators.deserialization_validator import candidate_values, format_summary, identify_format
    candidates = candidate_values(obs.cookie, obs.request_body, obs.response_body)
    if not candidates:
        return PlaneVerdict("inconclusive", 0.0, "No cookie or body values in this exchange to fingerprint.", "")
    matches = [(source, fmt) for source, value in candidates if (fmt := identify_format(value))]
    evidence = "; ".join(f"{s}: {f}" for s, f in matches)
    if matches:
        return PlaneVerdict("supported", 0.2, format_summary(matches), evidence)
    return PlaneVerdict("rejected", 0.05, format_summary(matches), evidence)


class OAuthObservation(BaseModel):
    """oauth_flow_validation: the captured request's URL (the passive checks read
    its query and fragment) and one resend with the redirect parameter set to
    `injected_redirect_uri` (the registered value plus an extra path segment),
    without following redirects. status_code -1 = not sent or no response."""
    request_url: str = Field(default="", max_length=8192)
    redirect_parameter: Optional[str] = Field(default=None, max_length=200)
    injected_redirect_uri: Optional[str] = Field(default=None, max_length=8192)
    probe_sent: bool = False
    response_received: bool = False
    status_code: int = -1
    location: Optional[str] = Field(default=None, max_length=8192)


def judge_oauth(obs: OAuthObservation, plan: dict, can_confirm: bool) -> PlaneVerdict:
    """oauth_validator's rule: the passive state / PKCE / token-exposure checks on
    the URL, plus the redirect_uri probe (a redirect whose Location starts with the
    tampered value). Any issue is the finding (0.75); none rejected 0.2; an
    unanswered probe without an issue is no negative; nothing applicable invalid."""
    from urllib.parse import unquote
    from harness.validators.oauth_validator import (check_pkce, check_state_param, check_token_exposure,
                                                    judge_redirect_probe, oauth_evidence, oauth_summary)
    url = obs.request_url or plan.get("url") or ""
    tests = [check_state_param(url), check_pkce(url), check_token_exposure(url)]
    if obs.probe_sent and obs.response_received and obs.injected_redirect_uri:
        tests.append(judge_redirect_probe(unquote(obs.injected_redirect_uri), obs.status_code, obs.location))
    checked = [t for t in tests if t.checked]
    vulnerable = any(t.vulnerable for t in checked)
    unanswered = obs.probe_sent and not obs.response_received
    if unanswered and not vulnerable:
        return PlaneVerdict("inconclusive", 0.0, f"OAuth check incomplete: the redirect_uri probe "
                                                 f"({obs.redirect_parameter}) got no response; not a negative "
                                                 "result.", f"Sent {obs.redirect_parameter}={obs.injected_redirect_uri}")
    if not checked:
        return PlaneVerdict("invalid", 0.0, "Not applicable: no OAuth authorization or token parameters in the "
                                            "captured URL and no redirect parameter to tamper with.", "")
    if vulnerable:
        return PlaneVerdict("confirmed" if can_confirm else "supported", 0.75, oauth_summary(checked),
                            oauth_evidence(checked))
    return PlaneVerdict("rejected", 0.2, oauth_summary(checked), oauth_evidence(checked))


class SmugglingObservation(BaseModel):
    """http_request_smuggling_detection: the captured request resent once with
    Transfer-Encoding: chunked alongside its Content-Length (non-destructive
    framing probe). original_status: the captured response's (null = none);
    status_code -1 = no response (`error` names the transport failure)."""
    original_status: Optional[int] = None
    response_received: bool = False
    status_code: int = -1
    body: str = Field(default="", max_length=16384)
    error: str = Field(default="", max_length=500)


def judge_smuggling(obs: SmugglingObservation, plan: dict, can_confirm: bool) -> PlaneVerdict:
    """http_request_smuggling_validator's rule: an unexpected response (a status
    other than the captured one, a 404, a 5xx, error wording) is a CANDIDATE only,
    never confirmed (a framing probe cannot prove a desync): supported 0.4; none is
    rejected 0.1; no response is no negative."""
    from harness.validators.http_request_smuggling_validator import is_unexpected_response
    evidence = (f"probe (Transfer-Encoding: chunked + Content-Length): status {obs.status_code}, "
                f"captured status {obs.original_status}")
    if not obs.response_received:
        why = f" ({obs.error})" if obs.error else ""
        return PlaneVerdict("inconclusive", 0.0, f"HTTP smuggling check incomplete: the framing probe got no "
                                                 f"response{why}; not a negative result.", evidence)
    if is_unexpected_response(obs.status_code, obs.body, obs.original_status):
        return PlaneVerdict("supported", 0.4, "HTTP Request Smuggling CANDIDATE (not confirmed): the ambiguous-"
                                              "framing probe got an unexpected response (status differs from the "
                                              "captured one, a 404/5xx, or error wording) -- a framing probe cannot "
                                              "prove a desync; confirm with a deliberate CL.TE/TE.CL timing test.",
                            evidence)
    return PlaneVerdict("rejected", 0.1, "No HTTP Request Smuggling anomalies detected.", evidence)


class SqlProbeObservation(BaseModel):
    """One boolean probe: the parameter set to `payload`. status_code -1 = no
    response; length = the body's size in bytes; body capped at 65536."""
    payload: str = Field(default="", max_length=500)
    status_code: int = -1
    length: int = 0
    body: str = Field(default="", max_length=65536)


class SqlInjectionObservation(BaseModel):
    """sql_injection_validation: one parameter, probed with the boolean pair
    (tautology A, contradiction B, both led by `marker`), then the pair repeated in
    reverse order (B, A): probes = [A, B, B, A]. captured_response_body: the
    captured response's body (capped), the baseline a DB error is judged against."""
    parameter: Optional[str] = Field(default=None, max_length=200)
    marker: str = Field(default="", max_length=64)
    captured_response_body: str = Field(default="", max_length=65536)
    probes: list[SqlProbeObservation] = Field(default_factory=list, max_length=4)


def judge_sql_injection(obs: SqlInjectionObservation, plan: dict, can_confirm: bool) -> PlaneVerdict:
    """sqlmap's dependency-free confirmer (_boolean_probe_fallback) for one
    parameter: the tautology and the contradiction answer differently (status, or a
    length delta), not both with a DB error, and the reversed repeat reproduces it:
    confirmed 0.85. A DB error without that differential is a candidate,
    inconclusive 0.3; otherwise rejected 0.1. A probe unanswered is no negative."""
    from harness.validators.sqlmap_params import answers_differ, boolean_probe_payloads
    from harness.validators.sqlmap_signals import _text_has_db_error_markers as db_error
    if not obs.parameter:
        return PlaneVerdict("invalid", 0.0, "No non-cookie parameter was available for sql_injection_validation "
                                            "to target.", "")
    true_payload, false_payload = boolean_probe_payloads(obs.marker)
    if (not obs.marker or len(obs.probes) != 4
            or [p.payload for p in obs.probes] != [true_payload, false_payload, false_payload, true_payload]):
        return PlaneVerdict("invalid", 0.0, "No SQL injection probe to judge: the posted probes are not the "
                                            "marker-led boolean pair and its reversed repeat.", "")
    a, b, b2, a2 = obs.probes

    def differ(x: SqlProbeObservation, y: SqlProbeObservation) -> bool:
        return answers_differ(x.status_code, x.length, y.status_code, y.length)

    label = f"param={obs.parameter}"
    if a.status_code < 0 or b.status_code < 0:
        return PlaneVerdict("inconclusive", 0.0, f"Boolean-probe check incomplete for {obs.parameter!r}: a probe got "
                                                 "no response; not a negative result.", label)
    evidence = (f"{label}: tautology ({true_payload}) -> HTTP {a.status_code} ({a.length}b); contradiction "
                f"({false_payload}) -> HTTP {b.status_code} ({b.length}b)")
    both_db_errors = db_error(a.body) and db_error(b.body)
    if differ(a, b) and not both_db_errors:
        if a2.status_code < 0 or b2.status_code < 0:
            return PlaneVerdict("inconclusive", 0.0, f"Boolean-probe check incomplete for {obs.parameter!r}: the "
                                                     "repeated pair got no response; not a negative result.", evidence)
        if not differ(a, a2) and not differ(b, b2) and differ(a2, b2):
            return PlaneVerdict("confirmed" if can_confirm else "supported", 0.85,
                                f"Boolean-differential probe confirmed SQL injection via the {obs.parameter} "
                                "parameter: flipping the injected predicate's truth value (same syntax, true vs. "
                                "false) changed the response, and the reversed repeat reproduced it.", evidence)
        evidence += "; the repeated pair did not reproduce it (unstable endpoint)"
    if not db_error(obs.captured_response_body) and (db_error(a.body) or db_error(b.body)):
        return PlaneVerdict("inconclusive", 0.3, "SQL injection candidate: payloads produced database errors without "
                                                 "an independent truth-value differential; independent controlled "
                                                 "evidence is required.", evidence)
    return PlaneVerdict("rejected", 0.1, "Boolean-differential probe did not establish SQL injection (no truth-value-"
                                         f"dependent response difference observed on {obs.parameter!r}).", evidence)


class WorkflowReplayObservation(BaseModel):
    """workflow_replay_compare: the captured request replayed untampered (the
    control), then with one numeric quantity/amount-shaped parameter set to a
    negative value (the tamper). Empty `parameter`: no positive numeric parameter of
    that shape, nothing sent. Statuses: -1 = no response."""
    parameter: str = Field(default="", max_length=200)
    original_value: str = Field(default="", max_length=200)
    tampered_value: str = Field(default="", max_length=200)
    control_status: int = -1
    tamper_status: int = -1
    tamper_body: str = Field(default="", max_length=65536)


def _number(text: str) -> float | None:
    try:
        return float(text.strip())
    except (AttributeError, ValueError):
        return None


def judge_workflow_replay(obs: WorkflowReplayObservation, plan: dict, can_confirm: bool) -> PlaneVerdict:
    """client_trust_validator's quantity-tamper rule (the harness's business-logic
    rule): the untampered control must be accepted first; a tamper is the finding
    only when the effect is shown (a negative computed amount), an echo of the value
    is a lead, an accepted tamper nothing shows took hold is no negative, and every
    tamper refused is a negative. A 2xx alone never confirms (an accepted negative
    value proves nothing when non-numeric junk is refused)."""
    from harness.validators.client_trust_validator import echoed, negative_amount, response_doc
    if not obs.parameter:
        return PlaneVerdict("inconclusive", 0.0, "No numeric quantity/amount-shaped parameter with a positive value "
                                                 "was on this request for workflow_replay_compare; nothing sent.", "")
    original, tampered = _number(obs.original_value), _number(obs.tampered_value)
    if original is None or original <= 0 or tampered is None or tampered > 0:
        return PlaneVerdict("invalid", 0.0, f"Not a quantity tamper: {obs.parameter}={obs.original_value!r} -> "
                                            f"{obs.tampered_value!r} (the leg tampers a positive value to a negative "
                                            "or zero one); nothing to judge.", "")
    key = obs.parameter
    evidence = (f"control {key}={obs.original_value!r} -> "
                + (f"HTTP {obs.control_status}" if obs.control_status >= 0 else "no answer")
                + f"; {key}={obs.tampered_value!r} -> "
                + (f"HTTP {obs.tamper_status}" if obs.tamper_status >= 0 else "no answer"))
    if obs.control_status < 0:
        return PlaneVerdict("inconclusive", 0.0, "Client-trust check incomplete: the untampered control got no "
                                                 "response; not a negative result.", evidence)
    if not 200 <= obs.control_status < 300:
        return PlaneVerdict("inconclusive", 0.0, f"Client-trust check not decided: the untampered control was "
                                                 f"refused (HTTP {obs.control_status}), so a refused tamper would "
                                                 "prove nothing.", evidence)
    if obs.tamper_status < 0:
        return PlaneVerdict("inconclusive", 0.0, "Client-trust check incomplete: the tamper got no response; not a "
                                                 "negative result.", evidence)
    if not 200 <= obs.tamper_status < 300:
        return PlaneVerdict("rejected", 0.0, f"The server enforces its own quantity: the control {key}="
                                             f"{obs.original_value!r} was accepted and {key}={obs.tampered_value!r} "
                                             f"was refused (HTTP {obs.tamper_status}).", evidence)
    doc = response_doc(obs.tamper_body)
    strong = negative_amount(doc)
    if strong:
        return PlaneVerdict("confirmed" if can_confirm else "supported", 0.9,
                            f"Excessive trust in client-side controls: the server accepted a client-chosen quantity "
                            f"{key}={obs.tampered_value!r} (HTTP {obs.tamper_status}; the control was accepted) and "
                            f"it took effect: {strong}.", evidence)
    weak = echoed(doc, (key,), key, obs.tampered_value)
    if weak:
        return PlaneVerdict("supported", 0.4, f"LEAD: the server accepted quantity {key}={obs.tampered_value!r} "
                                              f"(HTTP {obs.tamper_status}) but did not show the effect took hold: "
                                              f"{weak}.", evidence)
    return PlaneVerdict("inconclusive", 0.0, f"Client-trust check not decided: the server accepted quantity "
                                             f"{key}={obs.tampered_value!r} (HTTP {obs.tamper_status}) but no "
                                             "independent read could show what it stored; not a negative result.",
                        evidence)


# --- Identity pool and session lifecycle (the Burp plane picks the exchanges
# from its pool and replays them; the rules below decide). ---

_POOL_UNAVAILABLE = {
    "no_candidates": "No second captured exchange fits this comparison in the Burp pool: capture the same "
                     "operation for the other identity (or the other side of the login/logout) and retry.",
    "cancelled": "The analyst cancelled the comparison-exchange picker; nothing was compared.",
    "unknown_fingerprint": "No captured exchange in the Burp pool matches the supplied candidate fingerprint.",
}
_BODY_CAP = 65536


class PoolProbeObservation(BaseModel):
    """One response: status_code -1 = no response; body capped at 65536."""
    status_code: int = -1
    body: str = Field(default="", max_length=_BODY_CAP)


class IdentityCompareObservation(BaseModel):
    """cross_identity_compare / authorization_boundary_compare: identity A's
    replayed request (source), identity B's (candidate), A's credentials
    against B's resource (attempt: B's object id swapped in for IDOR, A's own
    request for a same-URL boundary) and that attempt with Cookie and
    Authorization removed (anon, null when not sent). `unavailable` names why
    no comparison ran (no_candidates, cancelled, unknown_fingerprint)."""
    unavailable: str = Field(default="", max_length=40)
    identifier_changed: bool = False
    source: Optional[PoolProbeObservation] = None
    candidate: Optional[PoolProbeObservation] = None
    attempt: Optional[PoolProbeObservation] = None
    anon: Optional[PoolProbeObservation] = None


def _matches(x: PoolProbeObservation, y: PoolProbeObservation) -> tuple[bool, float]:
    from harness.identity_compare import MATCH_THRESHOLD, similarity
    score = similarity(x.body, y.body)
    return x.status_code == y.status_code and score >= MATCH_THRESHOLD, score


def _unavailable(reason: str) -> PlaneVerdict | None:
    if not reason:
        return None
    return PlaneVerdict("inconclusive", 0.0, _POOL_UNAVAILABLE.get(reason, "No comparison was made."),
                        f"unavailable={reason}")


def judge_identity_compare(obs: IdentityCompareObservation, plan: dict, can_confirm: bool) -> PlaneVerdict:
    """identity_compare.evaluate (the cross-identity validator's rule): A's
    attempt must match B's protected response and an unauthenticated probe must
    be denied relative to B; without that probe a match is supported only."""
    from harness.identity_compare import Probe, evaluate
    early = _unavailable(obs.unavailable)
    if early is not None:
        return early
    capability = plan.get("capability") or ""
    if capability == "cross_identity_compare" and not obs.identifier_changed:
        return PlaneVerdict("invalid", 0.0, "IDOR test requires the candidate to reference a different object "
                                            "identifier than the source request; none was found.", "")
    source, candidate, attempt, anon = obs.source, obs.candidate, obs.attempt, obs.anon
    if source is None or candidate is None or source.status_code < 0 or candidate.status_code < 0:
        return PlaneVerdict("inconclusive", 0.0, "One baseline request returned no response.", "")
    if attempt is None or attempt.status_code < 0:
        return PlaneVerdict("inconclusive", 0.0, "The cross-identity attempt request returned no response.", "")

    def probe(p: PoolProbeObservation) -> Probe:
        return Probe(p.status_code, p.body)
    ev = evaluate(capability, obs.identifier_changed, probe(source), probe(candidate), probe(attempt),
                  probe(anon) if anon is not None and anon.status_code >= 0 else None)
    status = ev.verdict.value.lower()
    if status == "confirmed" and not can_confirm:
        status = "supported"
    return PlaneVerdict(status, ev.confidence, ev.summary, ev.detail)


_SESSION_COOKIE_HINTS = ("session", "sess", "sid", "token", "auth", "phpsessid", "jsessionid", "connect.sid",
                         "asp.net_sessionid")


class SessionFixationObservation(BaseModel):
    """session_fixation_compare (nothing sent): the Set-Cookie name -> value
    pairs (first per name) of the captured exchange and of the other exchange
    picked from the pool (one is pre-login, the other post-login)."""
    unavailable: str = Field(default="", max_length=40)
    source_cookies: dict[str, str] = Field(default_factory=dict, max_length=100)
    other_cookies: dict[str, str] = Field(default_factory=dict, max_length=100)


def session_cookie_name(names_a, names_b) -> str | None:
    """A cookie name both sides set, preferring session-shaped names."""
    shared = sorted(set(names_a) & set(names_b))
    for hint in _SESSION_COOKIE_HINTS:
        for name in shared:
            if hint in name.lower():
                return name
    return shared[0] if shared else None


def judge_session_fixation(obs: SessionFixationObservation, plan: dict, can_confirm: bool) -> PlaneVerdict:
    """The same session id before and after login is the finding; a rotated id
    is the mitigation."""
    early = _unavailable(obs.unavailable)
    if early is not None:
        return early
    name = session_cookie_name(obs.source_cookies, obs.other_cookies)
    if name is None:
        return PlaneVerdict("inconclusive", 0.0, "Neither exchange's Set-Cookie headers share a common cookie name "
                                                 "to compare.", "")
    before, after = obs.source_cookies[name].strip(), obs.other_cookies[name].strip()
    detail = f"cookieCompared={name} preLoginSession={before} postLoginSession={after}"
    if not before or not after:
        return PlaneVerdict("invalid", 0.0, "Session fixation check requires a captured session cookie value from "
                                            "both before and after authentication; one or both is missing.", detail)
    if before == after:
        return PlaneVerdict("confirmed" if can_confirm else "supported", 0.9,
                            "The session identifier is IDENTICAL before and after login -- the server does not rotate "
                            "the session ID on authentication, so a pre-set session value becomes the victim's "
                            "authenticated session once they log in.", detail)
    return PlaneVerdict("rejected", 0.85, "The session identifier changed after login -- the server rotates the "
                                          "session ID on authentication, the expected mitigation for session "
                                          "fixation.", detail)


class LogoutInvalidationObservation(BaseModel):
    """logout_invalidation_compare: the pre-logout protected exchange picked from
    the pool (as captured), the same request replayed after the logout, and
    that replay with Cookie and Authorization removed (anon, null when not
    sent)."""
    unavailable: str = Field(default="", max_length=40)
    pre_logout: Optional[PoolProbeObservation] = None
    post_logout: Optional[PoolProbeObservation] = None
    anon: Optional[PoolProbeObservation] = None


def judge_logout_invalidation(obs: LogoutInvalidationObservation, plan: dict, can_confirm: bool) -> PlaneVerdict:
    """The old session still matching the pre-logout response, and differing
    from the anonymous one, is the finding."""
    early = _unavailable(obs.unavailable)
    if early is not None:
        return early
    pre, post, anon = obs.pre_logout, obs.post_logout, obs.anon
    if pre is None or post is None:
        return PlaneVerdict("invalid", 0.0, "Logout invalidation check requires both a pre-logout authenticated "
                                            "baseline and a post-logout reuse attempt against the same resource.", "")
    if post.status_code < 0:
        return PlaneVerdict("inconclusive", 0.0, "Replaying the old session against the protected resource returned "
                                                 "no response.", "")
    still, r_vs_a = _matches(post, pre)
    detail = f"statusPreLogout={pre.status_code} statusPostLogout={post.status_code} bodySimilarity={r_vs_a:.3f}"
    if not still:
        return PlaneVerdict("rejected", 0.8, "The old session was rejected when reused after logout -- the server "
                                             "appears to invalidate the session server-side.", detail)
    if anon is None or anon.status_code < 0:
        return PlaneVerdict("inconclusive", 0.5, "The old session still produced a response matching the pre-logout "
                                                 "one, but no unauthenticated baseline was captured, so a public "
                                                 "resource can't be ruled out. Treat as supporting evidence only.",
                            detail)
    public, r_vs_n = _matches(post, anon)
    if public:
        return PlaneVerdict("inconclusive", 0.3, "The old session's post-logout response matches what an "
                                                 "unauthenticated request sees -- the resource may simply be public.",
                            f"statusPostLogout={post.status_code} statusAnon={anon.status_code}")
    return PlaneVerdict("confirmed" if can_confirm else "supported", 0.88,
                        "The old session, reused after logout, still produced the pre-logout authenticated response, "
                        "which differs from what an unauthenticated request sees: the session was not invalidated "
                        "server-side.", f"{detail} statusAnon={anon.status_code} reuseVsAnon={r_vs_n:.3f}")


# --- Burp Collaborator (active mode only). ---

# An interaction counts only for its own payload id, from the send to this
# long after it (the plane polls about ten seconds); CLOCK_SKEW_MS allows the
# Collaborator server's clock to run slightly behind Burp's.
OOB_WINDOW_MS = 120_000
CLOCK_SKEW_MS = 5_000


class OobPayloadObservation(BaseModel):
    """One Collaborator payload placed in the request: its interaction id and
    host name, the parameter it went into ("" = the XML body), its role in the closing
    proof of xxe_validation ("repeat" = the external entity again, "control" = the same
    address where no parser fetches anything; "" = the first probe), whether the send went
    out and when (epoch ms)."""
    payload_id: str = Field(default="", max_length=200)
    payload_host: str = Field(default="", max_length=300)
    parameter: str = Field(default="", max_length=200)
    role: str = Field(default="", max_length=20)
    sent: bool = False
    sent_at_ms: int = -1


class OobInteractionObservation(BaseModel):
    """One interaction the Collaborator client returned: its id (the payload
    it belongs to), type (DNS, HTTP, SMTP) and time (epoch ms)."""
    payload_id: str = Field(default="", max_length=200)
    type: str = Field(default="", max_length=20)
    time_ms: int = -1


class CollaboratorObservation(BaseModel):
    """controlled_callback_probe and xxe_validation. active_mode: the dispatch
    policy's active_enabled (passive runs send no payload). applicable: a
    callback-shaped parameter (SSRF) or an XML body (XXE) was found.
    collaborator_available: Burp could generate a payload."""
    active_mode: bool = False
    applicable: bool = False
    collaborator_available: bool = False
    payloads: list[OobPayloadObservation] = Field(default_factory=list, max_length=20)
    interactions: list[OobInteractionObservation] = Field(default_factory=list, max_length=200)


def matched_interactions(obs: CollaboratorObservation) -> list[tuple[OobPayloadObservation, list[str]]]:
    """Each sent payload with the interaction types that belong to it: same id,
    inside its send window. An interaction matching no payload is no evidence."""
    out = []
    for p in obs.payloads:
        if not (p.sent and p.payload_id and p.sent_at_ms >= 0):
            continue
        types = sorted({i.type for i in obs.interactions
                        if i.payload_id == p.payload_id
                        and p.sent_at_ms - CLOCK_SKEW_MS <= i.time_ms <= p.sent_at_ms + OOB_WINDOW_MS})
        out.append((p, types))
    return out


def _xxe_closing(matched: list[tuple[OobPayloadObservation, list[str]]], obs: CollaboratorObservation
                 ) -> tuple[bool, str]:
    """(whether the calls follow the external entity, else why not). An endpoint that fetches any
    address it finds in a text calls the payload's as well; so each repeat of the entity must be
    called and no control, with at least 3 of each and none left unsent."""
    from harness.validators.call_proof import WRITE_CALL_REPEATS
    repeats = [types for p, types in matched if p.role == "repeat"]
    controls = [types for p, types in matched if p.role == "control"]
    if any(controls):
        return False, ("the server also called the same address where no parser fetches anything: it fetches "
                       "addresses it finds in a text, so check it for server-side request forgery")
    if not all(repeats):
        return False, "a repeat of the same payload was not called"
    if (len(repeats) < WRITE_CALL_REPEATS or len(repeats) != len(controls)
            or any(p.role and not p.sent for p in obs.payloads)):
        return False, ("no complete set of repeats and controls was sent (an older extension, or the plan's "
                       "request budget)")
    return True, ""


def judge_collaborator(obs: CollaboratorObservation, plan: dict, can_confirm: bool) -> PlaneVerdict:
    """An out-of-band interaction bound to a payload this run sent is the
    finding; none in the window is inconclusive (delayed, filtered egress or
    another payload shape), never a negative. A passive run (by the arm's
    report or the live policy) proves nothing by interaction."""
    xxe = plan.get("capability") == "xxe_validation"
    if not obs.applicable:
        return PlaneVerdict("invalid", 0.0,
                            "This request's body is not XML (by Content-Type or content shape) -- xxe_validation does "
                            "not apply." if xxe else
                            "No URL/callback/image-like parameter was available on this request for "
                            "controlled_callback_probe to target.", "")
    if not obs.active_mode or plan.get("active_enabled") is not True:
        return PlaneVerdict("invalid", 0.0, "Not applicable (passive): Burp Collaborator payloads are sent in active "
                                            "mode only; no interaction from a passive run is evidence.",
                            f"interactions posted={len(obs.interactions)}")
    if not obs.collaborator_available:
        return PlaneVerdict("inconclusive", 0.0, "Burp Collaborator is unavailable (requires Burp Suite Professional "
                                                 "with a Collaborator server configured); nothing was sent.", "")
    matched = matched_interactions(obs)
    if not matched:
        return PlaneVerdict("inconclusive", 0.0, "No Collaborator payload was sent.", "")
    unbound = sum(1 for i in obs.interactions if not any(
        i.payload_id == p.payload_id and p.sent_at_ms - CLOCK_SKEW_MS <= i.time_ms <= p.sent_at_ms + OOB_WINDOW_MS
        for p, _ in matched))
    for p, types in matched:
        if types and not p.role:
            proven, doubt = _xxe_closing(matched, obs) if xxe else (True, "")
            if not proven:
                return PlaneVerdict("supported", 0.5,
                                    f"LEAD, not confirmed: the address in an external entity was called "
                                    f"({','.join(types)}), but {doubt}.",
                                    f"payload={p.payload_id} interactionTypes={types} attempted={len(matched)}")
            where = "an external entity declaration in the request body" if xxe else f"parameter {p.parameter!r}"
            return PlaneVerdict("confirmed" if can_confirm else "supported", 0.93,
                                f"A Collaborator interaction ({','.join(types)}) bound to the unique payload placed in "
                                f"{where} arrived after the send: the server made an outbound request to "
                                "infrastructure this harness controls.",
                                f"param={p.parameter} payload={p.payload_id} interactionTypes={types} "
                                f"attempted={len(matched)}" + (
                                    f" repeats_called={sum(q.role == 'repeat' for q, _ in matched)} "
                                    f"controls_called=0" if xxe else ""))
    note = f" {unbound} interaction(s) matched no payload or fell outside the send window." if unbound else ""
    return PlaneVerdict("inconclusive", 0.35 if not xxe else 0.4,
                        f"No Collaborator interaction was observed within the polling window across {len(matched)} "
                        "payload(s). Absence in a bounded window is not proof the server never made the request "
                        f"(delayed, filtered on egress, or another payload shape).{note}",
                        f"attempted={len(matched)} unbound={unbound}")


# --- Subdomain takeover (passive: DNS and the captured answer only). ---

class SubdomainTakeoverObservation(BaseModel):
    """subdomain_takeover_detection (no request to the target): the captured
    exchange's host, its CNAME chain as resolved by DNS (dns_resolved false =
    the lookup failed or was not made), whether the chain's last name does not
    exist (cname_dangling: NXDOMAIN), and the captured response."""
    host: str = Field(default="", max_length=253)
    dns_resolved: bool = False
    cname_chain: list[str] = Field(default_factory=list, max_length=10)
    cname_dangling: bool = False
    response_status: Optional[int] = None
    response_body: str = Field(default="", max_length=_BODY_CAP)


def judge_subdomain_takeover(obs: SubdomainTakeoverObservation, plan: dict, can_confirm: bool) -> PlaneVerdict:
    """subdomain_takeover_validator.judge_takeover over the captured answer."""
    from harness.validators.subdomain_takeover_validator import judge_takeover
    status, confidence, summary, evidence = judge_takeover(
        obs.host, obs.cname_chain if obs.dns_resolved else None, obs.response_status, obs.response_body,
        obs.dns_resolved and obs.cname_dangling)
    if status == "confirmed" and not can_confirm:
        status = "supported"
    return PlaneVerdict(status, confidence, summary, evidence)
