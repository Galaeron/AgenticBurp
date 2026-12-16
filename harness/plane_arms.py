"""Burp-plane observations and their Python judges, part 8 (review item 12, batch F2).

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
    confirmed 0.85 (BM-2). A DB error without that differential is a candidate,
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
    tamper refused is a negative. A 2xx alone never confirms (item 12 FLIP: Java
    confirmed an accepted negative value when non-numeric junk was refused)."""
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
