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
