"""Record a tool-level exchange (a browser load, a raw WebSocket handshake, a
captured exchange a decode-only check read) as a case-bound run artifact.

The run transport (run_context.TargetTransport) records every HTTP send it makes.
A browser visit or a raw-socket handshake does not go through it, so without this record
those legs named no artifact and every proof they made stayed a candidate. This is
the path execute_browser_step already used (an ExchangeArtifact, redacted request
and response blobs, one ledger event under the case), made callable by a validator.

- Nothing is recorded outside an entered run with a case scope: no id is invented.
- A send that was not answered is recorded with outcome "incomplete" and its id is
  not returned, so a proof cannot name it (artifact_id_of's rule for a refused send).
- `event_type` is EXECUTION for something this case sent, OBSERVATION for a
  captured exchange it only read (nothing sent: never dressed up as an execution).
- Values pass through harness.security before they are hashed or written.
"""
from __future__ import annotations

import json
import re

_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")


def _scrub(data, known_values=()):
    """The redacted, JSON-safe form of one request or response record. A JWT-shaped
    value is removed wherever it sits: a field-name redactor misses a token in an
    unusually named field."""
    from harness import security
    text = json.dumps(security.sanitize_data(data, known_values=tuple(v for v in known_values if v)),
                      sort_keys=True, default=str)
    return _JWT.sub("[REDACTED-JWT]", text).encode("utf-8")


def record_tool_exchange(run_context, case_ref: str, *, tool: str, url: str, request: dict,
                         response: dict, complete: bool, session_ref: str = "",
                         known_values=(), observation: bool = False, extra: dict | None = None) -> str:
    """Record one tool exchange under `case_ref` and return its artifact id, or ""
    when nothing was recorded (no run, no case, a blob that could not be stored) or
    the exchange was not answered (`complete` False)."""
    if run_context is None or not case_ref:
        return ""
    from harness import evidence, evidence_ledger, security, store
    from harness.run_context import ScopePolicy
    outcome = "ok" if complete else "incomplete"
    clean_url = security.sanitize_text(url)
    if isinstance(response.get("headers"), dict):
        response = {**response, "headers": security.stored_headers(response["headers"])}
    artifact = evidence.ExchangeArtifact.make(
        request_ref=clean_url, response_ref=f"{tool}.response",
        actual_destination=ScopePolicy.origin_of(url), transport_outcome=outcome,
        session_ref=session_ref)
    try:
        request_blob = store.put_evidence_blob(_scrub({"tool": tool, **request}, known_values))
        response_blob = store.put_evidence_blob(_scrub({"tool": tool, **response}, known_values))
    except Exception:  # boundary: a blob that cannot be stored leaves the exchange incomplete, never proof
        request_blob = response_blob = ""
        outcome = "incomplete"
    event_type = (evidence_ledger.EventType.OBSERVATION if observation
                  else evidence_ledger.EventType.EXECUTION)
    data = {"tool": tool, "request": artifact.request_ref, "response": artifact.response_ref,
            "artifact_id": artifact.artifact_id, "outcome": outcome,
            "request_blob": request_blob, "response_blob": response_blob, **(extra or {})}
    try:
        evidence_ledger.emit(event_type, case_ref, f"{tool}: {clean_url}"[:500], case_ref=case_ref,
                             data=data,
                             provenance=evidence_ledger.Provenance.capture(
                                 config=getattr(run_context, "config", None)))
    except Exception:  # boundary: an event that was not recorded is no artifact
        return ""
    return artifact.artifact_id if outcome == "ok" else ""


def case_run(run_context):
    """(run, case_ref) of the case view a validator is bound to (run_context_requests.CaseRun);
    (None, "") for a leg with no run or a run without a case."""
    from harness.run_context_requests import case_ref_of
    case_ref = case_ref_of(run_context)
    return (run_context, case_ref) if case_ref else (None, "")
