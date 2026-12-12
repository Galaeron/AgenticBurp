"""R13-1: record a tool-level exchange (a browser load, a raw WebSocket handshake, a
captured exchange a decode-only check read) as a case-bound run artifact.

The run transport (run_context.TargetTransport) records every HTTP send it makes.
A browser visit or a raw-socket handshake does not go through it, so before R13-1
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
    artifact = evidence.ExchangeArtifact.make(
        request_ref=clean_url, response_ref=f"{tool}.response",
        actual_destination=ScopePolicy.origin_of(url), transport_outcome=outcome,
        session_ref=session_ref)
    try:
        request_blob = store.put_evidence_blob(_scrub({"tool": tool, **request}, known_values))
        response_blob = store.put_evidence_blob(_scrub({"tool": tool, **response}, known_values))
    except Exception:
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
    except Exception:
        return ""
    return artifact.artifact_id if outcome == "ok" else ""


def current_case_run(run_context=None):
    """(run_context, case_ref) for a validator's send: the bound or enclosing run
    and the enclosing case scope; (None, "") outside either."""
    from harness.run_context import current_case_ref, current_run_context
    rc = run_context or current_run_context()
    case_ref = current_case_ref()
    return (rc, case_ref) if rc is not None and case_ref else (None, "")
