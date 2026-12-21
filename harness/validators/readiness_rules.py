"""Readiness rules too long for their class's module (refactor item 5).

A class declares its rule in one line, e.g. `readiness = classmethod(cross_identity)`;
the rule reads only the ReadinessQuery (validators/readiness.py) and sends nothing.
Kept apart so the size-ratcheted leg modules (cross_identity_validator.py,
exposure_leads.py) do not grow.
"""
from __future__ import annotations

from .readiness import Refusal, needs_writes


def captured_get_shape(test, code: str, reason: str):
    """The readiness of a leg that replays a captured GET of one response shape:
    `test(exchange)` says whether the capture has that shape."""
    def readiness(cls, q):
        if q.method != "GET":
            return Refusal("unsupported", "unsupported_method", "this procedure replays a captured GET")
        if not test(q.exchange):
            return Refusal("unsupported", code, reason)
        return None
    return classmethod(readiness)


def metrics_capture(exchange) -> bool:
    from .content_exposure_validator import is_metrics_exposition
    return is_metrics_exposition(exchange.response_status, exchange.response_headers,
                                 exchange.response_body or "")


def sensitive_file_capture(exchange) -> bool:
    from .exposure_leads import direct_file_sensitivity
    return direct_file_sensitivity(exchange) is not None


def cross_identity(cls, q):
    """Cross-identity replays a captured object request as other principals: it
    needs an authenticated principal and an anonymous control in the run, and a
    write needs mutating permission (and, for DELETE, a PUT recreation contract)."""
    run = q.run_context
    if run is not None and not any(
            s.headers and s.principal_id != "anonymous" and s.health != "expired"
            for s in run.sessions.identities()):
        return Refusal("needs_prerequisite", "missing_principal",
                       "a registered non-expired authenticated principal is required")
    if run is not None and not any(
            s.principal_id == "anonymous" and s.health != "expired"
            for s in run.sessions.identities()):
        return Refusal("needs_prerequisite", "missing_anonymous_control",
                       "an explicit anonymous control session is required")
    if q.method not in {"GET", "PUT", "PATCH", "DELETE"}:
        return Refusal("unsupported", "unsupported_method",
                       "cross-identity supports GET and reversible object writes")
    if q.method in {"PUT", "PATCH", "DELETE"}:
        refusal = needs_writes(q, "write authorization requires explicit mutating replay permission")
        if refusal is not None:
            return refusal
        from .factory import setting
        if q.method == "DELETE" and str(setting(q.settings, "delete_restore_method", "")).upper() != "PUT":
            return Refusal("needs_prerequisite", "missing_restore_contract",
                           "DELETE requires an explicit PUT recreation contract")
    if q.check_id == "WSTG-ATHZ-04":
        from .idor_read_validator import _locate_id
        if not _locate_id(q.exchange):
            return Refusal("needs_prerequisite", "missing_object_id",
                           "an observed object identifier is required")
    return None
