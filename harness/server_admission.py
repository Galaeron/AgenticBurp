"""Active-traffic admission, shared by every server router.

This module is the single source of the admission dependency and its registry:
the router modules (harness/server_routes_*.py) import `_ACTIVE_TRAFFIC` and
`_admit_active_traffic` from here, never a copy. Scope admission
(_require_active_scope, _require_target_fetch) stays in harness.server_app beside the
orchestrator whose scope it reads.

The dependency serves whichever HarnessServer built the app: build_app sets
`app.state.harness_server` to it, and the dependency reads the auth token and the
orchestrator through it at request time.
"""
from __future__ import annotations

from fastapi import Depends, Header, HTTPException, Request


def _admit_active_traffic(orchestrator) -> None:
    """The active-mode master switch (validators.active_enabled, live value
    including the POST /settings toggle) for a request that sends target traffic.
    require_active_traffic applies it to whole routes; a route that sends only
    behind a body flag calls it before that branch."""
    if not orchestrator.validator_registry.active_enabled:
        raise HTTPException(
            status_code=403,
            detail="refused: active operations are disabled. This route sends live "
                   "requests to the target, so it requires validators.active_enabled "
                   "(set it in config.local.yaml, or arm active mode via POST /settings "
                   "/ the Burp 'Active testing' toggle), on top of a configured scope.")


def admit_unsafe_mode(settings, requested: bool) -> dict | None:
    """The unsafe-mode gate of a run-start request: None for a safe run (the
    request did not ask), the acknowledgement for an admitted unsafe run, and a
    403 when the request asked but the switch is off or the acknowledgement is
    not valid now. Called before the run starts, so a refused run sends nothing."""
    if not requested:
        return None
    from harness import unsafe_mode
    from harness.engagement_terms import EngagementTerms
    reason = unsafe_mode.run_start_refusal(settings)
    if reason:
        raise HTTPException(status_code=403, detail=reason)
    return unsafe_mode.acknowledgement(EngagementTerms.from_config(settings))


def record_unsafe_run(srv, ack: dict | None, *, target: str, kind: str,
                      run_id: str = "") -> None:
    """List an admitted unsafe run (`ack` not None) in the unsafe-run index beside
    the run manifests (runs.output_dir), so every report of its target carries the
    UNSAFE MODE banner. A safe run (`ack` None) records nothing."""
    if ack is None:
        return
    import uuid
    from pathlib import Path
    from harness import unsafe_mode
    output_dir = Path(srv.settings.runs.output_dir or srv.harness_dir / "run-output")
    unsafe_mode.record_run(output_dir, run_id=run_id or uuid.uuid4().hex[:12], target=target,
                           ack=ack, kind=kind)


async def require_active_traffic(request: Request,
                                 authorization: str | None = Header(default=None)) -> None:
    """The ONE admission dependency for every route that sends target
    traffic. It authenticates first (401 before 403), then applies the master
    switch, before the handler parses or does anything else. Scope admission
    stays per route, because each route names its target differently."""
    srv = getattr(request.app.state, "harness_server", None)
    if srv is None:  # fail closed: an app no harness server built admits nothing
        raise HTTPException(status_code=500,
                            detail="active-traffic admission is not bound to a harness server")
    srv._require_auth(authorization)
    _admit_active_traffic(srv.orchestrator)


# Admission registry: every route whose handler reaches RunContext.create,
# standalone_context or transport_for. test_active_traffic_admission scans
# app.routes and requires this registry to list exactly those routes, so a new
# traffic-sending route cannot ship without an admission decision.
#   ACTIVE_TRAFFIC_ROUTES  carry Depends(require_active_traffic).
#   ACTIVE_TRAFFIC_WHEN    send only when the named body flag is set; the handler
#                          calls _admit_active_traffic() before that branch.
#   PASSIVE_RUN_ROUTES     own a run but send nothing to the target while active
#                          mode is off (the documented passive-default workflow).
ACTIVE_TRAFFIC_ROUTES = frozenset({
    ("POST", "/crawl"),
    ("POST", "/crawl-roles"),
    ("POST", "/engagement/{host}/advance"),
    ("POST", "/engagement/{host}/investigate"),
    ("POST", "/probe-missing-auth"),
    ("POST", "/active-probe"),
    # The web UI's per-run operating profile start (server_routes_ui): the investigate handler.
    ("POST", "/ui/api/engagement/{host}/investigate"),
    # A run the operator saved, started by name (server_routes_automation): the investigate handler.
    ("POST", "/automation/profiles/{name}/start"),
    ("POST", "/unsafe-agent/runs"),
    ("POST", "/unsafe-agent/runs/{run_id}/resume"),
})
ACTIVE_TRAFFIC_WHEN = {("POST", "/engagement/{host}/run"): "execute",
                       # One session probe per identity of a recording; the import itself sends nothing.
                       ("POST", "/ui/api/session-import"): "check_sessions"}
PASSIVE_RUN_ROUTES = {
    ("POST", "/analyze"): "Burp 'Send to LLM Harness': reviews the supplied exchange. Its run's "
                          "gate carries the live active_enabled, so a passive analysis sends "
                          "nothing to the target (test_captured_shapes_passive, "
                          "test_engagement_atomic_passive).",
    ("POST", "/analyze/jobs"): "The same analysis as a job the caller can poll and cancel "
                               "(test_analysis_jobs).",
}
_ACTIVE_TRAFFIC = [Depends(require_active_traffic)]
