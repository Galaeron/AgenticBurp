"""The web UI for autonomous runs, served by the harness's own app at /ui.

Three static files (harness/ui/: index.html, app.js, app.css, no build step) and the
read routes the page needs beside the existing API:

    GET  /ui, /ui/app.js, /ui/app.css     the page; public (it holds no data), served
                                          with a strict Content-Security-Policy
    GET  /ui/api/overview                 scope, operating profiles, run limits, master switch
    GET  /ui/api/runs                     every investigation job (all hosts) with progress
    GET  /ui/api/runs/{job_id}            one job, its progress and (once terminal) result
    GET  /ui/api/runs/{job_id}/findings   the findings stored for the job's attempts
    GET  /ui/api/runs/{job_id}/events     the run's event log (every harness.events kind)
    GET  /ui/api/agents                   the agent roster and what each agent did last
    GET  /ui/api/catalog                  every API route, marked active/mutating, for the Tools tab
    POST /ui/api/engagement/{host}/investigate
                                          start a run under another operating profile

The page authenticates as any other client: the operator pastes the bearer token, and
every request goes through build_app's middleware (token on every read and write, the
cross-site and Origin checks). Starting with the server's own profile and stopping a
run use the existing routes (POST /engagement/{host}/investigate and its /cancel).

A per-run profile (owner decision 2026-12-15) runs the existing investigate handler with
an orchestrator built for that profile from the startup config (config.local.yaml keys
still win over an enabling profile, as at startup). It needs the server's master switch
(the shared admission dependency) AND the profile's own validators.active_enabled: a
profile narrows or selects behaviour, it never bypasses the live switch.
"""
from __future__ import annotations

import inspect
import json
import logging
import threading
import time as _time
import types
from collections import OrderedDict, deque
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Header, HTTPException, Query
from fastapi.responses import Response
from fastapi.routing import APIRoute

from harness import server_admission
from harness.server_admission import _ACTIVE_TRAFFIC, _admit_active_traffic
from harness.server_routes_investigate import InvestigateRequest

log = logging.getLogger("harness.server")

UI_DIR = Path(__file__).resolve().parent / "ui"
# Served path -> (file in UI_DIR, media type). server_app._PUBLIC_READS lists these paths.
UI_FILES: dict[str, tuple[str, str]] = {
    "/ui": ("index.html", "text/html; charset=utf-8"),
    "/ui/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/ui/app.css": ("app.css", "text/css; charset=utf-8"),
}
# The page loads only its own script and style and talks only to this origin; it can
# not be framed. Every value it shows is set as text (app.js never parses HTML).
UI_HEADERS = {
    "Content-Security-Policy": ("default-src 'none'; script-src 'self'; style-src 'self'; "
                                "connect-src 'self'; img-src 'self'; base-uri 'none'; "
                                "form-action 'none'; frame-ancestors 'none'"),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "X-Frame-Options": "DENY",
}
PROFILE_RUN_PATH = "/ui/api/engagement/{host}/investigate"
_EVENT_PAYLOAD_CAP = 4000


class ProfileRunRequest(InvestigateRequest):
    """POST /engagement/{host}/investigate's body plus the run's operating profile."""
    operating_profile: str


# --- the run event log (a harness.events tap) -----------------------------------

class RunEventLog:
    """The last events of each recent run, from a harness.events tap (redacted copies).

    Bounded: `max_runs` runs (least recently written dropped first), `per_run` events
    each. Events with no run id are not kept (the process-wide /activity feed has them)."""

    def __init__(self, *, max_runs: int = 64, per_run: int = 2000):
        self._lock = threading.Lock()
        self._runs: OrderedDict[str, deque] = OrderedDict()
        self._seq = 0
        self.max_runs = max_runs
        self.per_run = per_run

    def record(self, event: Any) -> None:
        run_id = getattr(event, "run_id", "")
        if not run_id:
            return
        row = event.to_dict()
        try:
            text = json.dumps(row["payload"], default=str)
        except (TypeError, ValueError):
            text = ""
            row["payload"] = {"unserializable": True}
        if len(text) > _EVENT_PAYLOAD_CAP:
            row["payload"] = {"truncated": True, "preview": text[:_EVENT_PAYLOAD_CAP]}
        with self._lock:
            self._seq += 1
            row["seq"] = self._seq
            buf = self._runs.get(run_id)
            if buf is None:
                buf = self._runs[run_id] = deque(maxlen=self.per_run)
            self._runs.move_to_end(run_id)
            buf.append(row)
            while len(self._runs) > self.max_runs:
                self._runs.popitem(last=False)

    def since(self, run_id: str, seq: int = 0, limit: int = 500) -> dict:
        with self._lock:
            rows = list(self._runs.get(run_id) or ())
            latest = self._seq
        newer = [r for r in rows if r["seq"] > seq]
        return {"run_id": run_id, "latest_seq": latest, "total": len(rows), "events": newer[-limit:]}

    def counts(self, run_id: str) -> dict:
        with self._lock:
            rows = list(self._runs.get(run_id) or ())
        out: dict[str, int] = {}
        for r in rows:
            family = str(r.get("kind", "")).split(".", 1)[0]
            out[family] = out.get(family, 0) + 1
        return out


EVENT_LOG = RunEventLog()
_TAP_LOCK = threading.Lock()
_TAP_INSTALLED = False


def ensure_event_tap() -> None:
    """Install the run event log's tap once per process."""
    global _TAP_INSTALLED
    with _TAP_LOCK:
        if not _TAP_INSTALLED:
            from harness import events
            events.tap(EVENT_LOG.record)
            _TAP_INSTALLED = True


# --- per-run operating profile --------------------------------------------------

class _ProfileServer:
    """`srv` seen with another orchestrator and that orchestrator's resolved config.

    Every other name reads through to `srv`: the job table, the job store and the
    run limits are the server's own, so a profile run is listed, polled, capped and
    cancelled exactly like any other. HarnessServer methods are re-bound to this view
    so the ones that read `self.orchestrator` or `self.config` see the profile's."""

    def __init__(self, srv: Any, orchestrator: Any):
        object.__setattr__(self, "_srv", srv)
        object.__setattr__(self, "orchestrator", orchestrator)
        object.__setattr__(self, "config", orchestrator.config)

    def __getattr__(self, name: str) -> Any:
        srv = object.__getattribute__(self, "_srv")
        if name not in vars(srv):
            static = inspect.getattr_static(type(srv), name, None)
            if isinstance(static, types.FunctionType):
                return types.MethodType(static, self)
        return getattr(srv, name)

    def __setattr__(self, name: str, value: Any) -> None:
        setattr(object.__getattribute__(self, "_srv"), name, value)


def _build_profile_orchestrator(srv: Any, profile: str) -> Any:
    """A new Orchestrator over the server's startup config under `profile`."""
    from harness.orchestrator import Orchestrator
    config = dict(srv.config)
    config["operating_profile"] = profile
    return Orchestrator(config, explicit_keys=set(srv.explicit_keys))


def _profile_catalogue(srv: Any) -> dict:
    from harness.config_schema import _PASSIVE_FORCE_OFF_KNOBS, OPERATING_PROFILES
    explicit = set(srv.explicit_keys)
    profiles = {}
    for name, preset in OPERATING_PROFILES.items():
        profiles[name] = {
            "knobs": dict(preset),
            # Keys config.local.yaml sets: an enabling profile leaves these as the operator wrote them.
            "operator_overrides": sorted(k for k in preset if k in explicit),
            "turns_on": sorted(k for k, v in preset.items() if v is True and k not in explicit),
        }
    return {"server_profile": str(srv.config.get("operating_profile") or "none"),
            "profiles": profiles, "passive_force_off": list(_PASSIVE_FORCE_OFF_KNOBS)}


# --- job views ------------------------------------------------------------------

def _durable_jobs(srv: Any) -> list[dict]:
    """Every job row the durable job store holds (JobStatusStore.list filters by host)."""
    from contextlib import closing
    journal = srv._job_store()
    with closing(journal._connect()) as conn:
        rows = conn.execute("SELECT payload FROM jobs ORDER BY started DESC").fetchall()
    return [json.loads(row[0]) for row in rows]


def _progress(srv: Any, job: dict) -> dict:
    """Live progress of an in-process job: request ceiling, phases, elapsed time."""
    started = job.get("started_at") or _time.time()
    out: dict[str, Any] = {"elapsed_seconds": round((job.get("finished_at") or _time.time()) - started, 1),
                           "events": EVENT_LOG.counts(job["job_id"])}
    context = job.get("run_context")
    if context is not None:
        try:
            out["requests"] = context.budget.state()
        except Exception:
            out["requests"] = None
        out["cancel_requested"] = bool(getattr(getattr(context, "cancel", None), "cancelled", False))
        try:
            from harness import run_handoff
            handoff = run_handoff.for_run(context)
            if handoff is not None:
                snap = handoff.snapshot()
                out["phases"] = snap.get("phases")
                untested = snap.get("untested") or {}
                out["untested"] = {k: (v.get("count") if isinstance(v, dict) else len(v or []))
                                   for k, v in untested.items()}
        except Exception as exc:
            out["handoff_error"] = type(exc).__name__
    return out


def _run_row(srv: Any, job: dict, profiles: dict) -> dict:
    row = srv._job_public(job)
    row["profile"] = profiles.get(job["job_id"]) or "server"
    row["progress"] = _progress(srv, job) if job["job_id"] in srv._INVESTIGATE_JOBS else {
        "elapsed_seconds": round((job.get("finished_at") or _time.time()) - (job.get("started_at") or _time.time()), 1),
        "events": EVENT_LOG.counts(job["job_id"])}
    sent = (row.get("result_summary") or {}).get("request_count")
    if "requests" not in row["progress"] and isinstance(sent, int):
        # A finished run's transport is closed: report what it sent, from its result.
        row["progress"]["requests"] = {"used": sent, "max_requests": None, "final": True}
    return row


def _find_job(srv: Any, job_id: str) -> dict:
    srv._evict_expired_jobs()
    job = srv._INVESTIGATE_JOBS.get(job_id) or srv._job_store().get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="unknown job")
    return job


def _route_summary(route: APIRoute) -> str:
    doc = inspect.getdoc(route.endpoint) or ""
    return doc.strip().split("\n\n", 1)[0].replace("\n", " ")


def build_router(srv: Any, router: APIRouter | None = None) -> APIRouter:
    """The web UI routes, bound to the HarnessServer `srv`, added to `router`."""
    router = APIRouter() if router is None else router
    ensure_event_tap()
    profile_orchestrators: dict[str, Any] = {}
    run_profiles: dict[str, str] = {}   # job_id -> operating profile of a per-run-profile job

    def _static(path: str):
        filename, media_type = UI_FILES[path]

        async def serve() -> Response:
            try:
                body = (UI_DIR / filename).read_bytes()
            except OSError:
                raise HTTPException(status_code=404, detail="web UI file missing") from None
            return Response(content=body, media_type=media_type, headers=UI_HEADERS)
        serve.__name__ = "ui_" + filename.replace(".", "_")
        serve.__doc__ = f"The web UI's {filename} (public: it holds no data)."
        return serve

    for ui_path in UI_FILES:
        router.add_api_route(ui_path, _static(ui_path), methods=["GET"], include_in_schema=False)

    @router.get("/ui/api/overview")
    async def ui_overview(authorization: str | None = Header(default=None)):
        """Scope, the operating profiles, run limits and the live master switch."""
        srv._require_read_auth(authorization)
        fields = InvestigateRequest.model_fields
        return {
            "allowed_hosts": list(srv.orchestrator.allowed_hosts or []),
            "active_enabled": bool(srv.orchestrator.validator_registry.active_enabled),
            "operating_profiles": _profile_catalogue(srv),
            "max_running_jobs": srv._MAX_RUNNING_JOBS,
            "job_retention_seconds": srv._JOB_RETENTION_SECONDS,
            "max_requests": (srv.config.get("runs", {}) or {}).get("max_requests"),
            "run_defaults": {name: f.default for name, f in fields.items()
                             if isinstance(f.default, (int, bool, str, type(None)))},
            "run_bounds": {"max_nodes": [1, 100], "step_budget": [1, 64], "max_chain_rounds": [0, 10],
                           "discovery_max_probes": [1, 20000], "discovery_max_endpoints": [0, 100000]},
        }

    @router.get("/ui/api/runs")
    async def ui_runs(authorization: str | None = Header(default=None)):
        """Every investigation job, running and finished, newest first, with progress."""
        srv._require_read_auth(authorization)
        srv._evict_expired_jobs()
        try:
            durable = {j["job_id"]: j for j in _durable_jobs(srv)}
        except Exception as exc:
            log.warning("web UI: durable job list unavailable (%s)", type(exc).__name__)
            durable = {}
        durable.update(srv._INVESTIGATE_JOBS)
        jobs = sorted(durable.values(), key=lambda j: j.get("started_at") or 0, reverse=True)
        return {"jobs": [_run_row(srv, j, run_profiles) for j in jobs]}

    @router.get("/ui/api/runs/{job_id}")
    async def ui_run(job_id: str, authorization: str | None = Header(default=None)):
        """One job, its live progress, and once it is terminal its result."""
        srv._require_read_auth(authorization)
        job = _find_job(srv, job_id)
        row = _run_row(srv, job, run_profiles)
        row.update(srv._job_public(job, include_result=True))
        return row

    @router.get("/ui/api/runs/{job_id}/findings")
    async def ui_run_findings(job_id: str, authorization: str | None = Header(default=None)):
        """The findings stored for this job's attempts so far (also while it runs)."""
        srv._require_read_auth(authorization)
        import asyncio
        from harness import security
        job = _find_job(srv, job_id)
        attempts = [a for a in (job.get("attempt_run_ids") or [job_id]) if isinstance(a, str) and a]
        rows = await asyncio.to_thread(srv._attempt_findings, job["base_url"], attempts)
        return {"job_id": job_id, "attempt_run_ids": attempts,
                "findings": security.sanitize_data(rows)}

    @router.get("/ui/api/runs/{job_id}/events")
    async def ui_run_events(job_id: str, since: int = Query(default=0, ge=0),
                            limit: int = Query(default=500, ge=1, le=2000),
                            authorization: str | None = Header(default=None)):
        """The run's event log since `since` (this process; redacted)."""
        srv._require_read_auth(authorization)
        return EVENT_LOG.since(job_id, since, limit)

    @router.get("/ui/api/agents")
    async def ui_agents(authorization: str | None = Header(default=None)):
        """The agent roster (name, model, specialty) and each agent's last activity."""
        srv._require_read_auth(authorization)
        from harness import activity_feed
        roster = []
        manager = getattr(srv.orchestrator, "agent_manager", None)
        for name, agent in sorted((getattr(manager, "agents", None) or {}).items()):
            roster.append({"name": name, "model": str(getattr(agent, "model", "") or ""),
                           "specialty": str(getattr(agent, "specialty", "") or getattr(agent, "vuln_class", "") or ""),
                           "description": str(getattr(agent, "description", "") or "")[:300]})
        latest: dict[str, dict] = {}
        for ev in activity_feed.snapshot(limit=500).get("events", []):
            if ev.get("agent"):
                latest[ev["agent"]] = ev
        return {"coordinator_model": str(getattr(srv.orchestrator, "coordinator_model", "") or ""),
                "agents": roster, "last_activity": latest}

    @router.get("/ui/api/catalog")
    async def ui_catalog(authorization: str | None = Header(default=None)):
        """Every API route with whether it sends live target traffic or changes state."""
        srv._require_read_auth(authorization)
        rows = []
        for route in (srv.app.routes if srv.app is not None else []):
            if not isinstance(route, APIRoute) or not route.include_in_schema:
                continue
            for method in sorted(route.methods or ()):
                key = (method, route.path)
                rows.append({"method": method, "path": route.path, "name": route.endpoint.__name__,
                             "summary": _route_summary(route),
                             "active": key in server_admission.ACTIVE_TRAFFIC_ROUTES,
                             "active_when": server_admission.ACTIVE_TRAFFIC_WHEN.get(key),
                             "passive_run": key in server_admission.PASSIVE_RUN_ROUTES,
                             "mutating": method in {"POST", "PUT", "PATCH", "DELETE"}})
        rows.sort(key=lambda r: (r["path"], r["method"]))
        return {"routes": rows}

    @router.post(PROFILE_RUN_PATH, dependencies=_ACTIVE_TRAFFIC)
    async def ui_profile_investigate(host: str, req: ProfileRunRequest,
                                     authorization: str | None = Header(default=None)):
        """Start an investigation job under another operating profile (owner decision
        2026-12-15). The server's master switch is checked first (the shared admission
        dependency), then the profile's own validators.active_enabled."""
        from harness import server_routes_investigate
        from harness.config_schema import OPERATING_PROFILES
        srv._require_auth(authorization)
        name = req.operating_profile.strip().lower()
        if name not in OPERATING_PROFILES:
            raise HTTPException(status_code=422, detail=f"unknown operating_profile {req.operating_profile!r}; "
                                                        f"valid: {sorted(OPERATING_PROFILES)}")
        orchestrator = profile_orchestrators.get(name)
        if orchestrator is None:
            try:
                orchestrator = _build_profile_orchestrator(srv, name)
            except Exception as exc:
                raise HTTPException(status_code=409,
                                    detail=f"operating profile {name!r} could not be built "
                                           f"({type(exc).__name__})") from None
            profile_orchestrators[name] = orchestrator
        _admit_active_traffic(orchestrator)
        view = _ProfileServer(srv, orchestrator)
        start = next(r.endpoint for r in server_routes_investigate.build_router(view).routes
                     if isinstance(r, APIRoute) and r.endpoint.__name__ == "engagement_investigate")
        base = InvestigateRequest.model_validate(req.model_dump(exclude={"operating_profile"}))
        reply = await start(host=host, req=base, authorization=authorization)
        run_profiles[reply["job_id"]] = name
        reply["profile"] = name
        return reply

    return router
