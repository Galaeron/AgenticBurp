"""What a program may ask of the harness: the MCP server (harness.mcp_server) and the check of
a code change (harness.change_check).

    GET  /automation/profiles                        the runs the operator saved, by name
    POST /automation/profiles/{name}/start           start one, for all routes or for the named ones
    GET  /automation/runs                            the runs, a few facts each
    GET  /automation/runs/{job_id}                   one run: its end, what it proved, what it tested
    POST /automation/runs/{job_id}/stop              stop a run (a program: only one it started)
    GET  /automation/hosts/{host}/issues[/{issue_id}] the issues, a few facts each
    GET  /automation/hosts/{host}/coverage           what was tested, by category

A start takes a profile's name and route names, nothing else: target, logins and limits are the
saved ones, and the start goes through the same handler and the same admission as the page's.
The answers hold no evidence, request, response or secret.
"""
from __future__ import annotations

import asyncio
import json
import sqlite3
from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Header, HTTPException
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict, Field

from harness import run_focus, security, server_routes_investigate, store, team_access, team_profiles
from harness.server_admission import _ACTIVE_TRAFFIC
from harness.server_routes_investigate import InvestigateRequest

_ISSUE = ("issue_id", "title", "vulnerability_class", "severity", "confidence", "evidence_state", "method",
          "endpoint_family", "affected_input", "affected_routes", "instances_count", "impact", "limitations")
_RUN = ("job_id", "host", "status", "started_at", "finished_at")
MOST_ISSUES = 200


class ProfileStart(BaseModel):
    model_config = ConfigDict(extra="forbid")
    routes: list[str] = Field(default_factory=list, max_length=run_focus.MOST)


class FocusedRequest(InvestigateRequest):
    """A saved profile as a run request, with the routes the run is for."""
    focus_routes: list[str] = []


def _cut(value: Any, most: int = 400) -> Any:
    if isinstance(value, str):
        return value if len(value) <= most else value[:most] + " [cut]"
    if isinstance(value, list):
        return [_cut(v, most) for v in value[:20]]
    if isinstance(value, dict):
        return {str(k)[:80]: _cut(v, most) for k, v in list(value.items())[:20]}
    return value


def issues_of(srv: Any, host: str) -> list[dict]:
    """The host's issues with the fields a program gets. Blocking."""
    from harness import report_generator
    rows = report_generator.export_issues_for_host(f"http://{host}/", config=srv.config)
    return [security.sanitize_data({k: _cut(row[k]) for k in _ISSUE if row.get(k) not in (None, "", [])}) for row in rows]


def _run_facts(run: dict) -> dict:
    summary = run.get("result_summary") or {}
    host = urlsplit(run.get("base_url") or "").netloc or run.get("host")    # as its findings are stored, with a port
    return {**{k: run.get(k) for k in _RUN}, "host": host, "requests": summary.get("request_count"),
            "confirmed_issues": summary.get("confirmed_issues")}


def _verdict(srv: Any, run: dict) -> dict:
    """How a run ended, what its attempts proved and what it tested on its routes. Blocking."""
    from harness.finding_lifecycle import STATE_CONFIRMED
    attempts = [a for a in run.get("attempt_run_ids") or [run["job_id"]] if a]
    rows = srv._attempt_findings(run["base_url"], attempts)
    proven = {(r["severity"], r["vulnerability_class"], f"{r['method']} {security.redact_secrets_in_url(r['url']).partition('?')[0]}")
              for r in rows if r.get("lifecycle_state") == STATE_CONFIRMED}
    focus = None
    if run["status"] in srv._TERMINAL_STATUSES:
        try:
            focus = json.loads(srv._job_store().read_result(run["job_id"])).get("focus")
        except (ValueError, OSError, sqlite3.Error, AttributeError):
            focus = None    # no readable result: the program reads it as "not tested"
    review = (run.get("result_summary") or {}).get("model_review")
    return {**_run_facts(run), "finished": run["status"] in srv._TERMINAL_STATUSES,
            "error": _cut(run.get("error")), "model_review": review, "routes": focus,
            "proven": [{"severity": s, "class": c, "where": _cut(w)} for s, c, w in sorted(proven)[:MOST_ISSUES]],
            "unproven": sum(r.get("lifecycle_state") != STATE_CONFIRMED for r in rows)}


def _find(srv: Any, job_id: str) -> dict:
    """The job's summary, live before stored; 404 for none and for another client's. Blocking."""
    from harness.job_status import JobStatusStore
    live = srv._INVESTIGATE_JOBS.get(job_id)
    if live is not None and not team_access.hidden(live["host"]):
        return JobStatusStore.summary(live)
    srv._maintain_job_store()
    found = srv._job_store().get_summary(job_id)
    if found is None:
        raise HTTPException(status_code=404, detail="unknown run")
    return found


def _start_handler(srv: Any) -> Any:
    """The page's own start handler, which holds the admission."""
    own = APIRouter()
    server_routes_investigate._add_start_routes(srv, own)
    return next(r.endpoint for r in own.routes if isinstance(r, APIRoute))


def _cancel_handler(srv: Any) -> Any:
    own = APIRouter()
    server_routes_investigate._add_cancel_routes(srv, own)
    return next(r.endpoint for r in own.routes if isinstance(r, APIRoute))


def _add_profile_routes(srv: Any, router: APIRouter) -> None:
    @router.get("/automation/profiles")
    async def automation_profiles(authorization: str | None = Header(default=None)):
        """The saved runs whoever asks may start or see: names and targets."""
        srv._require_read_auth(authorization)
        return {"profiles": await asyncio.to_thread(team_profiles.names)}

    @router.post("/automation/profiles/{name}/start", dependencies=_ACTIVE_TRAFFIC)
    async def automation_start(name: str, req: ProfileStart, authorization: str | None = Header(default=None)):
        """Start a saved run, for the named routes only when some are named."""
        srv._require_auth(authorization)
        try:
            routes = run_focus.clean(req.routes)
        except run_focus.FocusRefused as e:
            raise HTTPException(status_code=422, detail=str(e)) from None
        body = await asyncio.to_thread(team_profiles.load, name)
        if body is None:
            raise HTTPException(status_code=404, detail="no such profile")
        try:
            wanted = FocusedRequest.model_validate({**body, "focus_routes": routes})
        except ValueError:
            raise HTTPException(status_code=409, detail="the saved profile is not valid; the owner saves it again") from None
        # The run is the owner's as saved: the server starts it in its own name, after the checks above.
        team_access.note(host=team_access.host_key(wanted.base_url))
        started_by = access.account_id if (access := team_access.current()) is not None else ""
        with team_access.as_harness():
            reply = await _start_handler(srv)(
                host=urlsplit(wanted.base_url).netloc, req=wanted, authorization=f"Bearer {srv._mutation_token()}")
        srv._INVESTIGATE_JOBS[reply["job_id"]]["started_by"] = started_by
        return {**{k: reply.get(k) for k in _RUN}, "profile": name, "routes": routes}


def _add_run_routes(srv: Any, router: APIRouter) -> None:
    @router.get("/automation/runs")
    async def automation_runs(authorization: str | None = Header(default=None)):
        """The runs, newest first, a few facts each."""
        srv._require_read_auth(authorization)
        stored = await asyncio.to_thread(srv._stored_job_summaries)
        return {"runs": [_run_facts(job) for job in srv._listed_jobs(stored)][:50]}

    @router.get("/automation/runs/{job_id}")
    async def automation_run(job_id: str, authorization: str | None = Header(default=None)):
        """How a run ended, what it proved, and on which of its routes a check reached a conclusion."""
        srv._require_read_auth(authorization)
        return await asyncio.to_thread(lambda: _verdict(srv, _find(srv, job_id)))

    @router.post("/automation/runs/{job_id}/stop")
    async def automation_stop(job_id: str, authorization: str | None = Header(default=None)):
        """Stop a run. A program's account stops the runs it started, no other."""
        srv._require_auth(authorization)
        run = await asyncio.to_thread(_find, srv, job_id)
        access = team_access.current()
        live = srv._INVESTIGATE_JOBS.get(job_id) or {}
        if access is not None and access.tool and live.get("started_by") != access.account_id:
            raise HTTPException(status_code=403, detail="this account did not start that run")
        reply = await _cancel_handler(srv)(
            host=run["host"], job_id=job_id, authorization=authorization)
        return {k: reply.get(k) for k in _RUN}


def _add_result_routes(srv: Any, router: APIRouter) -> None:
    @router.get("/automation/hosts/{host}/issues")
    async def automation_issues(host: str, authorization: str | None = Header(default=None)):
        """The host's issues, a few facts each, without evidence."""
        srv._require_read_auth(authorization)
        rows = await asyncio.to_thread(issues_of, srv, host)
        return {"host": host, "count": len(rows), "issues": rows[:MOST_ISSUES]}

    @router.get("/automation/hosts/{host}/issues/{issue_id}")
    async def automation_issue(host: str, issue_id: str, authorization: str | None = Header(default=None)):
        srv._require_read_auth(authorization)
        rows = await asyncio.to_thread(issues_of, srv, host)
        found = next((row for row in rows if row.get("issue_id") == issue_id), None)
        if found is None:
            raise HTTPException(status_code=404, detail="no such issue")
        return found

    @router.get("/automation/hosts/{host}/coverage")
    async def automation_coverage(host: str, authorization: str | None = Header(default=None)):
        """What was tested on the host, by category."""
        srv._require_read_auth(authorization)
        rows = await asyncio.to_thread(store.coverage_report, host)
        return {"host": host, "categories": [{k: _cut(row.get(k)) for k in ("category", "status", "reason") if k in row}
                                             for row in rows]}


def build_router(srv: Any, router: APIRouter | None = None) -> APIRouter:
    router = APIRouter() if router is None else router
    _add_profile_routes(srv, router)
    _add_run_routes(srv, router)
    _add_result_routes(srv, router)
    return router
