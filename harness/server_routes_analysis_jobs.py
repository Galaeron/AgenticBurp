"""POST /analyze as a job: start, poll, cancel (/analyze/jobs...). The analysis is
the same orchestrator.analyze call POST /analyze waits on; here the caller gets a job_id
at once and can stop the work, instead of losing sight of it when its wait times out.

Jobs live in this process only (srv._ANALYSIS_JOBS): the findings are in the store as
for any analysis, and a job_id from before a restart answers 404. Bounds and retention
are HarnessServer constants.

build_router(srv, router) adds these routes to `router` and reads per-process state
through the HarnessServer `srv` at request time, so each app gets its own state."""
from __future__ import annotations

import asyncio
import logging
import time as _time
import uuid as _uuid
from typing import TYPE_CHECKING

from fastapi import APIRouter, Header, HTTPException

from harness import security, server_team, store, team_access, tool_runner_tags
from harness.api_models import AnalysisJob, documented
from harness.models import AnalysisRequest
from harness.run_context import CANCEL_OPERATOR
from harness.server_routes_ingest import admit_analysis, analysis_refusal

if TYPE_CHECKING:
    from harness.server_app import HarnessServer

log = logging.getLogger("harness.server")

_PUBLIC = ("job_id", "url", "status", "started_at", "finished_at", "error", "error_status")


def _public(job: dict, *, include_result: bool = False) -> dict:
    """The JSON view of a job; never its Task."""
    out = {key: job[key] for key in _PUBLIC}
    if include_result:
        out["result"] = job["result"]
    return out


def _run_tag(job: dict) -> str:
    return f"analyze-{job['job_id']}"


def _finish(srv: HarnessServer, job: dict, task: asyncio.Task) -> None:
    """The Task's done callback: record its outcome. It runs for every ending, a cancel
    before the coroutine's first step included."""
    job.update(task=None, finished_at=_time.time())
    if task.cancelled():
        job["status"] = "cancelled"
        return
    error = task.exception()
    if error is None:
        job.update(status="done", result=task.result().model_dump(mode="json"))
        return
    refusal = analysis_refusal(srv, error)
    if refusal is None:
        log.error("Unhandled error during analysis: %s", security.safe_error_summary(error))
    job.update(status="error",
               error=str(refusal.detail) if refusal else security.safe_error_summary(error),
               error_status=refusal.status_code if refusal else 500)


def _known_job(srv: HarnessServer, job_id: str) -> dict:
    srv._evict_analysis_jobs()
    job = srv._ANALYSIS_JOBS.get(job_id)
    if job is None or team_access.hidden(job["host"]):
        raise HTTPException(status_code=404, detail="unknown analysis job")
    return job


def build_router(srv: HarnessServer, router: APIRouter | None = None) -> APIRouter:
    """The analysis job routes, bound to the HarnessServer `srv`, added to `router`
    (a new APIRouter when none is given)."""
    router = APIRouter() if router is None else router

    async def run(req: AnalysisRequest, partition: dict, tag: str, work: server_team.Work):
        # Every tool this analysis starts carries the job's tag, so the cancel route can
        # stop its process trees.
        tool_runner_tags.bind_run_tag(tag)
        with work.begun():
            return await work.own(srv.orchestrator.analyze)(
                req.exchange, req.force_agents, req.attempt_rediscovery, **partition)

    @router.post("/analyze/jobs", responses=documented(AnalysisJob))
    async def analysis_job_start(req: AnalysisRequest, authorization: str | None = Header(default=None)):
        """Start the analysis POST /analyze would run and return its job_id at once.
        503 with Retry-After while the server runs as many as it admits."""
        srv._require_auth(authorization)
        srv._evict_analysis_jobs()
        running = sum(job["status"] in srv._RUNNING_STATUSES for job in srv._ANALYSIS_JOBS.values())
        if running >= srv._MAX_RUNNING_ANALYSIS_JOBS:
            raise HTTPException(status_code=503, detail="too many analyses are running; retry later",
                                headers={"Retry-After": "5"})
        partition = admit_analysis(srv, req)
        await asyncio.to_thread(server_team.claim_target, srv, req.exchange.url)
        work = await asyncio.to_thread(server_team.work_on, srv, req.exchange.url)
        url = security.redact_secrets_in_url(req.exchange.url)
        job: dict = {"job_id": _uuid.uuid4().hex, "host": store.host_of(req.exchange.url), "url": url,
                     "status": "running", "started_at": _time.time(), "finished_at": None,
                     "error": None, "error_status": None, "result": None}
        task = asyncio.create_task(run(req, partition, _run_tag(job), work))
        job["task"] = task
        srv._ANALYSIS_JOBS[job["job_id"]] = job
        task.add_done_callback(lambda done: _finish(srv, job, done))
        return _public(job)

    @router.get("/analyze/jobs/{job_id}", responses=documented(AnalysisJob))
    async def analysis_job_status(job_id: str, authorization: str | None = Header(default=None)):
        """Poll an analysis; `result` is the POST /analyze reply once `status` is done.
        `error_status` is the HTTP status POST /analyze would have answered with."""
        srv._require_auth(authorization)
        srv._require_read_auth(authorization)
        return _public(_known_job(srv, job_id), include_result=True)

    @router.post("/analyze/jobs/{job_id}/cancel", responses=documented(AnalysisJob))
    async def analysis_job_cancel(job_id: str, authorization: str | None = Header(default=None)):
        """Stop an analysis: its model calls, its requests and its tools. Findings it had
        already stored stay. A finished job is returned unchanged."""
        srv._require_auth(authorization)
        job = _known_job(srv, job_id)
        task = job["task"]
        if task is not None and not task.done():
            job["status"] = "cancelling"
            task.cancel(CANCEL_OPERATOR)
            await asyncio.to_thread(tool_runner_tags.kill_run, _run_tag(job))
        return _public(job)

    return router
