"""Steering a running investigation: POST and GET /engagement/{host}/investigate/{job_id}/steer.

Same protection as the job's other routes: the bearer token first, then the job of this host.
403 while `engagement.steering` is off. The body names one word (run_steering) and nothing
else; unknown keys are refused, so no scope, switch or limit can be set here.
"""
from __future__ import annotations

from typing import TYPE_CHECKING, Any, Literal

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel, ConfigDict, StrictInt

from harness import run_steering, server_team

if TYPE_CHECKING:
    from harness.server_app import HarnessServer


class SteerRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    word: Literal["hint", "first", "leave_out", "stop_agent"]
    text: str = ""
    endpoint: str = ""      # "METHOD /path"; for a hint, empty = every endpoint
    agent: StrictInt = 0


def build_router(srv: HarnessServer, router: APIRouter | None = None) -> APIRouter:
    router = router if router is not None else APIRouter()

    def box(host: str, job_id: str, authorization: str | None) -> run_steering.SteerBox:
        srv._require_auth(authorization)
        if not srv.settings.engagement.steering:
            raise HTTPException(status_code=403, detail="steering is off (engagement.steering)")
        job = srv._INVESTIGATE_JOBS.get(job_id)
        if not job or job["host"] != host:
            raise HTTPException(status_code=404, detail="unknown job")
        found = run_steering.box_of(job.get("run_context"))
        if found is None or job["status"] != "running":
            raise HTTPException(status_code=409, detail="the job is not running")
        return found

    @router.post("/engagement/{host}/investigate/{job_id}/steer")
    async def engagement_investigate_steer(host: str, job_id: str, req: SteerRequest,
                                           authorization: str | None = Header(default=None)) -> dict[str, Any]:
        """Give a running job one word: a hint, an endpoint to do first, an address to leave out, an agent to stop."""
        steer = box(host, job_id, authorization)
        server_team.require_endpoint(req.endpoint)
        try:
            taken = steer.take(req.word, text=req.text, endpoint=req.endpoint, agent=req.agent)
        except run_steering.SteeringRefused as e:
            raise HTTPException(status_code=422, detail=str(e)) from None
        return {"taken": taken, **steer.view()}

    @router.get("/engagement/{host}/investigate/{job_id}/steer")
    async def engagement_investigate_steering(host: str, job_id: str,
                                              authorization: str | None = Header(default=None)) -> dict[str, Any]:
        """The words given so far and the agents at work, by number."""
        return box(host, job_id, authorization).view()

    return router
