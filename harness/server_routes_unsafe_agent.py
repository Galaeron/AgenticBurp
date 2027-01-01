"""The unsafe-mode agent over the server API: start a run, read its status and
pending approvals, answer an approval, queue a steer note, pause, resume and
cancel it. The routes hold the operator's objects (a QueueApprover, a SteerBox,
a RunHandle) around `harness.unsafe_agent.run.run_unsafe_agent`; every gate of the
run is the agent's own (the same Executor as the command line).

Admission. Every route authenticates first (the bearer token, also on
loopback), then refuses with 403 and the admission reason unless unsafe mode is
on with an acknowledgement valid now and the target (the request's, or the
run's) is the acknowledged one (`precondition.start_refusal`). A route that
finds the acknowledgement no longer valid for a live run cancels that run
before it answers the refusal. Start and resume send target traffic, so they
also carry the shared active-traffic dependency.

What a route may set. Start names the target URL, the capture source (the
exchanges of an earlier run of this server, or captured exchanges in the
body, or none), the mode, a local model and the run's own limits (any value above
zero, over the server's limits); nothing else. No route sets a host, a scope
or a phase. The actor of an approval answer is the authenticated credential,
never a body field (bodies refuse unknown keys).

Limits. The server's limits are the configured `unsafe_agent.limits` with any
change made through POST /settings (set_limits) over them; each change is
logged with its source and copied into every run live at the time
(`limit_changes` in its status). A change applies to the next run: a live run
keeps the limits it started with.
"""
from __future__ import annotations

import asyncio
import dataclasses
import hashlib
import logging
import time as _time
import uuid as _uuid
import weakref
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel as _BaseModel, ConfigDict, Field, StrictBool, StrictFloat, StrictInt

from harness import security, tool_runner_tags
from harness.models import HttpExchange
from harness.server_admission import _ACTIVE_TRAFFIC

if TYPE_CHECKING:
    from harness.server_app import HarnessServer

log = logging.getLogger("harness.server")

PREFIX = "/unsafe-agent/runs"
# The limits a request may set; the wrap-up reserve stays the agent's own.
LIMIT_NAMES = ("max_turns", "max_tokens", "max_sends", "wall_clock_seconds", "recon_steps")
_MAX_LIMIT_CHANGES = 200
_MAX_RUNNING = 1
_RUNNING = "running"
_CANCELLING = "cancelling"      # until every tool of the run is proved stopped
_CANCEL_FAILED = "cancel_failed"


class _Body(_BaseModel):
    model_config = ConfigDict(extra="forbid")


class UnsafeAgentStartRequest(_Body):
    target_url: str
    # The capture source: an earlier run of this server (its exchanges), captured
    # exchanges, or neither: the agent then crawls the target itself.
    capture_run_id: str = ""
    exchanges: list[HttpExchange] = Field(default_factory=list, max_length=2000)
    mode: Literal["single", "wave", "parallel", "auto"] = "single"
    model: str = ""
    # The run's own limits over the server's (any value above zero).
    limits: dict[str, StrictInt | StrictFloat] = Field(default_factory=dict)


class UnsafeAgentAnswer(_Body):
    approved: StrictBool


class UnsafeAgentSteer(_Body):
    note: str = Field(min_length=1, max_length=2000)
    agent: str = Field(default="", max_length=100)


@dataclass
class AgentRun:
    """One server-held run: the operator's objects and the agent's outcome."""
    run_id: str
    target_url: str
    mode: str
    model: str
    limits: Any
    approver: Any
    steer: Any
    handle: Any
    status: str = _RUNNING
    task: Any = None
    result: dict | None = None
    error: str = ""
    pause_file: str = ""
    cancel_requested: bool = False
    attempts: list[str] = field(default_factory=list)
    limit_changes: list[dict] = field(default_factory=list)
    started_at: float = field(default_factory=_time.time)
    finished_at: float | None = None


_RUNS: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()
_LIMITS: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()


@dataclass
class LimitSettings:
    """The server's runtime changes to the configured limits, and their log."""
    values: dict[str, float] = field(default_factory=dict)
    changes: list[dict] = field(default_factory=list)


def runs_of(srv: HarnessServer) -> dict[str, AgentRun]:
    """The unsafe agent runs `srv` holds (per server, in memory)."""
    return _RUNS.setdefault(srv, {})


# -- admission ---------------------------------------------------------------

def _refusal(srv: HarnessServer, target_url: str) -> str:
    from harness.unsafe_agent import precondition
    return precondition.start_refusal(srv.loaded_config, target_url)


def _admit(srv: HarnessServer, target_url: str, authorization: str | None) -> None:
    """Auth (401), then the unsafe-mode admission of `target_url` (403)."""
    srv._require_read_auth(authorization)
    reason = _refusal(srv, target_url)
    if reason:
        raise HTTPException(status_code=403, detail=reason)


async def _admitted_run(srv: HarnessServer, run_id: str, authorization: str | None) -> AgentRun:
    """The run `run_id`, admitted again now. A live run whose admission no
    longer holds is cancelled before the 403."""
    srv._require_read_auth(authorization)
    run = runs_of(srv).get(run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="unknown unsafe agent run")
    reason = _refusal(srv, run.target_url)
    if reason:
        if run.status == _RUNNING:
            await _cancel(run, "admission no longer holds")
        raise HTTPException(status_code=403, detail=reason)
    return run


def actor_of(srv: HarnessServer, authorization: str | None) -> str:
    """Who answered: the authenticated credential (operator or ephemeral token,
    by fingerprint) and the acknowledged operator. Never read from a body."""
    from harness import unsafe_mode
    from harness.engagement_terms import EngagementTerms
    token = (authorization or "").removeprefix("Bearer ")
    kind = "operator-token" if srv._BEARER_TOKEN and token == srv._BEARER_TOKEN else "ephemeral-token"
    fingerprint = hashlib.sha256(token.encode("utf-8")).hexdigest()[:12]
    operator = unsafe_mode.acknowledgement(EngagementTerms.from_config(srv.loaded_config))["operator"]
    return f"api:{kind}:{fingerprint} ({operator or 'operator'})"


# -- start inputs ------------------------------------------------------------

def _limit_values(values: dict[str, float], *, where: str) -> dict[str, float]:
    """`values` checked: known budget names, each a number above zero (no upper
    bound); whole-number budgets must be whole. 422 otherwise."""
    from harness.unsafe_agent.gates import Limits
    unknown = sorted(set(values) - set(LIMIT_NAMES))
    if unknown:
        raise HTTPException(status_code=422, detail=f"{where} may set only {list(LIMIT_NAMES)}, "
                                                    f"not {unknown}")
    out: dict[str, float] = {}
    for name, value in values.items():
        kind = type(getattr(Limits(), name))
        if (isinstance(value, bool) or not isinstance(value, (int, float)) or value != value
                or value in (float("inf"), float("-inf")) or value <= 0
                or (kind is int and value != int(value))):
            what = "a whole number" if kind is int else "a number"
            raise HTTPException(status_code=422,
                                detail=f"{where}.{name} must be {what} above 0")
        out[name] = kind(value)
    return out


def limit_settings(srv: HarnessServer) -> LimitSettings:
    """The runtime limit changes `srv` holds (per server, in memory)."""
    return _LIMITS.setdefault(srv, LimitSettings())


def server_limits(srv: HarnessServer) -> Any:
    """The limits a run starts with: the configured `unsafe_agent.limits` with
    the runtime changes over them."""
    from harness.unsafe_agent.gates import Limits
    return Limits.from_settings(srv.loaded_config, limit_settings(srv).values)


def limits_state(srv: HarnessServer) -> dict:
    """The effective limits, the configured ones and the change log (GET /settings)."""
    from harness.unsafe_agent.gates import Limits
    configured = Limits.from_settings(srv.loaded_config)
    effective = server_limits(srv)
    return {"limits": {n: getattr(effective, n) for n in LIMIT_NAMES},
            "configured": {n: getattr(configured, n) for n in LIMIT_NAMES},
            "changes": [dict(e) for e in limit_settings(srv).changes]}


def set_limits(srv: HarnessServer, values: dict[str, float], *, source: str = "settings") -> dict:
    """Change the server's limits for the next run (422 on a bad value). The
    change is logged with `source` and copied into every live run; returns
    limits_state."""
    checked = _limit_values(values, where="unsafe_agent.limits")
    store = limit_settings(srv)
    previous = {n: getattr(server_limits(srv), n) for n in LIMIT_NAMES}
    store.values.update(checked)
    current = {n: getattr(server_limits(srv), n) for n in LIMIT_NAMES}
    changed = {n: current[n] for n in LIMIT_NAMES if current[n] != previous[n]}
    if changed:
        event = {"at": _time.time(), "source": source, "limits": changed,
                 "previous": {n: previous[n] for n in changed}}
        store.changes.append(event)
        del store.changes[:-_MAX_LIMIT_CHANGES]
        for run in runs_of(srv).values():
            if run.status == _RUNNING:
                run.limit_changes.append(dict(event))
        log.info("unsafe agent limits changed by %s: %s", source, changed)
    return limits_state(srv)


def limits_of(srv: HarnessServer, values: dict[str, float]) -> Any:
    """A run's Limits: the server's limits with the start body's own over them."""
    return dataclasses.replace(server_limits(srv), **_limit_values(values, where="limits"))


def _captured(srv: HarnessServer, req: UnsafeAgentStartRequest) -> list[dict]:
    """The capture source's exchanges on the request's target (422 when none)."""
    from harness.unsafe_agent import operations, precondition
    if req.capture_run_id and req.exchanges:
        raise HTTPException(status_code=422,
                            detail="give one capture source: capture_run_id or exchanges")
    if not req.capture_run_id and not req.exchanges:
        return []       # the agent starts from the target's address and crawls
    if req.capture_run_id:
        source = runs_of(srv).get(req.capture_run_id)
        if source is None:
            raise HTTPException(status_code=404, detail="unknown capture_run_id")
        executor = source.handle.executor
        rows = operations.exchanges_of(executor.traffic) if executor is not None else []
    else:
        rows = [x.model_dump() for x in req.exchanges]
    target = precondition.PinnedTarget.from_url(req.target_url)
    rows = [r for r in rows if target.owns(str(r.get("url") or ""))]
    if not rows:
        raise HTTPException(status_code=422,
                            detail="the capture source holds no exchange on the target")
    return rows


def _model_name(srv: HarnessServer, requested: str) -> str:
    """The run's model; 403 when it, or the supervisor's named one, may not be used."""
    from harness import model_egress
    from harness.unsafe_agent import precondition
    name = requested or srv.settings.coordinator.model
    allowed = precondition.cloud_allowed(srv.settings)
    reason = precondition.model_refusal(name, allowed)
    reviewer = srv.settings.unsafe_agent.supervisor
    if not reason and reviewer.enabled and reviewer.model.strip():
        reason = precondition.model_refusal(reviewer.model, allowed)
    if not reason and (refused := model_egress.access_of(srv.settings).refusal(allowed)):
        reason = f"refused: {refused}"
    if reason:
        raise HTTPException(status_code=403, detail=reason)
    return name


def model_for(srv: HarnessServer, name: str) -> Any:
    """The local model the run talks to, on the orchestrator's model client."""
    from harness.unsafe_agent.loop import LocalModel
    return LocalModel(srv.orchestrator.ollama, name)


def _output_dir(srv: HarnessServer) -> Path:
    return Path(srv.settings.runs.output_dir or srv.harness_dir / "run-output")


# -- the background run ------------------------------------------------------

async def _drive(srv: HarnessServer, run: AgentRun, *, captured: list[dict], resume: Any) -> None:
    from harness.unsafe_agent import approvals
    from harness.unsafe_agent.precondition import UnsafeAgentRefused
    from harness.unsafe_agent.run import run_unsafe_agent
    out = _output_dir(srv)
    try:
        result = await run_unsafe_agent(
            srv.loaded_config, target_url=run.target_url, captured=captured,
            model=model_for(srv, run.model), mode=run.mode, approver=run.approver,
            limits=None if resume is not None else run.limits,
            registry=srv.orchestrator.validator_registry, output_dir=out, pause_dir=out,
            decision_sink=approvals.ledger_sink, steer=run.steer, resume=resume,
            handle=run.handle)
        run.result = result.to_dict()
        run.status = "paused" if result.paused else "done"
        run.pause_file = (result.paused or {}).get("state_file", "")
    except asyncio.CancelledError:
        run.status = "cancelled"
    except UnsafeAgentRefused as e:
        run.status, run.error = "refused", str(e)
    except Exception as e:  # boundary: a failed run reports, never crashes the server
        run.status, run.error = "error", security.safe_error_summary(e)
        log.warning("unsafe agent run %s failed (%s)", run.run_id, type(e).__name__)
    finally:
        if run.cancel_requested:
            _settle_cancel(run)
        run.finished_at = _time.time()
        if run.handle.run_id and run.handle.run_id not in run.attempts:
            run.attempts.append(run.handle.run_id)
        srv.alerts.run_ended(run.run_id, run.status, run.target_url)


def _require_capacity(srv: HarnessServer) -> None:
    if sum(r.status in (_RUNNING, _CANCELLING) for r in runs_of(srv).values()) >= _MAX_RUNNING:
        raise HTTPException(status_code=409, detail="an unsafe agent run is already running")


def _launch(srv: HarnessServer, run: AgentRun, *, captured: list[dict], resume: Any) -> None:
    run.status, run.finished_at = _RUNNING, None
    srv.alerts.run_started(run.run_id, run.target_url)
    run.task = asyncio.get_running_loop().create_task(
        _drive(srv, run, captured=captured, resume=resume))


async def _cancel(run: AgentRun, why: str) -> None:
    """Stop a run: its run context first, then its tool process trees, then
    the task (the order of the other cancel routes). The run says "cancelling" until the
    task has seen its tools end, then "cancelled" or "cancel_failed" (_settle_cancel)."""
    from harness.run_context import CANCEL_OPERATOR
    context = run.handle.run_context
    run.cancel_requested = True
    if context is not None:
        context.cancel.cancel(reason=CANCEL_OPERATOR)
        await asyncio.to_thread(tool_runner_tags.kill_run, context.run_id)
    run.approver.withdraw()
    if run.task is not None and not run.task.done():
        run.status = _CANCELLING
        run.task.cancel()
    elif run.status != _CANCEL_FAILED:
        run.status = "cancelled"
    log.info("unsafe agent run %s cancelled (%s)", run.run_id, why)


def _settle_cancel(run: AgentRun) -> None:
    """How a cancelled run ended: "cancelled" once nothing of it runs any more, else
    "cancel_failed" with what may still be sending."""
    tag = run.handle.run_id
    left = tool_runner_tags.unstopped(tag) if tag else []
    if tag and tool_runner_tags.live_trees(tag):
        left.append(f"{tool_runner_tags.live_trees(tag)} tool processes")
    run.status, run.error = "cancelled", ""
    if left:
        run.status = _CANCEL_FAILED
        run.error = ("the run is stopped, but this could not be proved ended and may still "
                     "send to the target: " + "; ".join(left) + ". End it yourself")
        log.error("unsafe agent run %s: cancel could not end %s", run.run_id, "; ".join(left))


def view(run: AgentRun) -> dict:
    """The run's status: phase, budgets, pause cause, sub-agents, the supervisor's reviews
    and leads by tier, live while it runs and from its result after."""
    live = run.handle.snapshot()
    result = run.result or {}
    tiers = dict(live.get("leads_by_tier") or {})
    if result:
        tiers = {}
        for lead in result.get("leads") or ():
            tiers[lead.get("state", "")] = tiers.get(lead.get("state", ""), 0) + 1
    return {"run_id": run.run_id, "status": run.status, "target": run.target_url,
            "mode": run.mode, "model": run.model, "unsafe_mode": True,
            "limits": dataclasses.asdict(run.limits) if run.limits is not None else None,
            "limit_changes": list(run.limit_changes),
            "agent_run_ids": list(run.attempts) or ([live["agent_run_id"]] if live else []),
            "phase": live.get("phase"), "budgets": result.get("budgets") or live.get("budgets"),
            "pause": live.get("pause") if run.status in (_RUNNING, "paused") else None,
            "pause_file": run.pause_file, "leads_by_tier": tiers,
            "agents": [a for a in result.get("agents") or () if a.get("started_by")] or live.get("agents") or [],
            "supervisor": result.get("supervisor") or live.get("supervisor") or {},
            "pending_approvals": len(run.approver.pending()),
            "stop_reason": result.get("stop_reason"), "error": run.error,
            "started_at": run.started_at, "finished_at": run.finished_at}


# -- routes ------------------------------------------------------------------

def _add_start_routes(srv: HarnessServer, router: APIRouter) -> None:
    """POST /unsafe-agent/runs and GET /unsafe-agent/runs/{run_id}."""
    @router.post(PREFIX, dependencies=_ACTIVE_TRAFFIC)
    async def unsafe_agent_start(req: UnsafeAgentStartRequest,
                                 authorization: str | None = Header(default=None)):
        """Start an unsafe agent run against the acknowledged target."""
        from harness.unsafe_agent import approvals, operations
        _admit(srv, req.target_url, authorization)
        limits = limits_of(srv, req.limits)
        name = _model_name(srv, req.model)
        captured = _captured(srv, req)
        _require_capacity(srv)
        run = AgentRun(run_id=_uuid.uuid4().hex[:12], target_url=req.target_url, mode=req.mode,
                       model=name, limits=limits, approver=approvals.QueueApprover(),
                       steer=operations.SteerBox(), handle=operations.RunHandle())
        _launch(srv, run, captured=captured, resume=None)
        runs_of(srv)[run.run_id] = run
        return view(run)

    @router.get(PREFIX + "/{run_id}")
    async def unsafe_agent_status(run_id: str, authorization: str | None = Header(default=None)):
        """The run's phase, budgets used, pause cause and leads by tier."""
        return view(await _admitted_run(srv, run_id, authorization))


def _add_approval_routes(srv: HarnessServer, router: APIRouter) -> None:
    """The run's pending approvals and their answers."""
    @router.get(PREFIX + "/{run_id}/approvals")
    async def unsafe_agent_approvals(run_id: str, authorization: str | None = Header(default=None)):
        """The confirmations the run waits on, each with every request a yes lets out."""
        run = await _admitted_run(srv, run_id, authorization)
        return {"run_id": run.run_id, "pending": run.approver.pending()}

    @router.get(PREFIX + "/{run_id}/approvals/{request_id}")
    async def unsafe_agent_approval(run_id: str, request_id: int,
                                    authorization: str | None = Header(default=None)):
        """One pending confirmation with nothing cut out of its requests (credentials
        stay masked)."""
        run = await _admitted_run(srv, run_id, authorization)
        shown = run.approver.shown(request_id)
        if shown is None:
            raise HTTPException(status_code=404, detail="no pending approval by that id")
        return shown

    @router.post(PREFIX + "/{run_id}/approvals/{request_id}")
    async def unsafe_agent_answer(run_id: str, request_id: int, req: UnsafeAgentAnswer,
                                  authorization: str | None = Header(default=None)):
        """Answer one pending confirmation; the actor is the authenticated caller."""
        run = await _admitted_run(srv, run_id, authorization)
        actor = actor_of(srv, authorization)
        if not run.approver.answer(request_id, req.approved, actor=actor):
            raise HTTPException(status_code=404, detail="no pending approval by that id")
        return {"run_id": run.run_id, "request_id": request_id, "approved": req.approved,
                "actor": actor}


def _add_control_routes(srv: HarnessServer, router: APIRouter) -> None:
    """Steer, pause and cancel."""
    @router.post(PREFIX + "/{run_id}/steer")
    async def unsafe_agent_steer(run_id: str, req: UnsafeAgentSteer,
                                 authorization: str | None = Header(default=None)):
        """Queue an operator note for the next turn (prompt text only)."""
        run = await _admitted_run(srv, run_id, authorization)
        if run.status != _RUNNING:
            raise HTTPException(status_code=409, detail=f"the run is {run.status}")
        run.steer.put(req.note, agent=req.agent)
        return {"run_id": run.run_id, "pending_notes": len(run.steer.pending())}

    @router.post(PREFIX + "/{run_id}/pause")
    async def unsafe_agent_pause(run_id: str, authorization: str | None = Header(default=None)):
        """Pause the run at its next step; its state is saved for resume."""
        run = await _admitted_run(srv, run_id, authorization)
        if run.status != _RUNNING:
            raise HTTPException(status_code=409, detail=f"the run is {run.status}")
        run.handle.request_pause()
        return view(run)

    @router.post(PREFIX + "/{run_id}/cancel")
    async def unsafe_agent_cancel(run_id: str, authorization: str | None = Header(default=None)):
        """Stop the run: run context, then tool process trees, then the task. The status
        is "cancelling" until its tools are proved ended, then "cancelled", or
        "cancel_failed" with what may still be sending."""
        run = await _admitted_run(srv, run_id, authorization)
        if run.status in (_RUNNING, "paused"):
            await _cancel(run, "operator")
        return view(run)


def _add_resume_routes(srv: HarnessServer, router: APIRouter) -> None:
    """Resume a paused run."""
    @router.post(PREFIX + "/{run_id}/resume", dependencies=_ACTIVE_TRAFFIC)
    async def unsafe_agent_resume(run_id: str, authorization: str | None = Header(default=None)):
        """Continue a paused run from its saved state: same target, mode and limits."""
        from harness.unsafe_agent import approvals, operations
        run = await _admitted_run(srv, run_id, authorization)
        if run.status != "paused" or not run.pause_file:
            raise HTTPException(status_code=409, detail=f"the run is {run.status}, not paused")
        try:
            state = operations.load_pause(run.pause_file)
        except (OSError, ValueError) as e:
            raise HTTPException(status_code=409, detail=f"the pause state cannot be read: {e}") from e
        _require_capacity(srv)
        run.approver, run.handle = approvals.QueueApprover(), operations.RunHandle()
        run.result, run.pause_file = None, ""
        _launch(srv, run, captured=[], resume=state)
        return view(run)


def build_router(srv: HarnessServer, router: APIRouter | None = None) -> APIRouter:
    """The unsafe agent routes, bound to the HarnessServer `srv`, added to `router`
    (a new APIRouter when none is given)."""
    router = APIRouter() if router is None else router
    _add_start_routes(srv, router)
    _add_approval_routes(srv, router)
    _add_control_routes(srv, router)
    _add_resume_routes(srv, router)
    return router
