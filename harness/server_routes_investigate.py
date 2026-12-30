"""The flagship investigation job routes: start (pre-admission, then the
bounded admission), list, poll, fetch the result and cancel. The job registry itself
stays in harness.server: one shared state.

Split out of harness/server.py. build_router(srv, router) adds these
routes to `router` (harness.server_app.build_app passes app.router) and reads per-process
state and the helpers tests patch through the HarnessServer `srv`
(srv.orchestrator, srv._require_auth, ...) at request time, so each app
gets its own state."""
from __future__ import annotations

import asyncio
import contextvars
import dataclasses
import logging
import time as _time
import uuid as _uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import TYPE_CHECKING, Any

from fastapi import APIRouter, Header, HTTPException, Query
from pydantic import BaseModel as _BaseModel, Field, StrictBool

import harness.arrival_dedupe as _arrival_dedupe
import harness.run_manifest as _run_manifest
from harness import review_outcome, run_focus, security, server_team, store, tool_runner_tags
from harness.models import HttpExchange
from harness.ollama_client import OllamaCloudModelRefusedError
from harness import traffic_marker, traffic_marker_check
from harness.server_admission import _ACTIVE_TRAFFIC, admit_unsafe_mode
from harness.server_routes_active import _role_sessions
from harness.server_routes_engagement import _declarations_target
import sqlite3
from harness import coordinator
from harness import ollama_client

if TYPE_CHECKING:
    from harness.server_app import HarnessServer

log = logging.getLogger("harness.server")


def _cancelled_instrumentation(run_context, job_id: str) -> dict:
    """{instrumentation, costs} for a cancelled job's partial result, from the
    RunInstrumentation investigate_engagement left on its run (R11-4b): a cancelled
    job reported no phase_timings, so its manifest's were empty. The phase the
    cancel interrupted is closed as interrupted. {} when no engagement started;
    {"instrumentation_error": ...} when the snapshot failed (never hides the cancel)."""
    instr = getattr(run_context, "instrumentation", None)
    if instr is None:
        return {}
    try:
        instr.phases.abort()
        return instr.result_blocks()
    except Exception as exc:  # boundary: error recorded on the result
        log.warning("cancelled job %s: instrumentation snapshot failed (%s)", job_id, type(exc).__name__)
        return {"instrumentation_error": type(exc).__name__}


class InvestigateRequest(_BaseModel):
    base_url: str
    roles: list[dict] = []
    max_nodes: int = 8
    step_budget: int = 16
    max_chain_rounds: int = 2
    seed_exchanges: list[HttpExchange] = []
    active_discovery: bool = True
    # Per-request cap on active-discovery probes, bounded at use exactly like
    # the analysis request's field above (max(1, min(v, 20000))). The default
    # equals investigate_engagement's own default, so omitting it changes nothing.
    discovery_max_probes: int = 6000
    # Cap on the method+path operations discovery probes with every role. None
    # takes engagement.discovery_max_endpoints (default 0: no cap, the whole surface).
    discovery_max_endpoints: int | None = None
    resume_job_id: str | None = None
    # The operator's engagement declarations for this run (saved lists apply
    # only through use_saved_declarations below).
    # protected_paths: patterns in docs/PROTECTED_ROUTES.md syntax for this target;
    # owners: authz.owners entries ({path, owner | public | authenticated,
    # shared_with}). Malformed entries are ignored with a warning, never confirm.
    protected_paths: list[str] = Field(default_factory=list, max_length=1000)
    owners: list[dict] = Field(default_factory=list, max_length=1000)
    # Opt in to the declarations saved for this target with
    # PUT /engagement/{host}/declarations. Off by default: saved lists never apply
    # to a request that did not ask. Per field, a non-empty request list REPLACES
    # the saved one (never merged); an empty request field takes the saved list.
    use_saved_declarations: StrictBool = False
    # Ask for an unsafe-mode run (unsafe_mode.py). Refused with 403 unless
    # unsafe_mode.enabled is on in config.local.yaml and the engagement
    # acknowledgement is valid now; an admitted run is marked, never different.
    unsafe_mode: StrictBool = False


def _norm_host(raw: str) -> str:
    """Host normalization: lowercase, host-only (no port, no scheme) -- the same
    normalization ScopePolicy.host_of/in_scope use elsewhere, so a request to
    "shop.test:8080" and "SHOP.TEST" both normalize to "shop.test"."""
    from urllib.parse import urlsplit
    # Accept either a bare hostname (the route {host} path param) or a
    # full URL (base_url); urlsplit on a bare host with no scheme puts it
    # in .path, not .hostname, so fall back to stripping a port manually.
    if "//" not in raw and raw.count(":") > 1 and not raw.startswith("["):
        raw = f"[{raw}]"   # a bare IPv6 address, as a scope entry spells it
    try:
        host = urlsplit(raw if "//" in raw else f"//{raw}").hostname
    except ValueError:
        return ""
    if host is None:
        host = raw.split(":", 1)[0].split("/", 1)[0]
    return host.lower()


def _origin(url):
    from urllib.parse import urlsplit
    parsed = urlsplit(url)
    return parsed.scheme.lower(), parsed.hostname, parsed.port or (443 if parsed.scheme.lower() == 'https' else 80)


def _admit_request(srv: HarnessServer, host: str, req: InvestigateRequest, authorization: str | None):
    """Admission before any job/task exists or any target request is made:
    (unsafe_ack, target_host, allowed_hosts), or the HTTPException that refuses."""
    srv._require_auth(authorization)
    server_team.require_target(req.base_url)
    server_team.require_plain_run(req)
    server_team.require_captures(req.seed_exchanges)
    server_team.require_logins(req.roles, req.base_url)
    unsafe_ack = admit_unsafe_mode(srv.settings, req.unsafe_mode)
    try:  # Refuse before a job exists, so the client sees why (409)
        from harness import model_egress
        model_egress.refuse_cloud_models(
            srv.orchestrator.settings, model_egress.agent_models_of(srv.orchestrator.agent_manager))
    except OllamaCloudModelRefusedError as e:
        raise srv._cloud_run_refused(e)
    srv._require_target_fetch(req.base_url, bulk=True)
    if not req.base_url:
        raise HTTPException(status_code=400, detail="base_url is required")

    # Pre-admission check -- runs BEFORE any job/task is created or any
    # target request is made. An investigation start request must use scope
    # that is ALREADY pre-authorized (orchestrator.allowed_hosts, sourced from
    # config.yaml server.allowed_hosts); it may never grant new scope by the
    # mere act of naming a base_url (that was the prior bug this closes: the
    # target host used to be auto-added to allowed_hosts here). Hosts are
    # compared after _norm_host.
    target_host = _norm_host(req.base_url)
    route_host = _norm_host(host)
    if not target_host:
        raise HTTPException(status_code=400, detail="base_url has no resolvable host")
    if route_host != target_host:
        raise HTTPException(
            status_code=400,
            detail=f"route host {host!r} does not match base_url host {target_host!r}")
    allowed_hosts = {(h or "").lower() for h in (srv.orchestrator.allowed_hosts or [])}
    from harness.scope_lock import refusal_reason
    refused = refusal_reason(req.base_url, allowed_hosts)
    if refused and not server_team.sees_scope():
        raise server_team.out_of_scope(req.base_url)
    if refused:
        raise HTTPException(
            status_code=403,
            detail=f"target {req.base_url!r} is not in pre-authorized scope "
                   f"(server.allowed_hosts); investigate cannot grant new scope: {refused}")
    # Last before the job exists, after the cheap refusals: an unusable traffic
    # marker, or a send path that drops it, is a 409.
    try:
        traffic_marker_check.check_run_start(srv.orchestrator.settings)
    except traffic_marker.TrafficMarkerRefused as e:
        raise HTTPException(status_code=409, detail=str(e)) from None
    return unsafe_ack, target_host, allowed_hosts


async def _apply_saved_declarations(host: str, req: InvestigateRequest):
    """(req, declarations_source). Opt-in only: resolve the saved declarations into
    the request before anything reads its lists (journal key, kwargs), so a run that
    opted in behaves exactly like one that sent the same lists itself."""
    declarations_source = None
    if req.use_saved_declarations:
        saved = await asyncio.to_thread(store.load_engagement_declarations,
                                        *_declarations_target(host, req.base_url)) or {}
        declarations_source = {}
        update = {}
        for _field in ("protected_paths", "owners"):
            if getattr(req, _field):
                declarations_source[_field] = "request"
            elif saved.get(_field):
                update[_field] = saved[_field]
                declarations_source[_field] = "saved"
            else:
                declarations_source[_field] = "none"
        if update:
            req = req.model_copy(update=update)
    return req, declarations_source


@dataclasses.dataclass
class _ResumePlan:
    """What a resumed job continues from; all empty for a fresh job."""
    coverage_checkpoint: dict | None = None
    journal_root: str | None = None
    # The attempts this job continues (oldest first): its accounting counts them all.
    prior_attempts: list[str] = dataclasses.field(default_factory=list)


async def _resume_plan(srv: HarnessServer, req: InvestigateRequest, target_host: str,
                       journal_on: bool, journal_key: str) -> _ResumePlan:
    """The prior job req.resume_job_id names, checked and turned into a _ResumePlan."""
    plan = _ResumePlan()
    if not req.resume_job_id:
        return plan
    journal = srv._job_store()
    prior = journal.get(req.resume_job_id)
    if not prior or _norm_host(prior['host']) != target_host:
        raise HTTPException(status_code=404, detail='unknown prior job for this target')
    if prior['status'] not in srv._TERMINAL_STATUSES or _origin(prior['base_url']) != _origin(req.base_url):
        raise HTTPException(status_code=409, detail='prior job is not terminal or has a different target origin')
    from harness.coverage_tracker import resume_context_key
    prior_root = prior.get('journal_root') or req.resume_job_id
    # A job saved before attempt_run_ids existed names its root and itself.
    plan.prior_attempts = [r for r in (prior.get('attempt_run_ids') or []) if isinstance(r, str) and r] \
        or [prior_root, req.resume_job_id]
    result_missing = False
    try:
        import json
        prior_result = json.loads(await asyncio.to_thread(journal.read_result, req.resume_job_id))
        plan.coverage_checkpoint = (prior_result.get('coverage') or {}).get('checkpoint')
    except (ValueError, OSError, sqlite3.Error, AttributeError):
        result_missing = True
    if not result_missing:
        checkpoint = plan.coverage_checkpoint
        if not isinstance(checkpoint, dict) or checkpoint.get('context_key') != resume_context_key(srv.config):
            raise HTTPException(status_code=409, detail='prior coverage is unavailable or source/configuration changed')
        return plan
    # An interrupted job has no result. With the run journal on, the units it
    # journaled stand in for one, if this configuration is the one that wrote them;
    # the coverage checkpoint then comes from the journal, inside the run.
    if not journal_on:
        raise HTTPException(status_code=409, detail='prior result is missing or corrupt')
    from harness.run_journal import RunJournal
    prior_units = RunJournal(srv._run_journal_path(), prior_root, journal_key)
    if not await asyncio.to_thread(prior_units.has_any):
        if await asyncio.to_thread(prior_units.has_any, any_context=True):
            raise HTTPException(status_code=409,
                                detail='prior coverage is unavailable or source, configuration '
                                       'or request inputs changed')
        raise HTTPException(status_code=409, detail='prior result is missing or corrupt')
    # Only an interrupted job resumes from its journal; a finished one keeps
    # the result-and-checkpoint path above.
    plan.journal_root = prior_root
    return plan


def _require_capacity(srv: HarnessServer) -> None:
    """503 with Retry-After when concurrent running/cancelling jobs are at the cap."""
    running_count = sum(1 for j in srv._INVESTIGATE_JOBS.values() if j["status"] in srv._RUNNING_STATUSES)
    if running_count >= srv._MAX_RUNNING_JOBS:
        raise HTTPException(
            status_code=503,
            detail=f"investigation job capacity reached ({running_count}/{srv._MAX_RUNNING_JOBS} "
                   f"running); retry later",
            headers={"Retry-After": "5"})


async def _job_run_context(srv: HarnessServer, job_id: str, allowed_hosts, roles, journal_on: bool,
                           journal_root: str | None, journal_key: str):
    """The job's RunContext, with its run journal when runs.journal is on."""
    from harness.run_context import RunContext
    runs_cfg = srv.settings.runs
    run_context = RunContext.create(
        run_id=job_id, allowed_hosts=allowed_hosts,
        gate_config=srv._live_validators_gate_config(),
        max_requests=runs_cfg.max_requests, config=srv.config,
        timeout=float(runs_cfg.request_timeout_seconds))
    # E7: the run's journal, rooted at this job, or at the prior job's root when resuming.
    if journal_on:
        try:
            from harness.run_journal import RunJournal
            run_context.run_journal = RunJournal(
                srv._run_journal_path(), journal_root or job_id, journal_key, roles=roles, run_id=job_id)
            await asyncio.to_thread(run_context.run_journal.prune)
        except Exception as exc:  # boundary: logged
            run_context.run_journal = None
            log.warning('run journal unavailable (%s); this job is not journaled', type(exc).__name__)
    return run_context


async def _admit_job(srv: HarnessServer, host: str, req: InvestigateRequest, job_id: str, run_context,
                     output_dir: Path, prior_attempts: list[str]) -> dict:
    """The job record, durably created (503 when the job store refuses it)."""
    job: dict = {"job_id": job_id, "host": host, "base_url": req.base_url,
                 "status": "running", "task": None, "result": None, "error": None,
                 "started_at": _time.time(), "finished_at": None,
                 "manifest_path": str(output_dir / f'{job_id}.json'), "run_context": run_context,
                 # RunContext declares run_journal as object; it is a RunJournal here.
                 "journal_root": (run_context.run_journal.root_job_id  # type: ignore[attr-defined]
                                  if run_context.run_journal is not None else None),
                 "attempt_run_ids": list(dict.fromkeys([*prior_attempts, job_id]))}
    try:
        _, admitted = srv._job_store().create(job)
        if not admitted:
            raise ValueError('duplicate job identity')
    except Exception:
        await run_context.aclose()
        raise HTTPException(status_code=503, detail='durable job admission unavailable',
                            headers={'Retry-After': '5'}) from None
    return job


def _model_versions(srv: HarnessServer) -> dict:
    """The models (and their backend settings) a job's manifest records."""
    return {"coordinator": srv.orchestrator.coordinator_model,
            "reasoning": coordinator.reasoning_model(srv.settings.coordinator),
            "surface_prioritization": srv.settings.surface_prioritization.model,
            "agents": sorted({getattr(a, "model", "")
                              for a in srv.orchestrator.agent_manager.agents.values()
                              if getattr(a, "model", "")}),
            # P1.1: which provider actually served each role this run --
            # "ollama" unless config explicitly opted a role into a
            # remote provider. Read from config, not from a live
            # provider object, so this never touches an API key.
            "coordinator_provider": srv.settings.coordinator.provider,
            # Whether Ollama calls ran with thinking on
            # (ollama.think); "off" means no reasoning-mode result.
            "think": ollama_client.think_setting(
                srv.settings.ollama.think),
            # Which wire protocol served the model calls (ollama.api) and
            # the output cap / reasoning effort it ran with.
            "model_backend": ollama_client.backend_setting(
                srv.settings.ollama)}


async def _start_manifest(srv: HarnessServer, host: str, req: InvestigateRequest, job: dict, run_context,
                          unsafe_ack):
    """The job's RunManifest; on failure the job is recorded as an error and 503 raised."""
    job_id = job["job_id"]
    try:
        return _run_manifest.RunManifest.start(
            run_id=job_id, target_identifier=host, config=security.sanitize_data(srv.config),
            cache_namespace=run_context.cache_namespace, output_dir=srv.settings.runs.output_dir,
            unsafe_mode=unsafe_ack, target_url=req.base_url,
            model_versions=_model_versions(srv))
    except Exception:
        job.update(status='error', finished_at=_time.time(),
                   error='job manifest initialization failed; no work was scheduled')
        srv._save_job_status(job)
        await run_context.aclose()
        raise HTTPException(status_code=503, detail='job manifest initialization unavailable',
                            headers={'Retry-After': '5'}) from None


@dataclasses.dataclass
class _InvestigateJob:
    """One admitted job's background run: the engagement call and its done,
    cancelled and error records, each step a method."""
    srv: HarnessServer
    req: InvestigateRequest
    job: dict
    run_context: Any
    manifest: Any
    roles: list
    coverage_checkpoint: dict | None
    declarations_source: dict | None
    work: server_team.Work     # the orchestrator with the run's own scope, and the client it is for
    result: dict | None = None   # what the engagement returned, until the job record holds it

    def _store_terminal(self, record: dict) -> dict:
        """Write the end of the run -- handoff, manifest, then the job's stored row -- from
        `record`, the job as it will be once all of it is stored. Worker thread."""
        from harness import run_handoff
        run_context, status, result = self.run_context, record["status"], record["result"]
        try:
            run_handoff.finish(run_context, status, result)
            # The run's request-ceiling outcome (stop_reason budget_exhausted).
            self.manifest.finish(status, result=security.sanitize_data(result), error=record["error"],
                                 request_ceiling=run_context.budget.state(),
                                 cancel=run_context.cancel.state())
        except Exception as exc:  # boundary: error recorded on the result
            # Artifact persistence loss is not an unhandled async task failure.
            # Keep cancellation visible, but never advertise a completed durable
            # record when its terminal manifest could not be written.
            record['delivery_error'] = 'manifest persistence failed; execution record is incomplete'
            log.warning('job manifest persistence failed (%s)', type(exc).__name__)
        self.srv._save_job_status(record)
        try:
            self.srv.alerts.run_ended(record["job_id"], status, self.req.base_url)
        except Exception as exc:  # boundary: an alert never changes how a run ends
            log.warning('the end of job %s was not told (%s)', record["job_id"], type(exc).__name__)
        return record

    def _ended(self, status: str, result: dict | None, error: str | None = None) -> dict:
        """The job's record once it has ended. The Task and RunContext references are gone
        from it (the run_context's "async with" in run() already closed its transport), so
        they're eligible for GC. The job dict itself, including its result/error/
        manifest_path, stays in _INVESTIGATE_JOBS for _JOB_MEMORY_SECONDS and in the job
        store for _JOB_RETENTION_SECONDS (or until the retained-terminal-job cap); see
        _evict_expired_jobs()."""
        kept = {k: v for k, v in self.job.items() if k != "finishing"}
        return {**kept, "status": status, "result": result, "error": error,
                "result_available": result is not None, "finished_at": _time.time(),
                "task": None, "run_context": None}

    def _end(self, status: str, make_result, error: str | None) -> dict:
        """The stored record of the ended job; one whose result could not be made ends too,
        without one. Worker thread."""
        try:
            result, lost = make_result(), None
        except Exception as exc:  # boundary: error recorded on the result
            log.warning("job %s: its result could not be made (%s)", self.job["job_id"], type(exc).__name__)
            result, lost = None, "the result could not be made; execution record is incomplete"
        record = self._ended(status, result, error)
        if lost:
            record["delivery_error"] = lost
        return self._store_terminal(record)

    async def _finish(self, status: str, make_result, error: str | None = None):
        """End the job: `make_result()` and the storing run in one thread of their own, so
        the server keeps answering, and only then does the job read as ended. Nothing stops
        it once begun: the cancel route leaves a job alone that is `finishing`, and a
        cancellation that still arrives (the server going down) waits for the thread."""
        self.job["finishing"] = True
        # Not the shared pool: a run's leftover blocking work there must not hold up its end.
        pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="job-finish")
        stored = asyncio.wrap_future(pool.submit(
            contextvars.copy_context().run, self._end, status, make_result, error))
        pool.shutdown(wait=False)
        while not stored.done():
            try:
                await asyncio.wait({stored})
            except asyncio.CancelledError:
                continue
        try:
            self.job.update(stored.result())
        finally:
            self.job.pop("finishing", None)

    async def run(self):
        self.work.begin()   # the run works for the harness, whoever started it
        job, run_context = self.job, self.run_context
        # Every tool this job starts carries its run id (tool_runner run tag),
        # so the cancel route can stop its process trees.
        tool_runner_tags.bind_run_tag(run_context.run_id)
        try:
            # Finding persistence and diagnostics name run_context explicitly
            # No task-local run binding to establish here.
            async with run_context:
                result = self.result = await self._investigate()
            # Until the record below is stored a cancel still ends the job as cancelled.
            result.setdefault("request_count", run_context.budget.used)
            await asyncio.to_thread(self._add_accounting, result)
            # `done` only when the model review took place, or only a limit of the operator
            # ended it; else `incomplete` or `error`, with the counts and the reason in the
            # result's model_review.
            status, error = review_outcome.job_status(result)
            await self._finish(status, lambda: result, error)
        except asyncio.CancelledError:
            # The operator's cancel named its cause already; a task cancelled
            # without one was stopped by the server going down.
            from harness.run_context import CANCEL_SHUTDOWN
            run_context.cancel.cancel(reason=CANCEL_SHUTDOWN)
            await self._finish("cancelled", self._cancelled_result)
            raise
        except Exception as e:  # boundary: a failed job must report, never crash the server
            from harness.run_context import CANCEL_ERROR
            run_context.cancel.cancel(reason=CANCEL_ERROR)   # nothing of the run sends on
            why = security.safe_error_summary(e)
            await self._finish("error", lambda: self.result, why)
            log.warning("investigate job %s failed (%s)", job["job_id"], type(e).__name__)

    async def _investigate(self) -> dict:
        req, coverage_checkpoint = self.req, self.coverage_checkpoint
        return await self.work.own(self.srv.orchestrator.investigate_engagement)(
            req.base_url, self.roles,
            max_nodes=max(1, min(req.max_nodes, 100)),
            step_budget=max(1, min(req.step_budget, 64)),
            max_chain_rounds=max(0, min(req.max_chain_rounds, 10)),
            run_context=self.run_context,
            seed_exchanges=req.seed_exchanges,
            active_discovery=req.active_discovery,
            discovery_max_probes=max(1, min(req.discovery_max_probes, 20000)),
            **({'discovery_max_endpoints': max(0, min(req.discovery_max_endpoints, 100000))}
               if req.discovery_max_endpoints is not None else {}),
            **({'protected_paths': req.protected_paths} if req.protected_paths else {}),
            **({'owners': req.owners} if req.owners else {}),
            **({'coverage_checkpoint': coverage_checkpoint} if coverage_checkpoint is not None else {}))

    def _add_accounting(self, result: dict) -> None:
        """Complete the engagement's result with the run's stored findings and their
        accounting. Worker thread."""
        srv, job, run_context = self.srv, self.job, self.run_context
        result.setdefault("run_id", run_context.run_id)
        if self.declarations_source is not None:
            result.setdefault("declarations_source", self.declarations_source)
        result.setdefault("cache_namespace", run_context.cache_namespace)
        result["arrival_dedupe"] = _arrival_dedupe.state(run_context)
        # Use the persisted, proof-resolved projection of this run and the
        # attempts it resumed. Raw model flags and repeated validator records
        # are not issue counts.
        from harness.assessment_health import headline_counts
        from harness.issues import count_units
        attempts = job["attempt_run_ids"]
        rows = srv._attempt_findings(self.req.base_url, attempts)
        proven, accounting = srv._attempt_accounting(attempts, [*rows, *result.get("findings", [])])
        result["attempt_run_ids"] = list(attempts)
        result["confirmed_issues"] = len(proven)
        result["confirmed_issue_refs"] = proven
        result['issue_accounting'] = accounting
        # The per-case vulnerability groups and their root causes, each
        # beside its unit; the records' three counts in finding_summary.
        result.update(headline_counts(accounting))
        result['confirmed_issues_unit'] = 'proof_bound_cases'
        result["finding_summary"] = {
            "records": len(rows), "proof_bound_confirmed_cases": len(proven),
            "unproven_records": sum(not (r.get("confirmed") and r.get("proof_status") == "resolved") for r in rows),
            "scoreboard_mapping": "not supplied", "issue_counts": accounting['counts'],
            "issue_units": count_units(rows)}
        # CVSS and calibration of this run's confirmed rows (report metadata; the
        # run's own severities are untouched).
        from harness.severity_calibration import job_summary
        if (severity := job_summary(rows, srv.config)) is not None:
            result["severity_calibration"] = severity

    def _cancelled_result(self) -> dict:
        """The partial result of a cancelled job. Worker thread (_finish)."""
        srv, run_context, job_id = self.srv, self.run_context, self.job["job_id"]
        # Persist evidence already produced by this run even if the chain
        # never returned its final result. Recovery never resumes execution.
        attempts = self.job["attempt_run_ids"]
        result = {'partial': True, 'run_id': run_context.run_id,
                         'cancel_reason': run_context.cancel.reason,
                         'attempt_run_ids': list(attempts),
                         'request_count': run_context.budget.used,
                         'findings': srv._attempt_findings(self.req.base_url, attempts)}
        # r9's last attempt was cancelled and reported no count at all. The
        # accounting is best effort here: it must never hide the cancel.
        try:
            from harness.assessment_health import headline_counts
            proven, accounting = srv._attempt_accounting(attempts, result['findings'])
            result.update(
                confirmed_issues=len(proven), confirmed_issue_refs=proven,
                issue_accounting=accounting, confirmed_issues_unit='proof_bound_cases',
                **headline_counts(accounting))
        except Exception as exc:  # boundary: error recorded on the result
            result['accounting_error'] = type(exc).__name__
            log.warning("cancelled job %s: issue accounting failed (%s)", job_id, type(exc).__name__)
        # R11-4b: the same instrumentation block (phase_timings, sqlmap_targeting,
        # ...) and costs a finished job reports, from the engagement's recorder;
        # the phase the cancel interrupted is closed as interrupted. Best effort.
        result.update(_cancelled_instrumentation(run_context, job_id))
        return result

    def ensure_cancelled(self, task):
        # Cancellation before the coroutine's first step never enters its
        # try/finally. Preserve terminal polling in that scheduling window too.
        job = self.job
        if task.cancelled() and job['status'] in self.srv._RUNNING_STATUSES:
            from harness.run_context import CANCEL_SHUTDOWN
            self.run_context.cancel.cancel(reason=CANCEL_SHUTDOWN)
            job.update(self._store_terminal(self._ended('cancelled', None)))   # no result: small


def _add_start_routes(srv: HarnessServer, router: APIRouter) -> None:
    """The investigate routes: /engagement/{host}/investigate."""
    @router.post("/engagement/{host}/investigate", dependencies=_ACTIVE_TRAFFIC)
    async def engagement_investigate(host: str, req: InvestigateRequest,
                                     authorization: str | None = Header(default=None)):
        """Start the flagship graph-driven investigation as a background JOB and return
        a job_id to poll. The job is cancellable. This is the single API entry to
        investigate_engagement."""
        unsafe_ack, target_host, allowed_hosts = _admit_request(srv, host, req, authorization)
        work = await asyncio.to_thread(server_team.work_on, srv, req.base_url)
        allowed_hosts = {(h or "").lower() for h in (work.orchestrator.allowed_hosts or [])}
        from harness import role_crawl
        req, declarations_source = await _apply_saved_declarations(host, req)

        # Admission bound -- an ADDITIONAL gate that runs strictly AFTER
        # the route/base_url-consistency and pre-authorized-scope checks
        # above, never before or in place of them. First release any terminal
        # jobs past their retention window (frees capacity room), then reject if
        # concurrent running/cancelling jobs are already at the cap. This is a
        # simple hard rejection (no queue): a 503 with Retry-After, since the
        # server has finite job capacity and the caller can just retry later.
        srv._evict_expired_jobs()
        journal_on = srv.settings.runs.journal
        journal_key = srv._journal_context_key(srv.config, req) if journal_on else ''
        resume = await _resume_plan(srv, req, target_host, journal_on, journal_key)
        _require_capacity(srv)

        roles = _role_sessions(req.roles) or [role_crawl.RoleSession(role="anonymous", headers={})]
        job_id = _uuid.uuid4().hex[:12]
        run_context = await _job_run_context(srv, job_id, allowed_hosts, roles, journal_on,
                                             resume.journal_root, journal_key)
        if routes := getattr(req, "focus_routes", None):   # server_routes_automation.FocusedRequest
            run_context.focus = run_focus.Focus(routes, req.base_url)
        output_dir = Path(srv.settings.runs.output_dir or srv.harness_dir / 'run-output')
        # The run's handoff + change log, persisted beside the manifest as it runs.
        from harness import run_handoff
        run_handoff.attach(run_context, host=host, base_url=req.base_url, output_dir=output_dir)
        job = await _admit_job(srv, host, req, job_id, run_context, output_dir, resume.prior_attempts)
        manifest = await _start_manifest(srv, host, req, job, run_context, unsafe_ack)

        runner = _InvestigateJob(srv, req, job, run_context, manifest, roles,
                                 resume.coverage_checkpoint, declarations_source, work)
        srv.alerts.run_started(job_id, req.base_url)
        job["task"] = asyncio.create_task(runner.run())
        job['task'].add_done_callback(runner.ensure_cancelled)
        srv._INVESTIGATE_JOBS[job_id] = job
        return srv._job_public(job)


def _add_job_reads_routes(srv: HarnessServer, router: APIRouter) -> None:
    """The investigate routes: /engagement/{host}/investigate, /engagement/{host}/investigate/{job_id}, /engagement/{host}/investigate/{job_id}/result."""
    @router.get("/engagement/{host}/investigate")
    async def engagement_investigate_list(host: str, authorization: str | None = Header(default=None)):
        """List investigation jobs for a host (newest-first status only)."""
        srv._require_auth(authorization)
        srv._require_read_auth(authorization)
        srv._evict_memory_jobs()
        stored = await asyncio.to_thread(srv._stored_job_summaries)
        return {"host": host, "jobs": [srv._job_listed(j) for j in srv._listed_jobs(stored) if j["host"] == host]}

    @router.get("/engagement/{host}/investigate/{job_id}")
    async def engagement_investigate_status(host: str, job_id: str,
                                            authorization: str | None = Header(default=None)):
        """Poll a job; the full investigate_engagement result is included once done."""
        srv._require_auth(authorization)
        srv._require_read_auth(authorization)
        srv._evict_memory_jobs()

        def read():
            srv._maintain_job_store()
            found = srv._INVESTIGATE_JOBS.get(job_id) or srv._job_store().get(job_id)
            return srv._job_public(found, include_result=True) if found and found["host"] == host else None
        # In a worker: a finished job's result is redacted, hashed and checked for each reply.
        job = await asyncio.to_thread(read)
        if job is None:
            # An evicted/expired job_id lands here too (its dict was
            # dropped by _evict_expired_jobs), same as a job_id that never
            # existed -- see _evict_expired_jobs's docstring for why this is a
            # single documented 404 rather than a distinct "410 Gone".
            raise HTTPException(status_code=404, detail="unknown job")
        return job

    @router.get("/engagement/{host}/investigate/{job_id}/result")
    async def engagement_investigate_result(host: str, job_id: str,
                                            offset: int = Query(default=0, ge=0),
                                            limit: int = Query(default=262144, ge=1, le=262144),
                                            authorization: str | None = Header(default=None)):
        """Authenticated byte chunks of canonical, redacted JSON (SHA256 over all bytes)."""
        srv._require_auth(authorization)
        srv._require_read_auth(authorization)
        srv._evict_expired_jobs()
        journal = srv._job_store()
        job = journal.get(job_id)
        if not job or job['host'] != host:
            raise HTTPException(status_code=404, detail='unknown job')
        if not job.get('result_ref'):
            raise HTTPException(status_code=409, detail='result is not yet available')
        try:
            content = await asyncio.to_thread(journal.read_result, job_id)
        except ValueError:
            raise HTTPException(status_code=503, detail='result artifact missing or corrupt') from None
        except (OSError, sqlite3.Error):
            raise HTTPException(status_code=503, detail='result storage unavailable') from None
        if offset > len(content):
            raise HTTPException(status_code=416, detail='offset exceeds result size')
        end = min(offset + limit, len(content))
        import base64
        return {'offset': offset, 'next_offset': end if end < len(content) else None,
                'size_bytes': len(content), 'sha256': job['result_sha256'],
                'encoding': 'base64', 'data': base64.b64encode(content[offset:end]).decode('ascii')}


def _add_cancel_routes(srv: HarnessServer, router: APIRouter) -> None:
    """The investigate routes: /engagement/{host}/investigate/{job_id}/cancel."""
    @router.post("/engagement/{host}/investigate/{job_id}/cancel")
    async def engagement_investigate_cancel(host: str, job_id: str,
                                            authorization: str | None = Header(default=None)):
        """Request cancellation of a running job (asyncio task cancellation)."""
        srv._require_auth(authorization)
        srv._evict_expired_jobs()
        job = srv._INVESTIGATE_JOBS.get(job_id) or srv._job_store().get(job_id)
        if not job or job["host"] != host:
            raise HTTPException(status_code=404, detail="unknown job")
        task = job.get("task")
        if task is None and job['status'] in srv._RUNNING_STATUSES:
            raise HTTPException(status_code=409, detail='job belongs to another live process; cancellation was not sent')
        # A run that is storing its end is past cancelling: its stored row stays as written.
        if task is not None and not task.done() and not job.get("finishing"):
            context = job.get("run_context")
            if context is not None:
                from harness.run_context import CANCEL_OPERATOR
                context.cancel.cancel(reason=CANCEL_OPERATOR)
            # Before the await below: until the task is cancelled, the job runs on
            # whenever this handler yields.
            task.cancel()
            if job["status"] == "running":
                job["status"] = "cancelling"
            srv._save_job_status(job)
            if context is not None:
                # Stop the job's tool process trees (and, on Linux, any process
                # still carrying its run tag) without waiting on them here.
                await asyncio.to_thread(tool_runner_tags.kill_run, context.run_id)
        return await asyncio.to_thread(srv._job_public, job)


def build_router(srv: HarnessServer, router: APIRouter | None = None) -> APIRouter:
    """The investigate routes, bound to the HarnessServer `srv`, added to `router`
    (a new APIRouter when none is given)."""
    router = APIRouter() if router is None else router
    _add_start_routes(srv, router)
    _add_job_reads_routes(srv, router)
    _add_cancel_routes(srv, router)
    return router
