"""The harness HTTP server, built by a function.

build_app() builds one FastAPI app around one HarnessServer: the explicit
dependencies and per-process state every router reads (config, orchestrator,
credentials, investigation jobs, scope admission and the other helpers). Nothing
here runs at import: no config is read, no orchestrator, token, store or thread is
created until build_app() is called. harness.server.create_app() is the public
entry point (it adds config loading and the token lockfile); harness.server keeps
a lazily built default app for `uvicorn harness.server:app` and older callers.

Routers (harness/server_routes_*.py) expose build_router(srv, router) and read
`srv.<name>` at request time, where `srv` is the HarnessServer, never a module.
"""
from __future__ import annotations

import logging
import os
import secrets
import time as _time
import uuid as _uuid
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

from harness import store, team_access
from harness.config_model import LoadedConfig, Settings, build_config

if TYPE_CHECKING:
    from harness.orchestrator import Orchestrator

log = logging.getLogger("harness.server")

HARNESS_DIR = Path(__file__).resolve().parent

# The router modules, in registration order.
ROUTER_MODULE_NAMES = ("server_routes_admin", "server_routes_ingest", "server_routes_analysis_jobs",
                       "server_routes_active",
                       "server_routes_engagement", "server_routes_reports", "server_routes_exports",
                       "server_routes_investigate", "server_routes_steering", "server_routes_data", "server_routes_ui",
                       "server_routes_unsafe_agent", "server_routes_import",
                       "server_routes_automation", "server_routes_team")


def router_modules() -> tuple:
    import importlib
    return tuple(importlib.import_module(f"harness.{name}") for name in ROUTER_MODULE_NAMES)


def _is_loopback(host: str) -> bool:
    return host in {"127.0.0.1", "localhost", "::1"}


# state-changing methods need the bearer token even from loopback.
_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
# GET/HEAD routes readable without the token: liveness, pairing, API docs.
_PUBLIC_READS = frozenset({"/health", "/pairing/check", "/docs", "/docs/oauth2-redirect",
                           "/redoc", "/openapi.json",
                           # The web UI's static page (server_routes_ui.UI_FILES): no data in it;
                           # every /ui/api read and every write still needs the token.
                           "/ui", "/ui/app.css", "/ui/app.js", "/ui/refresh.js", "/ui/runs.js",
                           "/ui/run_reports.js", "/ui/start_import.js", "/ui/start.js",
                           "/ui/agents.js", "/ui/settings.js", "/ui/tools.js", "/ui/unsafe_limits.js",
                           "/ui/unsafe_agent.js", "/ui/team.js", "/ui/boot.js"})

# The HTTP status and wording of each Burp-plane refusal code
# (store.PLANE_REFUSAL_REASONS). 404 is an unknown plan and nothing else; a
# refusal by the plan's state is 409, and a result or dispatch that does not
# fit the plan is 422. The body is {"detail": {"reason": <code>, "message": ...}}.
_PLANE_REFUSALS = {
    "unknown_plan": (404, "unknown test plan"),
    "not_dispatched": (409, "the plan was not dispatched to the Burp plane"),
    "dispatch_nonce_mismatch": (409, "the dispatch nonce is not the plan's current one"),
    "target_policy": (409, "the engagement's limits do not allow the plan's request"),
    "duplicate_submission": (409, "this dispatch already has a result"),
    "plan_terminal": (409, "the plan already holds a verdict"),
    "dispatch_nonce_required": (422, "the result carries no dispatch nonce"),
    "wrong_execution_plane": (422, "the plan does not run on the Burp plane"),
    "binding_mismatch": (422, "the source exchange does not match the plan"),
    "executor_mismatch": (422, "executor does not match the registered capability"),
    "capability_cannot_confirm": (422, "this capability may provide evidence but cannot mark the vulnerability confirmed"),
    "confirmed_status_invalid": (422, "confirmed result has invalid status"),
    "observation_mismatch": (422, "the body carries no observation for the plan's capability"),
    "observations_required": (422, "this capability's verdict is judged from its observations: post them to "
                                   "/test-plans/{plan_id}/observations"),
}


def _journal_context_key(config, req) -> str:
    """E7: the run journal's context key. Source and configuration
    (resume_context_key) plus the request inputs that shape what a run discovers
    and investigates: the target URL, each role's identity (role, name, tenant,
    expected permissions, credential header NAMES), the seed requests and the
    limits. Credential VALUES are left out on purpose: a resumed run logs in again
    and the journal fills each `$role:` placeholder from the new run's roles."""
    import hashlib
    import json
    from harness.coverage_tracker import resume_context_key
    roles = sorted(
        (str(r.get("role", "user")), str(r.get("name") or ""), str(r.get("tenant") or ""),
         sorted(str(p) for p in (r.get("expected_permissions") or [])),
         sorted(str(k).lower() for k in (r.get("headers") or {})))
        for r in (req.roles or []))
    seeds = [(s.method, s.url, hashlib.sha256((s.request_body or "").encode()).hexdigest())
             for s in (req.seed_exchanges or [])]
    limits = req.model_dump(exclude={"base_url", "roles", "seed_exchanges", "resume_job_id",
                                     "protected_paths", "owners", "use_saved_declarations"})
    key_inputs = [req.base_url, roles, seeds, limits]
    # Declarations change what confirms, so a declared list is part of the key;
    # none declared leaves the key exactly as it was before these fields existed.
    declared = {name: value for name, value in (("protected_paths", req.protected_paths),
                                                ("owners", req.owners)) if value}
    if declared:
        key_inputs.append(declared)
    inputs = json.dumps(key_inputs, sort_keys=True, default=str)
    return f"{resume_context_key(config)}:{hashlib.sha256(inputs.encode()).hexdigest()[:16]}"


class HarnessServer:
    """The explicit dependencies and per-process state of one app.

    Every name a router reads as `srv.<name>` is an attribute or method here, so
    replacing it on the instance (or on harness.server, which forwards to the
    default instance) reaches the route."""

    # Bounded admission + terminal-job retention (plain constants, not
    # config.yaml keys, so no SafeDefaultGuard-checked key is added). A finished
    # job leaves memory first; its status and result stay in the job store, where
    # polling, the result pages and resume_job_id read them.
    _MAX_RUNNING_JOBS = 4            # admission cap on concurrent running/cancelling jobs
    _JOB_MEMORY_SECONDS = 900.0      # how long a terminal job stays in _INVESTIGATE_JOBS
    _JOB_RETENTION_SECONDS = 7 * 86400.0  # how long its stored status and result stay readable
    _MAX_RETAINED_TERMINAL_JOBS = 50 # cap on terminal jobs, in memory and stored; oldest go first
    _MAX_RUNNING_ANALYSIS_JOBS = 16  # admission cap on /analyze/jobs; Burp sends 4 at once
    _RUNNING_STATUSES = {"running", "cancelling"}
    _TERMINAL_STATUSES = {"done", "incomplete", "error", "cancelled", "interrupted"}
    # How long GET /health/details reuses its model-server probe.
    _HEALTH_PROBE_TTL_SECONDS = 10.0
    _PLANE_REFUSALS = _PLANE_REFUSALS
    _journal_context_key = staticmethod(_journal_context_key)
    _is_loopback = staticmethod(_is_loopback)

    # Instance state a caller may read or replace (harness.server forwards these).
    STATE_NAMES = frozenset({
        "config", "explicit_keys", "typed_config", "settings", "loaded_config", "orchestrator", "surface_prioritizer",
        "harness_dir", "_startup_source", "_dependency_lock", "_BEARER_TOKEN", "_SERVER_HOST",
        "_WIPE_ENDPOINT_ENABLED", "_TRUSTED_HOSTS", "_EPHEMERAL_TOKEN", "_INVESTIGATE_JOBS",
        "_ANALYSIS_JOBS", "_JOB_OWNER", "_health_probe_cache", "app"})

    def __init__(self, config: LoadedConfig | dict, *, explicit_keys=None,
                 orchestrator=None, bearer_token: str | None = None,
                 publish_token: Callable[[str], bool] | None = None,
                 startup_source=None, dependency_lock: dict | None = None,
                 surface_prioritizer=None, harness_dir: Path | None = None):
        # G2: the server holds the LoadedConfig; routers read the typed
        # `srv.settings`. A dict is merged over config.yaml and parsed strictly.
        loaded = build_config(config, explicit_keys=explicit_keys)
        self.loaded_config = loaded
        self.config = loaded.data
        self.explicit_keys = (loaded.explicit_keys if explicit_keys is None
                              else frozenset(explicit_keys))
        self.settings: Settings = loaded.typed
        self.typed_config = loaded.typed  # compatibility name
        server_cfg = self.settings.server
        self._BEARER_TOKEN = (bearer_token or server_cfg.auth_token
                              or os.environ.get("HARNESS_BEARER_TOKEN"))
        self._SERVER_HOST = server_cfg.host
        if not _is_loopback(self._SERVER_HOST) and not self._BEARER_TOKEN:
            raise RuntimeError(
                "Refusing non-loopback harness.server.host without authentication. "
                "Set server.auth_token or HARNESS_BEARER_TOKEN, or bind to 127.0.0.1.")
        # Ships false -- see config.yaml server.enable_wipe_endpoint.
        self._WIPE_ENDPOINT_ENABLED = server_cfg.enable_wipe_endpoint
        # The hostnames the HARNESS SERVER answers to (DNS-rebinding defense),
        # not the target scope server.allowed_hosts.
        self._TRUSTED_HOSTS = list(server_cfg.trusted_hosts or ["127.0.0.1", "localhost", "::1"])
        if self._SERVER_HOST not in self._TRUSTED_HOSTS and "*" not in self._TRUSTED_HOSTS:
            self._TRUSTED_HOSTS.append(self._SERVER_HOST)

        if orchestrator is None:
            from harness.orchestrator import Orchestrator
            orchestrator = Orchestrator(loaded, explicit_keys=set(self.explicit_keys))
        self.orchestrator: Orchestrator = orchestrator
        if surface_prioritizer is None:
            from harness import surface_prioritizer
        self.surface_prioritizer = surface_prioritizer
        self.harness_dir = Path(harness_dir or HARNESS_DIR)
        if startup_source is None:
            from harness.source_identity import capture_source_snapshot
            startup_source = capture_source_snapshot()
        self._startup_source = startup_source
        if dependency_lock is None:
            dependency_lock = self._check_dependency_lock()
        self._dependency_lock = dependency_lock

        # An ephemeral token for state-changing routes whenever no operator
        # token is configured; published privately for the local extension.
        self._EPHEMERAL_TOKEN: str | None = None
        self._token_published = False
        if not self._BEARER_TOKEN:
            self._EPHEMERAL_TOKEN = secrets.token_urlsafe(32)
            if publish_token is not None:
                self._token_published = bool(publish_token(self._EPHEMERAL_TOKEN))

        # Investigation jobs (in-process status; durable copy in the job store).
        self._INVESTIGATE_JOBS: dict[str, dict] = {}
        self._JOB_OWNER = _uuid.uuid4().hex
        # POST /analyze/jobs, in this process only (server_routes_analysis_jobs).
        self._ANALYSIS_JOBS: dict[str, dict] = {}
        self._health_probe_cache: dict = {}
        from harness.alerts import Alerts
        self.alerts = Alerts.of(self.settings, config=self.config)     # `alerts`; off: does nothing
        self.app: FastAPI | None = None

    @staticmethod
    def _check_dependency_lock() -> dict:
        # Warn when installed packages differ from harness/requirements.lock
        # (advisory: never blocks startup); served by GET /health/details.
        try:
            from harness import lock_preflight
            return lock_preflight.log_report(lock_preflight.check_lock(), log).to_dict()
        except Exception as e:  # boundary: advisory startup check; a failed check is unknown, never ok
            log.warning("dependency lock check skipped (%s: %s)", type(e).__name__, e)
            return {"lock_found": False, "checked": False, "ok": None,
                    "error": f"{type(e).__name__}: {e}"}

    # --- config and admission -------------------------------------------------

    def _live_validators_gate_config(self) -> dict:
        """The safety-gate policy for a NEW invocation started RIGHT NOW, as the
        `gate_config` RunContext.create takes: the typed startup `validators`
        settings, with the live `active_enabled` toggle (POST /settings,
        in-memory only) always taking precedence. RunContext adds the run's
        scope and target policy."""
        validators = self.settings.validators
        return {
            "active_enabled": self.orchestrator.validator_registry.active_enabled,
            "allow_mutating_replay": validators.allow_mutating_replay,
            "max_burst_size": validators.max_burst_size,
            "max_mutating_requests_per_finding": validators.max_mutating_requests_per_finding,
            "mutating_ceiling_by_check": dict(validators.mutating_ceiling_by_check or {}),
        }

    def _require_target_fetch(self, url: str, *, bulk: bool = False) -> None:
        """Admission for API operations that fetch rather than analyze supplied data."""
        from harness.target_request_policy import TargetRequestPolicy
        policy = TargetRequestPolicy.from_config(self.orchestrator.config)
        reason = policy.denial_reason(url)
        if not reason and bulk and policy.excluded_path_prefixes:
            # Legacy raw crawl/browser adapters cannot enforce exclusions per hop.
            reason = 'target operation blocked: this adapter cannot enforce endpoint exclusions per hop'
        if reason:
            raise HTTPException(status_code=403, detail=reason)

    def _require_active_scope(self, url: str, *, action: str = "crawl") -> None:
        """Active-mode scope admission: an explicit scope that covers `url`.
        Empty server.allowed_hosts is fail-CLOSED for active traffic."""
        from harness.scope_lock import host_in_scope, out_of_scope_reason
        allowed = self.orchestrator.allowed_hosts
        if not host_in_scope(url, allowed, active_mode=True):
            if not allowed:
                raise HTTPException(
                    status_code=403,
                    detail=f"{action} refused: no server.allowed_hosts configured. This route "
                           "sends active traffic, so it fails closed without an explicit "
                           "scope. Set server.allowed_hosts (e.g. in config.local.yaml) to "
                           "the target host, then retry.")
            raise HTTPException(status_code=403, detail=f"{action} refused: {out_of_scope_reason(url, allowed)}")

    def _require_auth(self, authorization: str | None) -> None:
        if team_access.current() is not None:   # the team guard let this request in (server_team)
            return
        # Loopback stays convenient for the Burp extension by default; a remotely
        # reachable deployment must prove possession of a bearer token.
        if _is_loopback(self._SERVER_HOST) and not self._BEARER_TOKEN:
            return
        expected = f"Bearer {self._BEARER_TOKEN}"
        if not authorization or not secrets.compare_digest(authorization, expected):
            raise HTTPException(status_code=401, detail="missing or invalid bearer token")

    def _mutation_token(self) -> str | None:
        """The token a state-changing request must present: the operator token
        when set, else the ephemeral one. Never None in a running app."""
        return self._BEARER_TOKEN or self._EPHEMERAL_TOKEN

    def _require_read_auth(self, authorization: str | None) -> None:
        """Require the effective credential for sensitive reads, including loopback.
        See docs/PRIVACY.md."""
        if team_access.current() is not None:
            return
        token = self._mutation_token()
        if not token or not authorization or not secrets.compare_digest(
                authorization, f"Bearer {token}"):
            raise HTTPException(status_code=401, detail="missing or invalid bearer token")

    async def _cached_backend_probe(self) -> tuple[dict, float]:
        """(orchestrator.ollama.health_check() result, its age in seconds), probed
        again when older than _HEALTH_PROBE_TTL_SECONDS or the client changed."""
        client = self.orchestrator.ollama
        cached = self._health_probe_cache.get("probe")
        now = _time.monotonic()
        if cached and cached[2] is client and now - cached[1] < self._HEALTH_PROBE_TTL_SECONDS:
            return cached[0], round(now - cached[1], 3)
        probe = await client.health_check()
        # Only a reachable probe is reused.
        if probe.get("reachable"):
            self._health_probe_cache["probe"] = (probe, _time.monotonic(), client)
        else:
            self._health_probe_cache.pop("probe", None)
        return probe, 0.0

    def _plane_refusal(self, reason: str, why: str = "") -> HTTPException:
        # A code without an entry is a refusal all the same: 409, never a 404.
        status, message = self._PLANE_REFUSALS.get(reason, (409, "refused"))
        return HTTPException(status_code=status, detail={"reason": reason, "message": why or message})

    @staticmethod
    def _cloud_run_refused(e) -> HTTPException:
        """A run refused for a cloud model without ollama.allow_cloud_models
        is a config conflict the operator fixes: 409 carrying the refusal reason."""
        return HTTPException(status_code=409, detail=str(e))

    def _update_engagement(self, host: str, apply_fn, *, engagement_id: str = "") -> dict | None:
        """Atomically apply an ingest function in the requested host partition.
        A store hiccup here never fails the endpoint that called it."""
        from harness import engagement
        try:
            def mutate(snapshot):
                st = engagement.EngagementState.from_dict(snapshot)
                apply_fn(st)
                return st.to_dict()
            return store.mutate_engagement(host, mutate, engagement_id=engagement_id)
        except Exception as e:  # boundary: logged
            log.warning("engagement update failed for %s: %s", host, e)

    # --- investigation jobs ---------------------------------------

    def _job_store(self):
        from harness.job_status import JobStatusStore
        return JobStatusStore(Path(store._DB_PATH).with_name('harness_jobs.db'), self._JOB_OWNER,
                              retention=self._JOB_RETENTION_SECONDS,
                              max_terminal=self._MAX_RETAINED_TERMINAL_JOBS,
                              max_running=self._MAX_RUNNING_JOBS)

    def _delete_host_jobs(self, host: str) -> int:
        """Drop a host's finished investigation jobs and results, stored and in memory."""
        from harness.job_status import host_matches
        deleted = self._job_store().delete_host(host)
        for job_id, job in list(self._INVESTIGATE_JOBS.items()):
            if job["status"] in self._TERMINAL_STATUSES and host_matches(job["host"], host):
                self._INVESTIGATE_JOBS.pop(job_id, None)
        return deleted

    def _delete_host_analyses(self, host: str) -> int:
        """Drop a host's finished analysis jobs, whose results quote its evidence."""
        from harness.job_status import host_matches
        gone = [jid for jid, job in self._ANALYSIS_JOBS.items()
                if job["status"] in self._TERMINAL_STATUSES and host_matches(job["host"], host)]
        for job_id in gone:
            del self._ANALYSIS_JOBS[job_id]
        return len(gone)

    def _evict_analysis_jobs(self, now: float | None = None) -> None:
        """Drop finished analysis jobs _JOB_MEMORY_SECONDS past finished_at, and the
        oldest-finished beyond _MAX_RETAINED_TERMINAL_JOBS."""
        now = _time.time() if now is None else now
        finished = sorted((job["finished_at"], jid) for jid, job in self._ANALYSIS_JOBS.items()
                          if job["status"] in self._TERMINAL_STATUSES)
        excess = len(finished) - self._MAX_RETAINED_TERMINAL_JOBS
        for index, (finished_at, job_id) in enumerate(finished):
            if index < excess or now - finished_at > self._JOB_MEMORY_SECONDS:
                del self._ANALYSIS_JOBS[job_id]

    @staticmethod
    def _run_journal_path():
        return Path(store._DB_PATH).with_name('harness_run_journal.db')

    def _save_job_status(self, job):
        try:
            self._job_store().update(job)
            job['persistence_error'] = None
        except Exception as exc:  # boundary: error recorded on the result
            job['persistence_error'] = 'durable job status unavailable; polling after restart may be incomplete'
            job['delivery_error'] = 'complete result could not be durably stored'
            log.warning('job status persistence failed (%s)', type(exc).__name__)

    def _evict_expired_jobs(self, now: float | None = None) -> None:
        """Release terminal jobs from memory _JOB_MEMORY_SECONDS past finished_at and
        from the job store _JOB_RETENTION_SECONDS past it, and from both the
        oldest-finished beyond _MAX_RETAINED_TERMINAL_JOBS. A running or cancelling
        job is never touched. A job whose stored copy failed to save stays in memory
        for the whole retention. A job gone from both answers 404, like a job_id that
        never existed. Blocks on the job store: an async handler that is polled calls the
        two halves itself, the second in a worker thread."""
        now = _time.time() if now is None else now
        self._evict_memory_jobs(now)
        self._maintain_job_store(now)

    def _evict_memory_jobs(self, now: float | None = None) -> None:
        """The in-memory half of _evict_expired_jobs."""
        jobs = self._INVESTIGATE_JOBS
        now = _time.time() if now is None else now
        for job_id in [jid for jid, j in jobs.items() if j["status"] in self._TERMINAL_STATUSES]:
            job = jobs.get(job_id)
            finished_at = job.get("finished_at") if job else None
            keep = self._JOB_RETENTION_SECONDS if job and job.get("persistence_error") \
                else min(self._JOB_MEMORY_SECONDS, self._JOB_RETENTION_SECONDS)
            if finished_at is not None and (now - finished_at) > keep:
                del jobs[job_id]
        terminal_ids = [jid for jid, j in jobs.items() if j["status"] in self._TERMINAL_STATUSES]
        excess = len(terminal_ids) - self._MAX_RETAINED_TERMINAL_JOBS
        if excess > 0:
            terminal_ids.sort(key=lambda jid: jobs[jid].get("finished_at") or 0)
            for job_id in terminal_ids[:excess]:
                del jobs[job_id]

    def _maintain_job_store(self, now: float | None = None) -> None:
        """The stored half of _evict_expired_jobs: a dead process's running jobs become
        interrupted, then retention applies. 503 when the store cannot be used."""
        now = _time.time() if now is None else now
        try:
            journal = self._job_store()
            journal.recover_interrupted(now=now)
            journal.prune(now=now)
        except Exception:
            raise HTTPException(status_code=503, detail='durable job status unavailable') from None

    @staticmethod
    def _attempt_findings(base_url: str, attempts) -> list[dict]:
        """Stored findings of every attempt of this assessment, oldest attempt first."""
        return [row for run_id in attempts for row in store.all_host_findings(base_url, run_id=run_id)]

    @staticmethod
    def _attempt_accounting(attempts, findings) -> tuple[list, dict]:
        """(proof-bound case refs, issue accounting) over every attempt of this
        assessment (r9). One attempt is the single-run accounting, unchanged."""
        from harness.assessment_health import confirmed_issue_inventory, confirmed_issue_accounting
        from harness.store import stored_proof_artifacts_resolve
        scope = attempts[0] if len(attempts) == 1 else list(attempts)
        proven = confirmed_issue_inventory(findings, scope, store.proofs_for_case)
        accounting = confirmed_issue_accounting(
            findings, scope, store.proofs_for_case,
            run_proofs=[p for run_id in attempts for p in store.proofs_for_run(run_id)],
            artifact_resolver=stored_proof_artifacts_resolve)
        return proven, accounting

    def _stored_job_summaries(self) -> list[dict]:
        """Every stored job's summary after _maintain_job_store (worker thread; see
        JobStatusStore.summaries: no result is read)."""
        self._maintain_job_store()
        return self._job_store().summaries()

    def _listed_jobs(self, stored: list[dict]) -> list[dict]:
        """The run list's jobs, newest first: `stored` summaries, with this process's own
        running jobs (and one whose stored copy failed) as they are in memory."""
        from harness.job_status import JobStatusStore
        jobs = {j["job_id"]: j for j in stored}
        for job_id, job in self._INVESTIGATE_JOBS.items():
            if team_access.hidden(job["host"]):
                continue
            kept = jobs.get(job_id)
            if kept is None or job["status"] in self._RUNNING_STATUSES or job.get("persistence_error") \
                    or kept["status"] != job["status"]:
                jobs[job_id] = {**JobStatusStore.summary(job), "persistence_error": job.get("persistence_error")}
        return sorted(jobs.values(), key=lambda j: j.get("started_at") or 0, reverse=True)

    def _job_listed(self, summary: dict) -> dict:
        """_job_public's fields for a listed job, from its summary alone. Whether a stored
        result is intact is checked where the result is read, not in the list."""
        out = {k: summary.get(k) for k in self._PUBLIC_JOB_FIELDS}
        out["persistence_error"] = summary.get("persistence_error")
        if team_access.limited() is not None:
            out["manifest_path"] = None     # a path on the operator's machine
        return out

    _PUBLIC_JOB_FIELDS = ("job_id", "host", "base_url", "status",
                          "started_at", "finished_at", "error", "manifest_path",
                          "recovered", "result_available", "result_ref", "result_size_bytes",
                          "result_sha256", "result_summary", "delivery_error")

    def _job_public(self, job: dict, *, include_result: bool = False) -> dict:
        """The JSON-safe view of a job (never leaks the asyncio Task)."""
        import sqlite3
        from harness.job_status import JobStatusStore
        snapshot = JobStatusStore.public_snapshot(job)
        out = {k: snapshot.get(k) for k in self._PUBLIC_JOB_FIELDS}
        out['persistence_error'] = job.get('persistence_error')
        if team_access.limited() is not None:
            out['manifest_path'] = None
        if out.get('result_ref'):
            try:
                self._job_store().read_result(job['job_id'])
            except (ValueError, OSError, sqlite3.Error):
                out.update(result_available=False, delivery_error='result artifact missing or corrupt')
        if include_result and snapshot['status'] in self._TERMINAL_STATUSES:
            out['result'] = snapshot['result']
        return out


def build_app(srv: HarnessServer, *, routers: tuple | None = None) -> FastAPI:
    """The FastAPI app serving `srv`: middleware, then every router's routes."""
    app = FastAPI(title="Burp LLM Harness", version="0.1.0")
    # DNS-rebinding / Host-header defense (400 for an unlisted Host).
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=srv._TRUSTED_HOSTS)

    @app.middleware("http")
    async def _csrf_defense_middleware(request, call_next):
        """On every request after the Host check and before any handler.
        Control 2 first: reject what a browser labels cross-site, or an Origin whose
        host differs from the request's (curl and the Burp extension send neither).
        Control 1: state-changing methods need the bearer token, even from loopback.
        Sensitive GET/HEAD routes need it too; public liveness and docs do not."""
        if request.headers.get("sec-fetch-site") == "cross-site":
            return JSONResponse(status_code=403, content={"detail": "cross-site request rejected"})
        origin = request.headers.get("origin")
        if origin:
            origin_host = urlparse(origin).hostname
            request_host = request.url.hostname
            if not origin_host or not request_host or origin_host.lower() != request_host.lower():
                return JSONResponse(status_code=403, content={"detail": "cross-origin request rejected"})
        if srv.settings.team.enabled:
            from harness import server_team
            return await server_team.guard(srv, request, call_next)
        if request.method in _MUTATING_METHODS:
            expected = srv._mutation_token()
            if expected:
                authorization = request.headers.get("authorization")
                if not authorization or not secrets.compare_digest(authorization, f"Bearer {expected}"):
                    return JSONResponse(status_code=401, content={"detail": "missing or invalid bearer token"})
        if request.method in {"GET", "HEAD"} and request.url.path not in _PUBLIC_READS:
            try:
                srv._require_read_auth(request.headers.get("authorization"))
            except HTTPException:
                return JSONResponse(status_code=401, content={"detail": "missing or invalid bearer token"})
        return await call_next(request)

    # Routes go on app.router itself, not through app.include_router: from
    # FastAPI 0.141 an included router is one lazy entry that hides its APIRoutes
    # from app.routes, which the active-traffic admission scan and the route audits read.
    # The shared admission dependency finds `srv` through app.state.harness_server.
    app.state.harness_server = srv
    for module in routers if routers is not None else router_modules():
        module.build_router(srv, app.router)
    srv.app = app
    return app
