"""Administration routes: health, pairing, telemetry, provenance, settings, models,
activity, effort budget and the analysis cache.

Split out of harness/server.py. build_router(srv, router) adds these
routes to `router` (harness.server_app.build_app passes app.router) and reads per-process
state and the helpers tests patch through the HarnessServer `srv`
(srv.orchestrator, srv._require_auth, ...) at request time, so each app
gets its own state."""
from __future__ import annotations

import secrets
from typing import TYPE_CHECKING

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel as _BaseModel, ConfigDict, Field, model_validator as _model_validator, StrictBool

from harness.api_models import ActivitySnapshot, ModelsInfo, documented
from harness import security
from harness.models import EffortStatus

if TYPE_CHECKING:
    from harness.server_app import HarnessServer


class _ValidatorToggles(_BaseModel):
    # JSON booleans only. A plain `bool(value)` would turn the string
    # "false" into True, so a caller disabling active testing would arm it. StrictBool
    # rejects strings, numbers and null with a 422. Unknown keys are ignored.
    model_config = ConfigDict(extra="allow")
    active_enabled: StrictBool = False
    cross_identity: StrictBool = False


class _CoordinatorToggles(_BaseModel):
    # Same strict rule: "false" must not start sending exchanges to the cloud.
    model_config = ConfigDict(extra="allow")
    cloud_reasoning: StrictBool = False


def _non_finite_marked(value):
    """NaN/Infinity (which the JSON parser accepts) become a marker string,
    so the field fails validation with a 422 that can itself be serialized: the
    default 422 body echoes the input, and a raw NaN there was a 500."""
    if isinstance(value, float) and (value != value or abs(value) == float("inf")):
        return "<non-finite number>"
    if isinstance(value, dict):
        return {k: _non_finite_marked(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_non_finite_marked(v) for v in value]
    return value


class _RetryBudgetSettings(_BaseModel):
    # A typed, bounded schema; a malformed policy is a 422, never applied.
    # Unknown keys are refused. Bounds are owner values (see the b1 HANDOFF).
    model_config = ConfigDict(extra="forbid")
    max_retries: int | None = Field(None, ge=0, le=10, strict=True)
    max_agents: int | None = Field(None, ge=1, le=10, strict=True)
    # 0 = no per-vulnerability token cap, as in config.yaml and the Burp field.
    max_tokens_per_vuln: int | None = Field(None, ge=0, le=2_000_000, strict=True)
    stop_on_found: StrictBool | None = None
    min_actionable_confidence: float | None = Field(None, ge=0.0, le=1.0, strict=True,
                                                    allow_inf_nan=False)


class _UnsafeAgentLimits(_BaseModel):
    # The unsafe agent's limits for the next run: any value above zero, no upper
    # bound (server_routes_unsafe_agent.set_limits checks them). Unknown keys are refused.
    model_config = ConfigDict(extra="forbid")
    max_turns: int | None = Field(None, gt=0, strict=True)
    max_tokens: int | None = Field(None, gt=0, strict=True)
    max_sends: int | None = Field(None, gt=0, strict=True)
    wall_clock_seconds: float | None = Field(None, gt=0, strict=True, allow_inf_nan=False)
    recon_steps: int | None = Field(None, gt=0, strict=True)


class _UnsafeAgentSettings(_BaseModel):
    model_config = ConfigDict(extra="forbid")
    limits: _UnsafeAgentLimits


class SettingsRequest(_BaseModel):
    # Global outbound throttle ceiling (requests/sec; 0 = unlimited). None -> leave as-is.
    # Finite and >= 0 (a negative or NaN rate used to become "unlimited").
    throttle_rps: float | None = Field(None, ge=0.0, allow_inf_nan=False)
    # Removing a throttle that is on (throttle_rps 0) must be confirmed explicitly.
    confirm_unlimited: StrictBool = False
    # Default retry-budget policy overrides (any omitted -> unchanged).
    retry_budget: _RetryBudgetSettings | None = None

    @_model_validator(mode="before")
    @classmethod
    def _mark_non_finite(cls, data):
        return _non_finite_marked(data)
    # Runtime validator toggles (in-memory only, never persisted): recognized keys
    # are `active_enabled` and `cross_identity` (both bool). Any omitted -> unchanged.
    validators: _ValidatorToggles | None = None
    # Cloud-coordinator seam toggle (in-memory): recognized key `cloud_reasoning`
    # (bool). Enabling sends real exchange content to the cloud model -- see the
    # config.yaml note. Any omitted -> unchanged.
    coordinator: _CoordinatorToggles | None = None
    # The unsafe agent's limits for the next run (`unsafe_agent.limits.*` over the
    # config); a run's start body may still set its own.
    unsafe_agent: _UnsafeAgentSettings | None = None


class SelectModelRequest(_BaseModel):
    # Two independent dropdowns: the coordinator/governor model, and the agent
    # model. Either may be omitted. `agent` scopes the agent change to one agent
    # (omit to flip every agent -- e.g. all to gemma 31b for debugging).
    coordinator: str = ""
    agent_model: str = ""
    agent: str = ""


def _add_liveness_routes(srv: HarnessServer, router: APIRouter) -> None:
    """The administration routes: /run-provenance, /health."""
    @router.get("/run-provenance")
    async def run_provenance(authorization: str | None = Header(default=None)):
        srv._require_read_auth(authorization)
        from harness.runtime_provenance import describe
        return describe(srv.config, srv.orchestrator, srv._startup_source)

    @router.get("/health")
    async def health():
        """Liveness only. Unauthenticated, so it makes no outbound request
        (no model-server probe) and names no model or agent: {"status": "ok"}
        whenever this process serves requests. Readiness (model server reachable,
        configured local models pulled), the agent and model names and the model
        egress state are at the authenticated GET /health/details."""
        return {"status": "ok"}


def _add_readiness_routes(srv: HarnessServer, router: APIRouter) -> None:
    """The administration routes: /health/details."""
    @router.get("/health/details")
    async def health_details(authorization: str | None = Header(default=None)):
        """Readiness, authenticated. `status` is "ok" only when the LLM
        backend is usable: reachable, with every configured LOCAL model pulled
        (models off this machine are not pulled locally and are excluded); "degraded"
        otherwise, with `ollama` carrying the detail. The backend probe is cached
        for _HEALTH_PROBE_TTL_SECONDS (`probe_age_seconds`). `model_egress` is
        the cloud-egress record: which slots hold cloud models and whether
        ollama.allow_cloud_models opted in."""
        srv._require_read_auth(authorization)
        from harness import model_egress, tool_runner_sandbox, unsafe_mode
        import harness.telemetry as _telemetry
        from harness.ollama_client import is_cloud_model
        from harness.scope_lock import scope_problems
        probe, probe_age = await srv._cached_backend_probe()
        present = set(probe.get("models") or [])

        def _is_present(model: str) -> bool:
            if model in present:
                return True
            base = model.split(":")[0]
            return any(tag == model or tag.split(":")[0] == base for tag in present)

        access = model_egress.access_of(srv.settings)
        configured = {srv.orchestrator.coordinator_model}
        configured.update(a.model for a in srv.orchestrator.agent_manager.agents.values())
        local_models = sorted(m for m in configured if m and not access.off_machine and not is_cloud_model(m))
        missing = [m for m in local_models if not _is_present(m)]

        reachable = bool(probe.get("reachable"))
        status = "ok" if (reachable and not missing) else "degraded"
        ollama_detail = {
            "base_url": srv.orchestrator.ollama.base_url,
            "reachable": reachable,
            "models_present": sorted(present),
            "configured_local_models": local_models,
            "missing_models": missing,
        }
        if not reachable:
            ollama_detail["error"] = probe.get("error")
            ollama_detail["hint"] = (
                "check ollama.base_url, ollama.allow_cloud_models and the network"
                if access.off_machine else
                "start Ollama (`ollama serve`) and confirm ollama.base_url in config.yaml")
        elif missing:
            ollama_detail["hint"] = ("pull the configured model(s), e.g. "
                                     + "; ".join(f"`ollama pull {m}`" for m in missing))
        return {
            "status": status,
            "coordinator_model": srv.orchestrator.coordinator_model,
            "agents": list(srv.orchestrator.agent_manager.get_enabled_agents()),
            # Per-agent model, so an operator can VERIFY which model each agent
            # actually runs (a per-agent override can silently shadow the default --
            # see the config.yaml agents note) instead of assuming they all moved
            # when agent_defaults.model changed.
            "agent_models": {name: a.model
                             for name, a in sorted(srv.orchestrator.agent_manager.agents.items())},
            "ollama": ollama_detail,
            "probe_age_seconds": probe_age,
            "coordinator_fail_opens": _telemetry.fail_open_stats(),
            "model_egress": model_egress.egress_state(
                srv.settings, model_egress.agent_models_of(srv.orchestrator.agent_manager)),
            # server.allowed_hosts entries that do not cover what they seem to name.
            "scope_problems": scope_problems(srv.orchestrator.allowed_hosts),
            # installed-versus-lock mismatches found at startup (advisory).
            "dependency_lock": srv._dependency_lock,
            # Whether the unsafe-mode switch is on (read-only: config.local.yaml
            # only) and, when on, the acknowledgement and whether it is valid now.
            # `tool_egress_proxy`: whether tool containers go through the egress
            # proxy, and whether unsafe mode forces it (config.local.yaml's switch).
            "unsafe_mode": {**unsafe_mode.status(srv.settings),
                            "tool_egress_proxy": tool_runner_sandbox.egress_state(
                                srv.settings.security.tool_egress_proxy)},
        }


def _add_pairing_telemetry_routes(srv: HarnessServer, router: APIRouter) -> None:
    """The administration routes: /pairing/check, /telemetry."""
    @router.get("/pairing/check")
    async def pairing_check(authorization: str | None = Header(default=None)):
        """Authenticate a configured client without inference or state changes.

        No credential is returned. Unlike /health, this always requires the
        effective mutation token, including the ephemeral loopback credential.
        """
        expected = srv._mutation_token()
        if not expected or not authorization or not secrets.compare_digest(
                authorization, f"Bearer {expected}"):
            raise HTTPException(status_code=401, detail="pairing credential missing or stale; reconnect")
        return {"status": "authenticated"}

    @router.get("/telemetry")
    async def telemetry(run_id: str | None = None, authorization: str | None = Header(default=None)):
        srv._require_read_auth(authorization)
        import harness.telemetry as _telemetry
        # The diagnostics snapshot answers "why did this target produce
        # zero/few findings?" -- swallowed-exception counts (a validator crashing on
        # every exchange, a header audit that failed), scope-denial events, and the
        # coordinator fail-open counters -- without reading server logs.
        # Pass ?run_id=<Orchestrator.analyze's run_context.run_id> for one
        # invocation's own diagnostics; omitted, this is a process-wide aggregate
        # across every bound invocation (see telemetry.snapshot's docstring) --
        # never presented as one run's explanation.
        return {
            "coordinator_fail_open": _telemetry.fail_open_stats(),
            "effort_budget": srv.orchestrator.effort_status().model_dump() if hasattr(srv.orchestrator, "effort_status") else {},
            "diagnostics": _telemetry.snapshot(run_id),
        }


def _add_settings_read_routes(srv: HarnessServer, router: APIRouter) -> None:
    """The administration routes: /settings."""
    @router.get("/settings")
    async def get_settings(authorization: str | None = Header(default=None)):
        """Runtime-tunable settings the UI exposes: the global request throttle,
        the default per-vulnerability retry budget and the unsafe agent's limits.
        Reflects the live values, which a request may have changed since startup."""
        srv._require_auth(authorization)
        srv._require_read_auth(authorization)
        from harness import global_throttle
        from harness.target_request_policy import TargetRequestPolicy
        from harness import llm_provider as _llm_provider
        from harness import server_routes_unsafe_agent as _unsafe_agent
        p = srv.orchestrator.retry_budget_policy
        return {
            'target_policy': TargetRequestPolicy.from_config(srv.orchestrator.config).status(),
            "throttle": global_throttle.throttle.stats(),
            "retry_budget": {
                "max_retries": p.max_retries, "max_agents": p.max_agents,
                "max_tokens_per_vuln": p.max_tokens_per_vuln, "stop_on_found": p.stop_on_found,
                "min_actionable_confidence": p.min_actionable_confidence,
            },
            # Live validator gating -- lets the UI reflect (and, via POST, flip) the
            # active-validator gate and the cross-identity arm at run time.
            "validators": srv.orchestrator.validator_registry.state(),
            # Cloud-coordinator reasoning seam (Phase 4): whether the iterative agent
            # runs on the cloud model (sends real content off-host).
            "coordinator": srv.orchestrator.cloud_reasoning_state(),
            # The unsafe agent's limits for the next run: effective (config plus
            # runtime changes), configured, and each change with its source.
            "unsafe_agent": _unsafe_agent.limits_state(srv),
            # P2.2: redacted per-role provider diagnostics -- provider name, model,
            # whether a remote provider is configured, and whether its API-key env
            # var is PRESENT (never its value). Lets an operator confirm which
            # provider is actually active without exposing a secret.
            "llm_providers": {
                "coordinator": _llm_provider.provider_diagnostics(
                    srv.orchestrator.settings.coordinator),
            },
        }


def _add_settings_update_routes(srv: HarnessServer, router: APIRouter) -> None:
    """The administration routes: /settings."""
    @router.post("/settings")
    async def update_settings(req: SettingsRequest, authorization: str | None = Header(default=None)):
        """Apply runtime settings from the UI: retune the global throttle and/or the
        default retry-budget policy. Takes effect immediately for subsequent work."""
        srv._require_auth(authorization)
        from harness import global_throttle
        changed: dict = {}
        # Turning a live throttle OFF needs confirm_unlimited; refused before
        # anything in the request is applied. Every change is logged (source
        # "settings") and copied into the manifest of each run live at the time.
        removing = (req.throttle_rps is not None and req.throttle_rps == 0
                    and global_throttle.throttle.enabled)
        if removing and not req.confirm_unlimited:
            raise HTTPException(status_code=422,
                                detail="throttle_rps 0 removes the outbound throttle "
                                       f"({global_throttle.throttle.stats()['rate_per_second']} req/s); "
                                       "resend with confirm_unlimited: true to remove it")
        if req.throttle_rps is not None:
            global_throttle.configure(float(req.throttle_rps), source="settings",
                                      detail={"confirmed_unlimited": True} if removing else None)
            changed["throttle"] = global_throttle.throttle.stats()
        retry = req.retry_budget.model_dump(exclude_unset=True) if req.retry_budget else {}
        if retry:
            no_cap = retry.get("max_tokens_per_vuln") == 0
            policy = srv.orchestrator.retry_budget_policy.merged_with(
                {k: v for k, v in retry.items() if not (no_cap and k == "max_tokens_per_vuln")})
            if no_cap:
                import dataclasses as _dataclasses
                policy = _dataclasses.replace(policy, max_tokens_per_vuln=None)
            srv.orchestrator.retry_budget_policy = policy
            p = srv.orchestrator.retry_budget_policy
            changed["retry_budget"] = {"max_retries": p.max_retries, "max_agents": p.max_agents,
                                       "max_tokens_per_vuln": p.max_tokens_per_vuln}
        v = req.validators
        if v is not None and (v.model_fields_set or v.model_extra):
            # Runtime, in-memory validator toggles (Burp "Cross-Identity" panel).
            # Never persisted -- gone on restart, by design. Unknown keys are ignored.
            # Only keys the caller sent are applied (an omitted toggle is unchanged).
            vr = srv.orchestrator.validator_registry
            if "active_enabled" in v.model_fields_set:
                vr.set_active_enabled(v.active_enabled)
            if "cross_identity" in v.model_fields_set:
                vr.set_cross_identity_enabled(v.cross_identity)
            changed["validators"] = vr.state()
        if req.coordinator is not None and "cloud_reasoning" in req.coordinator.model_fields_set:
            # Cloud-coordinator reasoning seam (Phase 4). In-memory, not persisted.
            changed["coordinator"] = srv.orchestrator.set_cloud_reasoning(req.coordinator.cloud_reasoning)
        limits = req.unsafe_agent.limits.model_dump(exclude_none=True) if req.unsafe_agent else {}
        if limits:
            # Logged with source "settings" and copied into every live unsafe agent
            # run; applies to the next run.
            from harness import server_routes_unsafe_agent as _unsafe_agent
            changed["unsafe_agent"] = _unsafe_agent.set_limits(srv, limits, source="settings")
        if not changed:
            raise HTTPException(status_code=400,
                                detail="nothing to set: provide throttle_rps, retry_budget, "
                                       "validators, coordinator, and/or unsafe_agent")
        return changed


def _add_models_routes(srv: HarnessServer, router: APIRouter) -> None:
    """The administration routes: /models, /models/select."""
    @router.get("/models", responses=documented(ModelsInfo))
    async def list_models(authorization: str | None = Header(default=None)):
        """Model choices for the tester's dropdowns: local Ollama tags + the cloud
        models config declares (not in /api/tags), plus the currently-selected
        coordinator and agent models."""
        srv._require_auth(authorization)
        return await srv.orchestrator.list_models()

    @router.post("/models/select")
    async def select_model(req: SelectModelRequest, authorization: str | None = Header(default=None)):
        """Set the coordinator model and/or the agent model from the UI dropdowns.
        Takes effect on the next call. A bad tag isn't rejected here -- it surfaces
        as a model-not-found error when actually used."""
        srv._require_auth(authorization)
        result: dict = {}
        try:
            if req.coordinator:
                result.update(srv.orchestrator.set_coordinator_model(req.coordinator))
            if req.agent_model:
                result["agents"] = srv.orchestrator.set_agents_model(req.agent_model, req.agent or None)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=security.safe_error_summary(e))
        if not result:
            raise HTTPException(status_code=400, detail="nothing to set: provide coordinator and/or agent_model")
        return result


def _add_activity_effort_routes(srv: HarnessServer, router: APIRouter) -> None:
    """The administration routes: /activity, /effort, /effort/confirm-overspend."""
    @router.get("/activity", responses=documented(ActivitySnapshot))
    async def activity(since: int = 0, limit: int = 100, authorization: str | None = Header(default=None)):
        """Live agent-activity feed (V1). Poll with the last seq you saw
        (`?since=N`) to get everything after it, plus the current latest_seq and a
        `dropped` count if you fell behind the buffer. `since=0` (default) returns a
        recent snapshot to prime the view."""
        srv._require_auth(authorization)
        srv._require_read_auth(authorization)
        from harness import activity_feed
        if since <= 0:
            return activity_feed.snapshot(limit=limit)
        return activity_feed.since(since)

    @router.get("/effort", response_model=EffortStatus)
    async def effort_status(authorization: str | None = Header(default=None)):
        """Current cumulative spend against the configured budget (see
        config.yaml's effort_budget section) -- real numbers, not a projection."""
        srv._require_auth(authorization)
        return srv.orchestrator.effort_status()

    @router.post("/effort/confirm-overspend")
    async def confirm_overspend(authorization: str | None = Header(default=None)):
        """
        Soft-mode only in practice: unblocks further dispatch after the budget
        is spent. Has no effect in hard mode -- see effort.EffortBudget.allow,
        which never checks this flag when mode is hard, by design (hard mode
        cannot be talked past by this endpoint or anything else).
        """
        srv._require_auth(authorization)
        srv.orchestrator.effort_budget.confirm_overspend()
        return srv.orchestrator.effort_status()


def _add_cache_routes(srv: HarnessServer, router: APIRouter) -> None:
    """The administration routes: /cache/stats, /cache/clear, /cache/enable, /cache/disable."""
    @router.get("/cache/stats")
    async def cache_stats(authorization: str | None = Header(default=None)):
        """Get cache statistics (hits, misses, hit rate, etc.)."""
        srv._require_auth(authorization)
        from harness import cache
        stats = cache.get_cache().stats()
        return {
            "cache_enabled": cache.get_cache().is_enabled(),
            "size": cache.get_cache().size(),
            "stats": stats.to_dict(),
        }

    @router.post("/cache/clear")
    async def cache_clear(authorization: str | None = Header(default=None)):
        """Clear all cached analysis results."""
        srv._require_auth(authorization)
        from harness import cache
        cache.get_cache().clear()
        return {"status": "ok", "message": "Cache cleared"}

    @router.post("/cache/enable")
    async def cache_enable(authorization: str | None = Header(default=None)):
        """Enable caching."""
        srv._require_auth(authorization)
        from harness import cache
        cache.get_cache().set_enabled(True)
        return {"status": "ok", "cache_enabled": True}

    @router.post("/cache/disable")
    async def cache_disable(authorization: str | None = Header(default=None)):
        """Disable caching."""
        srv._require_auth(authorization)
        from harness import cache
        cache.get_cache().set_enabled(False)
        return {"status": "ok", "cache_enabled": False}


def build_router(srv: HarnessServer, router: APIRouter | None = None) -> APIRouter:
    """The admin routes, bound to the HarnessServer `srv`, added to `router`
    (a new APIRouter when none is given)."""
    router = APIRouter() if router is None else router
    _add_liveness_routes(srv, router)
    _add_readiness_routes(srv, router)
    _add_pairing_telemetry_routes(srv, router)
    _add_settings_read_routes(srv, router)
    _add_settings_update_routes(srv, router)
    _add_models_routes(srv, router)
    _add_activity_effort_routes(srv, router)
    _add_cache_routes(srv, router)
    return router
