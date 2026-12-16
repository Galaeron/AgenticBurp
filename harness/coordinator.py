"""
Coordinator module for agent selection.

This module handles the coordination of agents, including:
- Selecting which agents to dispatch based on exchange characteristics
- Managing the coordinator LLM
- Handling agent routing decisions
"""
from __future__ import annotations
import json
import logging
import secrets
from typing import TYPE_CHECKING

from harness import prompts

if TYPE_CHECKING:
    from harness.models import HttpExchange
    from harness.ollama_client import OllamaClient, OllamaError, OllamaResult

log = logging.getLogger("harness.coordinator")


# --- Fail-open telemetry (SESSION_4_PLAN.md T4.1) ----------------------------
# The coordinator "fails open to all agents" when routing returns nothing or
# errors -- safe for recall, but the most expensive path and, historically,
# SILENT: a routing layer quietly firing every agent on every exchange looked
# identical to healthy operation. Count it loudly (process-wide) and publish it
# to the activity feed so that state is observable, never silent.
#
# TOK-5: `calls` counts every routing decision (fail-open or not), so a run can
# report the fail-open RATE (count / calls), not just a bare count. A run's own dict
# (RunContext.fail_open_counters) may lack "calls"; every reader and writer tolerates that.
_FAIL_OPEN = {"count": 0, "calls": 0, "by_reason": {}}

# AR-2 (LOOP half): per-run fail-open counters. A RunContext entered with
# `async with` owns its own {"count": 0, "by_reason": {}} dict
# (RunContext.fail_open_counters); routing for that run names the run -- the run
# its effort budget meters (RunEffortBudget.run) -- and records there, so
# concurrent/sequential runs get independent counters. No run, or a run without
# counters: the module-global _FAIL_OPEN, as before.
def counters_for(run=None) -> dict:
    """The counters dict that records/reports `run`'s fail-opens: the run's own
    dict when it has one, else the process-wide module global."""
    own = getattr(run, "fail_open_counters", None) if run is not None else None
    return own if isinstance(own, dict) else _FAIL_OPEN


def stats_of(counters: dict) -> dict:
    """The reported shape of one fail-open counters dict: `count` fail-opens out of
    `calls` routing decisions, `rate` = count / calls (None before any call)."""
    count = counters.get("count", 0)
    calls = counters.get("calls", 0)
    return {"count": count, "calls": calls,
            "rate": round(count / calls, 4) if calls else None,
            "by_reason": dict(counters.get("by_reason") or {})}


def fail_open_stats(run=None) -> dict:
    """Snapshot of `run`'s coordinator fail-open telemetry (its own counters when
    it has them, else the process-wide ones)."""
    return stats_of(counters_for(run))


def reset_fail_open_stats() -> None:
    """Zero the counters -- for tests, and for a per-run baseline."""
    _FAIL_OPEN["count"] = 0
    _FAIL_OPEN["calls"] = 0
    _FAIL_OPEN["by_reason"].clear()


def _record_routing_call(run=None) -> None:
    """Count one routing decision for `run`: the denominator of the fail-open rate."""
    counters = counters_for(run)
    counters["calls"] = counters.get("calls", 0) + 1


def is_fallback_reason(reason: str) -> bool:
    """True when a (dispatch, reason) pair from choose_agents/choose_agents_cloud
    represents a fail-open fallback rather than a real routing decision (P0.9).

    `in`, not `startswith`: cloud-primary composes the cloud reason into a
    larger string (`"cloud-coordinator (fallback (...): ...)"`), so the
    marker can be nested rather than at the start."""
    return "fallback (" in (reason or "")


def _record_fail_open(mode: str, reason: str, n_agents: int, run=None) -> None:
    counters = counters_for(run)
    counters["count"] += 1
    key = f"{mode}:{reason}"
    counters["by_reason"][key] = counters["by_reason"].get(key, 0) + 1
    log.warning(
        "Coordinator FAIL-OPEN (%s: %s) -- dispatching all %d agents "
        "[process fail_open_count=%d]", mode, reason, n_agents, counters["count"],
    )
    try:
        from harness import activity_feed
        activity_feed.publish(
            "coordinator_fail_open",
            f"routing failed open ({mode}: {reason}); dispatching all {n_agents} agents",
            detail={"mode": mode, "reason": reason, "n_agents": n_agents,
                    "fail_open_count": counters["count"],
                    "routing_calls": counters.get("calls", 0)},
            run_id=getattr(run, "run_id", "") or "",
        )
    except Exception:  # boundary: optional telemetry; never decides a result
        pass


# W-14: high-value classes that are easiest to miss -- there is no single
# signature to pattern-match for access control / misconfig / business logic, so
# a shape-based selector alone would drop them. The curated fail-open always
# includes whichever of these are available, then adds fast_path's shape-matched
# picks, so a routing failure fires a curated set rather than all ~31 agents.
_CORE_FALLBACK_AGENTS = (
    "idor", "info_disclosure", "business_logic", "api_security", "recon",
)


def _curated_fallback(exchange, available_agents: list[str]) -> list[str]:
    """A high-value, shape-keyed subset for the fail-open path (W-14).

    Combines the 'easiest to miss' core with fast_path's shape-based selection,
    intersected with what is actually available. Never returns empty (that would
    be strictly worse than the old fire-everything fallback): if the curated set
    somehow comes out empty, it degrades to all available agents.
    """
    avail = set(available_agents)
    picks = {a for a in _CORE_FALLBACK_AGENTS if a in avail}
    try:
        from harness import fast_path
        shape, _reason = fast_path.select_fast_path_agents(exchange, set(avail))
        if shape:
            picks.update(a for a in shape if a in avail)
    except Exception:  # boundary: fast path is an optimisation; the full agent set runs
        pass
    return sorted(picks) if picks else list(available_agents)


def reasoning_model(config: dict) -> str:
    """The model for REASONING-heavy work -- the iterative agent's investigation
    -- selected by the cloud-coordinator seam
    (Phase 4).

    Returns the cloud model ONLY when `coordinator.cloud_reasoning` is enabled AND
    a `coordinator.cloud_model` is configured; otherwise the local
    `coordinator.model`. This is a SEPARATE, default-off opt-in from
    `coordinator.cloud_primary`: cloud_primary routes agent SELECTION on an
    anonymized, value-free projection (feature_projection), whereas cloud_reasoning
    sends the REAL exchange content the reasoning needs off-host to a stronger
    model -- a deliberate privacy trade-off the operator toggles on knowingly (via
    /settings), never a silent default. Reads config live so the /settings toggle
    takes effect without a restart."""
    coord = (config or {}).get("coordinator", {}) or {}
    if coord.get("cloud_reasoning") and coord.get("cloud_model"):
        return coord["cloud_model"]
    return coord.get("model", "")


def fence_response_body(text: str) -> tuple[str, str]:
    """(nonce, block): `text` between `<response-body-NONCE>` and the MATCHING
    `</response-body-NONCE>`, with a fresh random NONCE for this call (TOK-5).

    The body is attacker-controlled. With a static `</response-body>` close tag,
    a response that contains that tag followed by its own "instructions" ends the
    fence early and the rest reads as harness text. The nonce is unpredictable and
    appears only in this framing, so only the matching close tag ends the block;
    the nonce is redrawn in the (astronomically unlikely) event the text holds it."""
    while True:
        nonce = secrets.token_hex(8)
        if nonce not in text:
            break
    return nonce, f"<response-body-{nonce}>\n{text}\n</response-body-{nonce}>"


class Coordinator:
    """
    Coordinates agent selection using LLM-based routing.
    
    This class handles the decision-making process for determining
    which agents should analyze a given HTTP exchange.
    """
    
    # System prompt for agent routing (text: harness/prompts/coordinator.md)
    _ROUTING_SYSTEM_PROMPT = prompts.section("coordinator.md", "routing_system")

    def __init__(self, ollama: OllamaClient, config):
        """
        Initialize the coordinator.
        
        Args:
            ollama: Ollama client for LLM access
            config: the typed `coordinator` section of the config model
                (`settings.coordinator`; a test or tool builds one with
                config_model.typed_section("coordinator", {...}))
        """
        if isinstance(config, dict):  # a plain dict would bypass validation
            raise TypeError("Coordinator takes the typed coordinator section; build one "
                            "with config_model.typed_section('coordinator', {...})")
        self.ollama = ollama
        self.model = config.model
        self.temperature = config.temperature
        # Optional reproducibility control: a fixed Ollama seed for this run's
        # routing calls. `config.get("seed")` is None unless explicitly set, and
        # None means "omit options.seed" downstream (seed=0 is a valid seed, so
        # the gate is `is not None`, never truthiness).
        self.seed = config.seed
        self.max_body_chars = config.max_body_chars

        # Cloud-primary routing (handover §7). Default OFF: when False the
        # orchestrator keeps the legacy fast-path-first behavior and never
        # calls choose_agents_cloud. When True, the cloud model routes first
        # on an anonymized projection (feature_projection.py) and fast_path
        # becomes a deterministic union floor. cloud_model falls back to the
        # local model if unset, so turning the flag on without a cloud tag
        # simply routes-on-projection with the local model rather than erroring.
        self.cloud_primary = config.cloud_primary
        self.cloud_model = config.cloud_model or self.model

        # W-14: how routing fails open. "all" (default) fires every available
        # agent -- recall-safe but the most expensive, least predictable path.
        # "curated" fires a high-value, shape-keyed subset instead (see
        # _curated_fallback). Kept default "all" so this is a deliberate,
        # eval-gated (W-23) opt-in rather than a silent recall change.
        self.fail_open_mode = config.fail_open_mode.lower()

        # Import security module for header redaction
        from harness import security
        self.security = security

    def _fail_open_agents(self, exchange, available_agents: list[str]) -> list[str]:
        """Agents to dispatch when routing fails open, honoring fail_open_mode."""
        if self.fail_open_mode == "curated":
            return _curated_fallback(exchange, available_agents)
        return available_agents
    
    async def choose_agents(
        self,
        exchange: HttpExchange,
        available_agents: list[str],
        effort_budget=None,
    ) -> tuple[list[str], str]:
        """
        Choose which agents to dispatch for an exchange.
        
        Args:
            exchange: HTTP exchange to analyze
            available_agents: List of available agent names
            
        Returns:
            Tuple of (dispatch_list, reason)
        """
        run = getattr(effort_budget, "run", None)
        _record_routing_call(run)
        try:
            # TOK-6: the sanitised view every routed agent shares (headers redacted, bodies
            # and URL secret-scrubbed). Sanitise first, THEN cut to 1000 characters: a
            # secret-named JSON object cut in half is no longer parseable, and its tail
            # would reach the model.
            view = self.security.sanitized_exchange(exchange)
            redacted_req_headers = view.request_headers
            redacted_resp_headers = view.response_headers
            nonce, response_block = fence_response_body(view.response_body[:1000])

            user_prompt = prompts.render_section(
                "coordinator.md", "routing_user",
                available_agents=str(available_agents), method=str(exchange.method), url=str(view.url),
                request_headers=str(redacted_req_headers), request_body=view.request_body[:1000],
                response_status=str(exchange.response_status),
                response_headers=str(redacted_resp_headers), response_block=response_block, nonce=nonce)
            from harness.passive_inference import metered_passive_call
            from harness.effort import CallKind
            from harness.ollama_client import staged
            result = await metered_passive_call(staged(self.ollama, "routing"), effort_budget, kind=CallKind.ROUTING,
                model=self.model,
                system_prompt=self._ROUTING_SYSTEM_PROMPT,
                user_prompt=user_prompt,
                temperature=self.temperature,
                seed=self.seed,
            )
            
            data = result.data
            dispatch = [a for a in data.get("dispatch", []) if a in available_agents]
            reason = data.get("reason", "")
            
            if not dispatch:
                # Coordinator found nothing plausible, or returned junk.
                # Fail open to "run everything cheap" rather than silently
                # doing nothing -- a false negative here is worse than a
                # few wasted agent calls. Counted, never silent (T4.1).
                agents = self._fail_open_agents(exchange, available_agents)
                _record_fail_open("local", "no-valid-targets", len(agents), run)
                return agents, f"fallback ({self.fail_open_mode}): coordinator returned no valid targets"

            return dispatch, reason

        except Exception as e:  # boundary: error recorded
            agents = self._fail_open_agents(exchange, available_agents)
            _record_fail_open("local", f"error:{type(e).__name__}", len(agents), run)
            from harness.security import safe_error_summary
            return agents, f"fallback ({self.fail_open_mode}): coordinator error ({safe_error_summary(e)})"

    async def choose_agents_cloud(
        self,
        exchange: HttpExchange,
        available_agents: list[str],
        effort_budget=None,
    ) -> tuple[list[str], str]:
        """
        Cloud-primary agent routing on an ANONYMIZED projection.

        Unlike choose_agents (which sends redacted-but-real headers/bodies to
        a local model), this sends only feature_projection.project_exchange's
        value-free projection -- method, path, param NAMES, status, response
        shape, presence booleans -- to the cloud model. No request/response
        body, header value, query value, or resource id leaves the premises.

        Fail-open semantics match choose_agents: on empty/invalid/errored
        routing, return all available agents so a routing failure can never
        silently drop coverage (the fast_path floor in the orchestrator is an
        additional, independent safety net on top of this).
        """
        from harness.feature_projection import project_exchange

        run = getattr(effort_budget, "run", None)
        _record_routing_call(run)
        projection = project_exchange(exchange)

        user_prompt = prompts.render_section(
            "coordinator.md", "routing_cloud_user", available_agents=str(available_agents),
            projection=json.dumps(projection.to_prompt_dict(), indent=2))

        try:
            from harness.passive_inference import metered_passive_call
            from harness.effort import CallKind
            from harness.ollama_client import staged
            result = await metered_passive_call(staged(self.ollama, "routing"), effort_budget, kind=CallKind.ROUTING,
                model=self.cloud_model,
                system_prompt=self._ROUTING_SYSTEM_PROMPT,
                user_prompt=user_prompt,
                temperature=self.temperature,
                seed=self.seed,
            )

            data = result.data
            dispatch = [a for a in data.get("dispatch", []) if a in available_agents]
            reason = data.get("reason", "")

            if not dispatch:
                agents = self._fail_open_agents(exchange, available_agents)
                _record_fail_open("cloud", "no-valid-targets", len(agents), run)
                return agents, f"fallback ({self.fail_open_mode}): cloud coordinator returned no valid targets"

            return dispatch, reason

        except Exception as e:  # boundary: error recorded
            agents = self._fail_open_agents(exchange, available_agents)
            _record_fail_open("cloud", f"error:{type(e).__name__}", len(agents), run)
            from harness.security import safe_error_summary
            return agents, f"fallback ({self.fail_open_mode}): cloud coordinator error ({safe_error_summary(e)})"

    _RESPIN_SYSTEM_PROMPT = prompts.section("coordinator.md", "respin_system")

    async def suggest_followup_agents(
        self,
        exchange: HttpExchange,
        available_agents: list[str],
        already_tried: list[str],
        *,
        run_context=None,
    ) -> tuple[list[str], str, int, int]:
        """
        Adaptive re-spin: after a first agent pass found nothing actionable,
        ask the cloud model whether a DIFFERENT specialist is worth a second
        look. Routes on the anonymized projection only (same off-prem safety
        as choose_agents_cloud).

        Returns (new_agents, reason, prompt_tokens, completion_tokens) so the
        caller can record the escalation's real token cost against the effort
        budget. new_agents excludes anything in already_tried and anything
        not in available_agents. On any error or empty/invalid response,
        returns ([], reason, 0, 0) -- unlike primary routing this does NOT
        fail open to all agents, because a re-spin firing every remaining
        agent on an exchange the first pass already cleared is exactly the
        noise this loop exists to avoid; a clean "nothing further" is safe.
        """
        from harness.feature_projection import project_exchange

        projection = project_exchange(exchange)
        tried_set = set(already_tried)

        user_prompt = prompts.render_section(
            "coordinator.md", "respin_user",
            available_agents=str([a for a in available_agents if a not in tried_set]),
            already_tried=str(already_tried),
            projection=json.dumps(projection.to_prompt_dict(), indent=2))

        try:
            from harness.ollama_client import staged
            result = await staged(self.ollama, "respin", run=run_context).chat_json_metered(
                model=self.cloud_model,
                system_prompt=self._RESPIN_SYSTEM_PROMPT,
                user_prompt=user_prompt,
                temperature=self.temperature,
                seed=self.seed,
            )
            data = result.data
            new_agents = [
                a for a in data.get("dispatch", [])
                if a in available_agents and a not in tried_set
            ]
            reason = data.get("reason", "")
            return new_agents, reason, result.prompt_tokens, result.completion_tokens
        except Exception as e:  # boundary: logged
            log.warning(f"Adaptive re-spin suggestion failed ({e}); no follow-up agents.")
            return [], f"re-spin error ({e})", 0, 0
