"""orchestrator_detect_stages.py -- the typed inputs and outputs of the analyze() steps.

`DetectMixin._analyze_inner` is a short driver over explicit steps. Each step takes the
outputs it reads as parameters and returns its own output object:

    args = AnalyzeArgs(...)                                   # the call, frozen
    ctx  = context(args)                          -> AnalyzeContext
    cache_lookup(args, ctx)                       -> a cached AnalysisResponse, or None
    admit(args, ctx)                              -> a budget-blocked response, or None
    inf  = inference(args, ctx)                   -> InferenceOut
    rule_findings(args, inf)                      (appends to inf.reports)
    val  = validate(args, ctx, inf)               -> ValidationOut
    known = known_vulnerabilities(args, ctx, inf) -> KnownVulnOut
    passive_findings(args, inf)                   (appends to inf.reports)
    persist_and_chain(args, ctx, inf)             (appends the chain report)
    fnd  = plans(args, ctx, inf, val)             -> FindingsOut
    discovery(args, ctx, fnd)
    summ = summary(args, ctx, inf, known, fnd)    -> SummaryOut
    engagement_fold(args, ctx, fnd)
    response = respond(args, ctx, inf, val, fnd, summ) -> AnalysisResponse
    finish(args, ctx, inf, val, response)         (feed, response cache, run summary)

`inf.reports` is the one report list every later step appends to (and the shape prune
rewrites in place), as the single function's `reports` local was; everything else a step
produces is bound once, on its own output. `test_engagement_stage_contracts` checks the
step signatures, the driver wiring and the size of every function here.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from harness.models import (
    AgentReport,
    Finding,
    HttpExchange,
    StageOutcome,
    TestPlan,
    ValidationReport,
)


@dataclass(frozen=True)
class AnalyzeArgs:
    """The analyze() call as `_analyze_inner` received it."""
    exchange: HttpExchange
    force_agents: list[str] | None = None
    attempt_rediscovery: bool = False
    bypass_cache: bool = False
    from_discovery: bool = False
    run_context: Any = None
    engagement_id: str = ""
    owns_run: bool = False
    observation_attribution: dict | None = None
    retain_observation: bool = True


@dataclass(frozen=True)
class AnalyzeContext:
    """Who the analysis belongs to, its prior context and its cache keys."""
    run_start: float
    inference: Any
    engagement_partition: str
    captured_principal: str
    ledger_attribution: Any
    prior_context: str
    retains_observation: bool
    observation_attribution: dict | None
    # Filled by the context step; the admit step records the observation write in it.
    observation_context: dict
    context_digest: str
    response_cache_namespace: str
    hypothesis_namespace: str


@dataclass(frozen=True)
class HypothesisKey:
    """The run-independent hypothesis cache key, and its hit (None on a miss)."""
    enabled: bool
    prompt_versions: dict[str, str] = field(default_factory=dict)
    config_fingerprint: str = ""
    hit: Any = None


@dataclass(frozen=True)
class InferenceOut:
    """The model half of the analysis: which agents ran, and their reports."""
    dispatch: list[str]
    reason: str
    reports: list[AgentReport]
    stage_outcomes: list[StageOutcome]
    # The model agents' reports only, before any deterministic report is appended:
    # inference health is judged over these, so a rule-based hit cannot mask an outage.
    model_reports: list[AgentReport]


@dataclass(frozen=True)
class ValidationOut:
    validation_reports: list[ValidationReport]
    proof_records: list[dict]


@dataclass(frozen=True)
class KnownVulnOut:
    known_vuln_report: AgentReport | None


@dataclass(frozen=True)
class FindingsOut:
    all_findings: list[Finding]
    test_plans: list[TestPlan]
    top: Finding | None


@dataclass(frozen=True)
class SummaryOut:
    summary: str
    errors: list[str]
    model_failures: list[AgentReport]
    partial_inference: bool
    current_budget_reason: str
    tool_recommendations: list[dict]


if TYPE_CHECKING:
    class DetectHost:
        """What the step mixins read on the Orchestrator, for the type checker only.

        Orchestrator.__init__ sets the attributes; the methods come from the other mixins
        (resolved through the MRO at run time)."""
        config: dict
        settings: Any
        allowed_hosts: list[str]
        coordinator_model: str
        max_body_chars: int
        agent_manager: Any
        fast_path_selector: Any
        engagement_auto_escalate: bool
        analyze: Any
        get_run_derived_live_markers: Any
        _validate_findings: Any
        _auto_escalate: Any
        _choose_agents: Any
        _apply_hardening_reuse: Any
        _note_hardening_runs: Any
        _maybe_adaptive_respin: Any
        _resolve_known_vulnerabilities: Any
        _check_registry_ages: Any
        _attempt_rediscovery: Any
        _agent_prompt_versions: Any
else:
    DetectHost = object
