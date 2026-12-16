"""
Orchestrator - Main analysis coordinator.

This is the central module that coordinates all security testing activities.
It delegates to specialized modules for:
- Agent management (agent_manager.py)
- Agent coordination (coordinator.py)
- Analysis pipeline (analysis_pipeline.py)
- Caching (cache.py)
- Fast-path selection (fast_path.py)

The orchestrator is responsible for:
1. Receiving HTTP exchanges from the server
2. Determining which agents to dispatch (via coordinator or fast-path)
3. Running the analysis pipeline
4. Collecting and processing results
5. Returning comprehensive analysis responses

Architecture:
- Uses plugin system for dynamic agent discovery and loading
- Delegates agent management to AgentManager
- Uses Coordinator for intelligent agent dispatch decisions
- Uses AnalysisPipeline for streamlined analysis workflow

W-15 decomposition: the ~2,500-line Orchestrator class was split by concern into
mixins, each in its own module, so this file is now just the shared-state __init__
plus the assembly. Behavior is unchanged -- the methods moved verbatim and every
`self.` call still resolves across the mixins via the MRO:
- orchestrator_helpers.py -- shared constants and the free helper functions (leaf
  module); orchestrator_review.py holds the capture-review passes. The names other
  modules import from here are re-exported explicitly (`__all__` below).
- orchestrator_detect.py  (DetectMixin)  -- analyze(); its steps (agent selection,
  adaptive re-spin, known-vuln resolution/rediscovery) are in orchestrator_detect_steps.py.
- orchestrator_confirm.py (ConfirmMixin) -- coverage-proof binding, _validate_findings,
  active-probe and retry-agent entry points.
- orchestrator_chain.py   (ChainMixin)   -- the graph-driven engagement loop
  (plan/run_engagement, auto-escalation, the investigate_engagement driver); the
  investigate_engagement stages are the orchestrator_chain_*.py mixins (ARC-9).
- orchestrator_report.py  (ReportMixin)  -- allocation planning, cost estimation,
  and the model/agent/effort management surface.
"""
from __future__ import annotations

import uuid

from harness import config_model, config_schema, fast_path, store
from harness.agent_manager import AgentManager
from harness.analysis_pipeline import AnalysisPipeline
from harness.coordinator import Coordinator
from harness.effort import BudgetMode, EffortBudget
from harness.github_advisories import GitHubAdvisoryClient
from harness.kev_check import KevClient
from harness.ollama_client import OllamaClient, backend_options
from harness.orchestrator_chain import ChainMixin
from harness.orchestrator_confirm import ConfirmMixin
from harness.orchestrator_detect import DetectMixin
from harness.orchestrator_helpers import (
    _accepts_xml,
    _carries_jwt,
    _exchange_text,
    _has_file_shape,
    _has_injectable_param,
    _has_redirect_param,
    _has_url_param,
    _jwt_identity,
    _verify_component_observation,
    bounded_gather,
    confirmation_cache_key,
    coverage_confirmation_finding,
    log,
    second_order_identities,
    shape_precondition_findings,
    shape_precondition_legs,
)
from harness.orchestrator_report import ReportMixin
from harness.orchestrator_review import review_captured_exchanges
from harness.package_registry_checks import PackageRegistryClient
from harness.validators import ValidatorRegistry


# Names other modules and tests import from `harness.orchestrator` (it used to expose the whole
# orchestrator_helpers namespace through a star import). ARC-9: the surface is now this explicit list;
# add a name here only for an importer that cannot take it from its defining module.
__all__ = [
    "Orchestrator",
    "_accepts_xml",
    "_carries_jwt",
    "_exchange_text",
    "_has_file_shape",
    "_has_injectable_param",
    "_has_redirect_param",
    "_has_url_param",
    "_jwt_identity",
    "_verify_component_observation",
    "bounded_gather",
    "confirmation_cache_key",
    "coverage_confirmation_finding",
    "review_captured_exchanges",
    "second_order_identities",
    "shape_precondition_findings",
    "shape_precondition_legs",
]


class Orchestrator(DetectMixin, ConfirmMixin, ChainMixin, ReportMixin):
    """
    Main orchestrator for security testing.
    This class coordinates all aspects of analyzing HTTP exchanges,
    including agent dispatching, finding collection, validation, and
    result delivery.
    
    The orchestrator uses a modular architecture:
    - AgentManager: Manages agent lifecycle and discovery via plugin system
    - Coordinator: Makes intelligent decisions about which agents to dispatch
    - AnalysisPipeline: Handles the actual analysis workflow
    - FastPathSelector: Provides deterministic pre-LLM agent routing
    """
    
    @property
    def effort_budget(self):
        # The aggregate operator budget. A run reads its own view through
        # run_inference.bind(self, run_context), passed down analyze()'s chain.
        return self._aggregate_effort_budget

    @effort_budget.setter
    def effort_budget(self, value):
        self._aggregate_effort_budget = value

    @property
    def analysis_pipeline(self):
        return self._analysis_pipeline_template

    @analysis_pipeline.setter
    def analysis_pipeline(self, value):
        self._analysis_pipeline_template = value

    def __init__(self, config: "config_model.LoadedConfig | dict",
                 *, explicit_keys: set[str] | None = None):
        """
        Initialize the orchestrator.

        Args:
            config: Full application configuration
            explicit_keys: P0-5 provenance seam -- the set of dotted config
                paths the OPERATOR explicitly set (e.g. via the git-ignored
                config.local.yaml overlay; harness/server.py's load_config()
                sources it that way and passes it through here). Threaded
                straight into resolve_operating_profile so an enabling
                profile (workstation/deep-assessment) can't silently turn on
                a knob the operator explicitly disabled. None (the default,
                e.g. for test callers that construct `config` ad hoc) falls
                back to resolve_operating_profile's documented no-provenance
                heuristic -- see its docstring for the residual limitation.
        """
        # P1-4: resolve the named operating profile (config["operating_profile"],
        # default "none") FIRST, before anything below reads `config`. This isn't
        # just about the attributes this method sets on self below -- AgentManager,
        # ValidatorRegistry, Coordinator, and AnalysisPipeline further down all take
        # this SAME `config` dict and read their own knobs straight out of it, so
        # the profile has to be applied to the dict itself, not layered on after.
        # Unset/"none" (the shipped config.yaml default) returns `config` unchanged
        # -- byte-for-byte today's behavior. See config_schema.resolve_operating_profile
        # for the documented profile-vs-explicit-override composition rule (P0-5
        # tightened this: passive-only now forces active/mutating/discovery/
        # engagement/cloud knobs off unconditionally, and explicit_keys above lets
        # an enabling profile respect an explicit operator disable).
        #
        # G2 (item 10): a plain dict (a test, a tool) is merged over config.yaml's
        # shipped values and parsed strictly (config_model.build_config); the
        # server passes its LoadedConfig, used as is. `self.settings` is the typed
        # model every reader uses; `self.config` the same values as a dict.
        loaded = config_model.build_config(config, explicit_keys=explicit_keys)
        config = config_schema.resolve_operating_profile(
            loaded.data, loaded.data.get("operating_profile"), explicit_keys=explicit_keys)
        self.config = config
        self.settings: config_model.Settings = (
            loaded.typed if config is loaded.data else config_model.parse_config(config))

        # WL-11 (audit E19): privacy.external_lookups gates every outbound call
        # the "passive" analysis makes to third-party services about components
        # seen in captured traffic (GitHub advisories, npm/PyPI, Aikido, CISA
        # KEV). Default true = today's behaviour unchanged. Parsed strictly and
        # EARLY so a non-boolean (e.g. the string "false") raises at startup
        # instead of being read as truthy and silently leaving lookups on.
        self.external_lookups_enabled = config_schema.parse_privacy_flags(
            config.get("privacy"))["external_lookups"]
        if not self.external_lookups_enabled:
            log.info("privacy.external_lookups is false: no calls to api.github.com, "
                     "registry.npmjs.org, pypi.org, malware-list.aikido.dev or www.cisa.gov")

        # Initialize Ollama client
        self.ollama = OllamaClient(
            base_url=config["ollama"]["base_url"],
            timeout_seconds=config["ollama"].get("timeout_seconds", 120),
            num_ctx=config["ollama"].get("num_ctx"),  # opt-in; None => unchanged
            seed=config["ollama"].get("seed"),  # run-level reproducibility seed; None => omit
            transient_retries=config["ollama"].get("transient_retries", 2),  # bounded; 0 => off
            think=config["ollama"].get("think"),  # AR-10 P2 opt-in; unset => think off
            # ollama.api / max_output_tokens / reasoning_effort; unset => Ollama, unchanged
            **backend_options(config["ollama"]),
        )
        
        # Configuration
        self.coordinator_model = config["coordinator"]["model"]
        self.coordinator_temp = config["coordinator"].get("temperature", 0.1)
        self.max_body_chars = config["server"].get("max_body_chars", 6000)
        self.allowed_hosts = config["server"].get("allowed_hosts", [])

        # W-13: concurrency caps read from ONE config block instead of magic
        # numbers scattered through the dispatch code. max_concurrent_validations
        # bounds the per-exchange validator fan-out (was a getattr-default of 6,
        # ignoring config); early_termination_batch_size is the first-agent batch
        # size the early-termination check runs against (was a hardcoded 3).
        _conc = config.get("concurrency", {}) or {}
        self.max_concurrent_validations = max(1, int(_conc.get("max_concurrent_validations", 6)))
        self.early_termination_batch_size = max(1, int(_conc.get("early_termination_batch_size", 3)))

        # ER-4: reproduction-replay determinism gate. DEFAULT OFF -- when a
        # scoped active leg (ssrf/ssti/command_injection) confirms, replaying
        # its confirming request once and requiring both runs to agree guards
        # against a flaky one-shot confirmation inflating precision. Off ships
        # byte-for-byte unchanged (see orchestrator_confirm._maybe_replay).
        self.confirm_replay = bool((config.get("validators") or {}).get("confirm_replay", False))

        # Initialize GitHub Advisories client
        gha_cfg = config.get("github_advisories", {})
        self.gha_enabled = gha_cfg.get("enabled", True)
        self.gha_max_lookups = gha_cfg.get("max_lookups_per_exchange", 6)
        # Offline advisory snapshot (Phase 3.3): a file-backed fallback so a
        # token-less / air-gapped run still gets known-vuln matches instead of
        # only "error: rate_limited". snapshot_path loads it; offline makes it the
        # sole source. Absent/unreadable snapshot degrades to the live lookup.
        _snapshot = None
        _snap_path = gha_cfg.get("snapshot_path")
        if _snap_path:
            try:
                from harness.advisory_snapshot import AdvisorySnapshot
                _snapshot = AdvisorySnapshot.from_file(_snap_path)
                log.info("Loaded offline advisory snapshot from %s (%d advisories)",
                         _snap_path, len(_snapshot))
            except Exception as e:  # boundary: logged
                log.warning("Could not load advisory snapshot %s: %s", _snap_path, e)
        self.gha_client = GitHubAdvisoryClient(
            token=gha_cfg.get("token"), snapshot=_snapshot,
            offline=bool(gha_cfg.get("offline", False)),
            external_lookups=self.external_lookups_enabled)
        if not self.external_lookups_enabled:
            # WL-11: with lookups off only a local snapshot can answer (it makes
            # no network call). Without one the stage is OFF, so
            # _resolve_known_vulnerabilities returns None -- no report at all,
            # never an empty "checked, nothing found" one.
            self.gha_enabled = bool(self.gha_enabled) and bool(_snapshot)

        # Initialize registry checks
        registry_cfg = config.get("package_registry_checks", {})
        self.registry_checks_enabled = registry_cfg.get("enabled", True)
        self.registry_client = PackageRegistryClient(
            minimum_age_days=registry_cfg.get("minimum_age_days", 2.0),
            external_lookups=self.external_lookups_enabled,
        )
        if not self.external_lookups_enabled:
            # WL-11: no local alternative exists for registry age, so the stage
            # is OFF (_check_registry_ages returns None: no claim).
            self.registry_checks_enabled = False

        # Session-scoped de-dup: a real, GHSA-verified advisory match for a
        # given host must not be reported again on every subsequent exchange
        # just because the same version banner appears in every response.
        # Found live via fp_benchmark.py: the SAME handful of Werkzeug/Flask
        # CVEs were reported 20-60 times for one target across its exchanges.
        # Keyed by (host, advisory id) so a genuinely different host, or a
        # different disclosed advisory for the same host, still reports.
        self._reported_advisories: set[tuple[str, str]] = set()
        self._reported_banner_components: set[tuple[str, str]] = set()

        # Initialize KEV client
        kev_cfg = config.get("kev_check", {})
        self.kev_enabled = kev_cfg.get("enabled", True)
        self.kev_client = KevClient(
            local_file=kev_cfg.get("local_file"),
            cache_ttl_hours=kev_cfg.get("cache_ttl_hours", 24.0),
            external_lookups=self.external_lookups_enabled,
        )
        if not self.external_lookups_enabled and not kev_cfg.get("local_file"):
            # WL-11: the CISA feed would have to be downloaded, so the KEV
            # escalation is OFF. A configured local_file is read locally and
            # stays on (no egress).
            self.kev_enabled = False

        # Configure the global outbound-request throttle (global_throttle.py)
        # from config. Default 0 = unlimited, so this is a no-op unless the
        # tester set a ceiling (via config or the Burp setting). Governs the
        # aggregate request rate every active path sends at the target.
        from harness import global_throttle
        _throttle_cfg = config.get("throttle", {}) or {}
        global_throttle.configure(_throttle_cfg.get("max_requests_per_second", 0))

        # Initialize validator registry
        self.validator_registry = ValidatorRegistry(config)

        # Initialize effort budget
        effort_cfg = config.get("effort_budget", {})
        mode_str = str(effort_cfg.get("mode", "soft")).lower()
        try:
            budget_mode = BudgetMode(mode_str)
        except ValueError:
            log.warning("Unknown effort_budget.mode %r; defaulting to soft.", mode_str)
            budget_mode = BudgetMode.SOFT
        self.effort_budget = EffortBudget(mode=budget_mode, total_tokens=effort_cfg.get("total_tokens"))
        self._inference_owner_id = uuid.uuid4().hex
        
        # Initialize agent manager (uses plugin system for discovery)
        self.agent_manager = AgentManager(config, self.ollama)
        
        # Initialize the coordinator's LLM provider (P1.1). Every
        # specialist agent above stays on local Ollama (agent_manager was
        # already built with self.ollama); build_provider lets ONLY the
        # coordinator role optionally point at a stronger
        # remote model via their own config block's "provider" key. No
        # "provider" key (the default, unchanged behavior for every existing
        # deployment) wraps self.ollama unchanged -- a remote provider is
        # constructed only on an explicit opt-in AND its API key being set
        # (see llm_provider.build_provider; missing either raises loudly,
        # never a silent fallback to Ollama).
        from harness import llm_provider
        coordinator_provider = llm_provider.build_provider(
            config["coordinator"], ollama_client=self.ollama)

        # Initialize coordinator
        self.coordinator = Coordinator(coordinator_provider, config["coordinator"])

        # Initialize analysis pipeline
        self.analysis_pipeline = AnalysisPipeline(
            self.agent_manager,
            self.effort_budget,
            store,
            config,
            ollama_client=self.ollama,
        )
        
        # Initialize fast-path selector
        self.fast_path_selector = fast_path.FastPathSelector(
            set(self.agent_manager.get_enabled_agents())
        )

        # P1-6: one policy object for every active/engagement toggle below
        # (adaptive_respin.*, iterative_agent.*, engagement.*) -- see
        # engagement_policy.py for the field-by-field default/coercion this
        # replaces (each was read inline here before). Built from the SAME
        # already-resolved `config` (post resolve_operating_profile above);
        # `self.<attr>` references are kept as thin aliases onto the policy
        # so every existing internal read (orchestrator_chain.py,
        # orchestrator_confirm.py, orchestrator_detect.py, server.py) keeps
        # working unchanged.
        from harness.engagement_policy import EngagementPolicy
        self.engagement_policy = EngagementPolicy.from_config(config)

        # Adaptive re-spin loop (SESSION_HANDOVER.md §7). DEFAULT OFF, and
        # additionally a no-op unless coordinator.cloud_primary is also on --
        # the loop is driven by the cloud coordinator. When enabled, after a
        # first agent pass returns nothing actionable, the coordinator is
        # asked (on the anonymized projection) whether a DIFFERENT specialist
        # is worth a second look, bounded by max_rounds AND the effort budget.
        self.adaptive_respin_enabled = self.engagement_policy.adaptive_respin_enabled
        self.adaptive_respin_max_rounds = self.engagement_policy.adaptive_respin_max_rounds
        # A finding is "actionable" (so no re-spin is needed) at or above this
        # confidence -- deliberately low: the loop exists for exchanges the
        # first pass returned essentially nothing on, not to second-guess a
        # weak-but-present hit.
        self.adaptive_respin_min_confidence = self.engagement_policy.adaptive_respin_min_confidence

        # Iterative (active) agent -- F4 + F2. DEFAULT OFF. A send->observe->
        # adapt loop that drives the target, then hands its result to F2's
        # pause->validate->remember integration (pivot_memory). Gated here
        # (enabled flag) AND, for any mutating step, by the safety gate.
        self.iterative_agent_enabled = self.engagement_policy.iterative_agent_enabled
        self.iterative_agent_max_steps = self.engagement_policy.iterative_agent_max_steps

        # Per-vulnerability resource governance -- F5. The default policy for
        # how much one vulnerability may consume (retries/agents/tokens); a
        # /retry-agents request can tighten or loosen it per call.
        from harness import resource_governor
        self.retry_budget_policy = resource_governor.VulnBudgetPolicy.from_dict(
            config.get("retry_budget", {}))

        # Engagement closed-loop auto-escalation (engagement.py, slice 2). When a
        # finding yields a replayable credential, re-crawl the origin as that new
        # identity in-process and fold the new surface back into the worklist.
        # DEFAULT OFF: it sends active traffic (a role crawl) as a side effect of
        # analysis. Scope-gated to allowed_hosts and throttled regardless.
        self.engagement_auto_escalate = self.engagement_policy.engagement_auto_escalate
        # Whether the engagement driver may EXECUTE (fetch + analyze) the planned
        # targets, vs. only ever returning the plan. DEFAULT OFF: even when a
        # /run request asks to execute, this must also be true -- so the driver
        # never dispatches active testing automatically without a deliberate opt-in.
        self.engagement_driver_execute = self.engagement_policy.engagement_driver_execute
        # Auto-escalation blast-radius guard: a hard ceiling on how many
        # credential-triggered re-crawls fire per host in this process lifetime,
        # on top of the per-identity dedup + credential verification below.
        self.engagement_max_escalations = self.engagement_policy.engagement_max_escalations
        self._escalation_counts: dict[str, int] = {}
        # Stateful agent-role feature crawling (feature_workflow.py). When on,
        # investigate_engagement drives each distinct role through the app's real
        # workflows (GET a page -> submit its forms -> follow) and folds the
        # captured, credential-bearing exchanges into content review + the surface
        # -- reaching what route-guessing can't. DEFAULT OFF: it sends active
        # traffic, and its form submits are additionally gated by
        # allow_mutating_replay inside the client. Scope-gated + throttled.
        self.engagement_feature_crawl = self.engagement_policy.engagement_feature_crawl
        # Coverage matrix as a DRIVER (I1): actively fire every applicable
        # deterministic leg per (identity x endpoint x check) cell, regardless of
        # whether an agent labelled it -- so the matrix proves "every applicable
        # check was attempted", not merely inferred, and detection no longer hinges
        # on LLM label variance. DEFAULT OFF (sends the extra leg traffic); bounded
        # by coverage_leg_budget. Legs are still gated by active_enabled + scope.
        self.engagement_coverage_drive = self.engagement_policy.engagement_coverage_drive
        self.coverage_leg_budget = self.engagement_policy.coverage_leg_budget
        # T05/R26: drive coverage at CONCRETE-INPUT granularity -- fan each parameter
        # leg over the endpoint template's real inputs (query/body/object-id) so a
        # confirmation binds to the exact parameter case, and un-run inputs stay
        # visibly pending instead of a coarse endpoint-wide verdict. DEFAULT OFF
        # (finer fan-out = more leg traffic); bounded per cell by coverage_case_budget.
        self.engagement_coverage_case_drive = self.engagement_policy.engagement_coverage_case_drive
        self.coverage_case_budget = self.engagement_policy.coverage_case_budget
        # How many parameters of one cell the case drive dispatches one by one.
        self.coverage_parameter_field_cap = self.engagement_policy.coverage_parameter_field_cap
        # Capture review runs before chaining and coverage driving; these bound it
        # by count and by wall-clock seconds (0 = unbounded) so the later stages
        # are reached. Unreviewed captures are reported as truncation.
        self.capture_review_limit = self.engagement_policy.capture_review_limit
        self.capture_review_seconds = self.engagement_policy.capture_review_seconds
        # Stage reservations: requests withheld for the coverage drive, a time
        # bound on the investigation stages and one on the coverage drive.
        self.coverage_request_reserve = self.engagement_policy.coverage_request_reserve
        self.investigation_seconds = self.engagement_policy.investigation_seconds
        self.coverage_drive_seconds = self.engagement_policy.coverage_drive_seconds
        self.coverage_endpoint_check_share = self.engagement_policy.coverage_endpoint_check_share
        self.coverage_identity_substitution = self.engagement_policy.coverage_identity_substitution
        # P2-1: business-context planning agent (BusinessContextAgent). DEFAULT
        # OFF. When on, investigate_engagement runs ONE application-context pass
        # that builds an Application Semantic Model (roles/objects/workflows/
        # value-flows/sinks + ranked chaining HYPOTHESES) and uses it to RE-RANK
        # the worklist by business impact and PROPOSE (never confirm) chains. It
        # is NOT in engagement_policy because it is not an active-traffic toggle:
        # the pass sends NO requests itself, and every resulting send stays gated
        # by validators.active_enabled / allow_mutating_replay / scope / budget,
        # exactly as without it. Raw off-host egress additionally needs
        # coordinator.cloud_reasoning (read by the agent), same as the other
        # cloud flags. New top-level config block; default-off is guarded by
        # SafeDefaultGuardTests and forced off under the passive-only profile.
        self.business_context_enabled = bool(
            (config.get("business_context", {}) or {}).get("enabled", False))

        log.info(f"Orchestrator initialized with {len(self.agent_manager.get_enabled_agents())} agents")

    def _configure_ownership(self, url, *, engagement_owners=None, run_context=None, install=True):
        from urllib.parse import urlsplit
        from harness import identity_headers
        from harness.ownership_declarations import load_ownership
        from harness.protected_routes import _target_of
        origin = (urlsplit(url).scheme.lower(), _target_of(url))
        cached = getattr(run_context, "_declared_ownership", {}) if run_context else {}
        self_observed = getattr(run_context, "self_ownership", None) if run_context else None
        if engagement_owners is None and origin in cached:
            ledger = cached[origin]
        else:
            authz = self.config.get("authz", {}) or {}
            configured = isinstance(authz, dict) and "owners" in authz
            if not configured and not engagement_owners and self_observed is None \
                    and not getattr(self, "_managed_ownership", False):
                return self.validator_registry.ownership  # preserve explicitly injected ledgers
            identities = identity_headers.identities_for_host(
                urlsplit(url).hostname or "", lease=identity_headers.lease_of(run_context))
            if run_context is not None:
                identities += [{"name": session.principal_id} for session in run_context.sessions.identities()]
            ledger = load_ownership(self.config, url, identities, engagement_owners=engagement_owners)
            if run_context is not None:
                cached[origin] = ledger
                run_context._declared_ownership = cached
        if self_observed is not None and getattr(ledger, "self_observed", self_observed) is None:
            # Below every declaration: consulted only for an object nothing declares.
            ledger.self_observed = self_observed
        if install and self.validator_registry.ownership is not ledger:
            self.validator_registry.set_ownership(ledger)
        if install:
            self._managed_ownership = True
        return ledger

    async def _validate_findings(self, exchange, reports, *, run_context=None, only_validators=None,
                                 attribution=None):
        from copy import copy
        authz = (getattr(self, "config", {}) or {}).get("authz", {}) or {}
        declared = isinstance(authz, dict) and "owners" in authz
        if not declared and not getattr(run_context, "_declared_ownership", None) \
                and getattr(run_context, "self_ownership", None) is None:
            # Keep the original registry protocol for callers without declarations,
            # including evidence-only registries that do not expose a validators map.
            return await ConfirmMixin._validate_findings(self, exchange, reports, run_context=run_context,
                                                         only_validators=only_validators,
                                                         attribution=attribution)
        # The shared orchestrator must not change another concurrent run's
        # cross-identity validator while that validator awaits a response.
        local = copy(self)
        registries = getattr(run_context, "_ownership_registries", {}) if run_context else {}
        from harness.protected_routes import _target_of
        registry_key = (id(self), exchange.url.split(":", 1)[0].lower(), _target_of(exchange.url))
        registry = registries.get(registry_key)
        if registry is None:
            registry = copy(self.validator_registry)
            registry.validators = dict(registry.validators)
            for name in ("cross_identity", "idor_read"):
                if name in registry.validators:
                    registry.validators[name] = copy(registry.validators[name])
            registry._auto_xid = None
            if run_context is not None:
                registries[registry_key] = registry
                run_context._ownership_registries = registries
        local.validator_registry = registry
        local._configure_ownership(exchange.url, run_context=run_context)
        return await ConfirmMixin._validate_findings(local, exchange, reports, run_context=run_context,
                                                     only_validators=only_validators,
                                                     attribution=attribution)
