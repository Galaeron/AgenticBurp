"""orchestrator_detect.py -- DetectMixin mixin for Orchestrator.

Detection half of the captured-exchange pipeline: analyze() owns the standalone run's
context, and _analyze_inner is a short driver over typed steps (inputs and outputs in
orchestrator_detect_stages.py). The steps live in orchestrator_detect_inference.py (context,
caches, admission, the model agents), here (the rule-based legs that must precede
validation, and the test plans) and orchestrator_detect_findings.py (validation through the response); their
building blocks (agent selection, the adaptive re-spin, known-vulnerability resolution /
rediscovery, identity seeding) are in orchestrator_detect_steps.py.

`self` state is initialised in Orchestrator.__init__ and resolved across mixins via the MRO.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

import asyncio

from harness import credential_endpoint_detector, planner, store
from harness.models import AgentReport, AnalysisResponse, Finding, HttpExchange
from harness.orchestrator_detect_findings import DetectFindingsMixin
from harness.orchestrator_detect_inference import DetectInferenceMixin
from harness.orchestrator_detect_stages import AnalyzeArgs, AnalyzeContext, FindingsOut, InferenceOut, ValidationOut
from harness.orchestrator_detect_steps import DetectStepsMixin
from harness.orchestrator_helpers import (
    _REFLECTION_AGENT,
    _SHAPE_LEG_AGENT,
    log,
    per_run_gate_config,
    reflected_parameter_findings,
    java_object_finding,
    shape_precondition_findings,
)

if TYPE_CHECKING:  # names used only in annotations
    from harness.models import Finding


class DetectMixin(DetectFindingsMixin, DetectInferenceMixin, DetectStepsMixin):
    async def analyze(
        self,
        exchange: HttpExchange,
        force_agents: list[str] | None = None,
        attempt_rediscovery: bool = False,
        bypass_cache: bool = False,
        _from_discovery: bool = False,
        run_context=None,
        engagement_id: str = "",
        observation_attribution: dict | None = None,
        retain_observation: bool = True,
    ) -> AnalysisResponse:
        """Public entry point; owns the run-context lifecycle of a STANDALONE analyze.

        With no context passed in, it creates ONE context with an explicit request ceiling
        and closes it on every exit (success, a cache-hit or budget-blocked early return,
        an error) in the finally below. A context BORROWED from an engagement is created
        and closed by that engagement, never here."""
        owns_run = run_context is None
        if owns_run:
            # A standalone analysis is a run of its own: a cloud-suffixed
            # model in any slot, without ollama.allow_cloud_models, refuses it
            # before any model call. A borrowed context was checked by its run.
            from harness import model_egress
            model_egress.refuse_cloud_models(
                self.config, model_egress.agent_models_of(getattr(self, "agent_manager", None)))
        # Only a supplied capture is retained as an observation, i.e. a call
        # that owns its run. Engagement, discovery and harness-fetched work passes
        # the run it belongs to.
        retain_observation = retain_observation and owns_run
        if owns_run:
            from harness.run_context import RunContext
            # The per-run gate carries the operator's active/mutating POLICY (not
            # just a fresh budget), so a mutating send the validators are allowed
            # to make is not blocked by a default-safe gate (see per_run_gate_config).
            # max_requests is an EXPLICIT per-run ceiling so a standalone active
            # analysis cannot issue unbounded target traffic; generous by default,
            # overridable via config analyze.max_requests.
            _acfg = self.settings.analyze
            _ceiling = _acfg.max_requests if _acfg is not None else None
            _ceiling = 1000 if _ceiling is None else _ceiling
            if isinstance(_ceiling, bool) or not isinstance(_ceiling, int) or _ceiling < 0:
                raise ValueError("analyze.max_requests must be a nonnegative integer")
            # Last before the run exists: an unusable traffic marker, or a send path
            # that drops it, refuses it.
            from harness import traffic_marker_check
            traffic_marker_check.check_run_start(self.config)
            run_context = RunContext.create(
                allowed_hosts=self.allowed_hosts, config=self.config,
                gate_config=per_run_gate_config(self.config, getattr(self, "validator_registry", None)),
                max_requests=int(_ceiling))
        try:
            if owns_run:
                # The model plane (shared Ollama breaker, fail-open stats) stays
                # shared: a standalone analysis does not enter its run.
                self._seed_identities_from_store(run_context, exchange)
                await self._bind_captured_session(run_context, exchange)
            if getattr(run_context, "self_ownership", None) is not None:
                await self._observe_self_ownership(run_context, exchange)
            return await self._analyze_inner(
                exchange, force_agents=force_agents,
                attempt_rediscovery=attempt_rediscovery, bypass_cache=bypass_cache,
                _from_discovery=_from_discovery, run_context=run_context,
                engagement_id=engagement_id, _owns_run=owns_run,
                observation_attribution=observation_attribution,
                retain_observation=retain_observation)
        except asyncio.CancelledError as e:
            # Anything of this run still on a thread sees the cancel and sends no more.
            if owns_run:
                from harness.run_context import CANCEL_UNSPECIFIED
                run_context.cancel.cancel(reason=str(e.args[0]) if e.args else CANCEL_UNSPECIFIED)
            raise
        finally:
            # Close ONLY a context this call created; a borrowed engagement context
            # outlives this call and is closed by its owner.
            if owns_run:
                await run_context.aclose()

    async def _analyze_inner(
        self,
        exchange: HttpExchange,
        force_agents: list[str] | None = None,
        attempt_rediscovery: bool = False,
        bypass_cache: bool = False,
        _from_discovery: bool = False,
        run_context=None,
        engagement_id: str = "",
        _owns_run: bool = False,
        observation_attribution: dict | None = None,
        retain_observation: bool = True,
    ) -> AnalysisResponse:
        """Analyze an HTTP exchange: the driver over the typed analyze() steps.

        _from_discovery is internal: True when this call is one of scope discovery's own
        re-analysis calls, so its results never trigger another discovery pass.
        _owns_run says whether this call created the run (analyze() owns the context's
        lifecycle); only the owning call emits the run summary."""
        args = AnalyzeArgs(
            exchange=exchange, force_agents=force_agents,
            attempt_rediscovery=attempt_rediscovery, bypass_cache=bypass_cache,
            from_discovery=_from_discovery, run_context=run_context,
            engagement_id=engagement_id, owns_run=_owns_run,
            observation_attribution=observation_attribution,
            retain_observation=retain_observation)
        # A top-level capture is its own invocation unless its caller groups it into an
        # engagement run; the context comes before the cache lookup because cached
        # responses hold case/proof references that may not cross run namespaces.
        ctx = await self._detect_step_context(args)
        cached = self._detect_step_cache_lookup(args, ctx)
        if cached is not None:
            return cached
        blocked = await self._detect_step_admit(args, ctx)
        if blocked is not None:
            return blocked
        inf = await self._detect_step_inference(args, ctx)
        self._detect_step_rule_findings(args, inf)
        val = await self._detect_step_validate(args, ctx, inf)
        known = await self._detect_step_known_vulnerabilities(args, ctx, inf)
        self._detect_step_passive_findings(args, inf)
        await self._detect_step_persist_and_chain(args, ctx, inf)
        fnd = await self._detect_step_plans(args, ctx, inf, val)
        await self._detect_step_discovery(args, ctx, fnd)
        summ = self._detect_step_summary(args, ctx, inf, known, fnd)
        await self._detect_step_engagement_fold(args, ctx, fnd)
        response = self._detect_step_respond(args, ctx, inf, val, fnd, summ)
        self._detect_step_finish(args, ctx, inf, val, fnd, response)
        return response

    def _detect_step_rule_findings(self, args: AnalyzeArgs, inf: InferenceOut) -> None:
        """Rule-based legs on the captured exchange, appended before validation.

        They must precede _validate_findings: appended after it, the active validators
        never see them (a persisted finding that never triggered the test it exists for)."""
        exchange, reports = args.exchange, inf.reports
        # Login shape: an ordinary login submission with no injection syntax gets no sqli
        # finding from the agent (its prompt reacts to observed injection markers), so a
        # rule-based report guarantees the active sqlmap leg sees it.
        credential_finding = credential_endpoint_detector.detect_credential_submission(exchange)
        if credential_finding is not None:
            reports.append(AgentReport(
                agent="credential_endpoint_detector",
                model="rule-based",
                findings=[credential_finding],
            ))
        # Shape-driven confirmation legs, the captured-exchange analogue of the
        # engagement's precondition legs: an XML-accepting body or a URL-shaped param
        # warrants trying XXE/SSRF whether or not an agent flagged that class. They need a
        # real captured body/param, and are kept only if confirmed (_prune_shape_legs).
        shape_findings = shape_precondition_findings(exchange) + java_object_finding(
            exchange, getattr(getattr(self, "validator_registry", None), "validators", {}).get("deserialization_oob"))
        if any(r.findings for r in reports):
            # Any finding on this exchange already reaches the exposure oracle by response
            # evidence (api_security applies()); the sweep leg is for a capture nothing
            # else flagged, so it would only repeat the replays.
            shape_findings = [f for f in shape_findings
                              if f.vulnerability_class != "excessive data exposure"]
        # A reflected query parameter is an observed fact, kept as its own (unconfirmed)
        # hypothesis and planned; its parameter-scoped XSS check replaces the generic
        # shape XSS leg on the same request.
        reflected = reflected_parameter_findings(exchange)
        if reflected:
            shape_findings = [f for f in shape_findings if f.vulnerability_class != "xss"]
            reports.append(AgentReport(
                agent=_REFLECTION_AGENT, model="deterministic", findings=reflected))
        if shape_findings:
            reports.append(AgentReport(
                agent=_SHAPE_LEG_AGENT, model="rule-based", findings=shape_findings,
            ))

    async def _detect_step_plans(self, args: AnalyzeArgs, ctx: AnalyzeContext, inf: InferenceOut,
                                 val: ValidationOut) -> FindingsOut:
        """Remember confirmed shapes, then plan and bind the follow-up tests."""
        exchange, reports = args.exchange, inf.reports
        all_findings: list[Finding] = [f for r in reports for f in r.findings]
        # Remember a CONFIRMED finding's structural shape (never its host, values or
        # evidence) for cross-host recognition. Default off, the routing read's flag.
        pm_cfg = self.settings.pattern_memory
        if pm_cfg.enabled:
            from harness import pattern_memory
            pm_path = pm_cfg.path or pattern_memory.DEFAULT_PATH
            for f in all_findings:
                if f.confirmed:
                    sig = pattern_memory.signature_for_finding(f.model_dump(), exchange)
                    pattern_memory.record_pattern(f.vulnerability_class, sig, path=pm_path)
        test_plans = planner.plans_for_findings(exchange, all_findings)
        # A plan another capture of this request (differing only in a cache-buster
        # parameter) already stored is that capture's: not dispatched or bound from here.
        own_plans = await asyncio.to_thread(store.persist_test_plans, exchange, test_plans)
        # Bind each plan to the validator run that already covered it here, or record why
        # none could; nothing is re-sent (validated=True).
        if own_plans:
            from harness import plan_dispatch
            try:
                await plan_dispatch.dispatch_plans(
                    self, exchange, own_plans, reports, val.validation_reports,
                    run_context=args.run_context, validated=True)
            except Exception as e:  # boundary: plan bookkeeping must never break analysis
                log.warning("plan dispatch failed for %s: %s", exchange.url.split("?", 1)[0], e)
        top = max(all_findings, key=lambda f: f.confidence, default=None)
        return FindingsOut(all_findings=all_findings, test_plans=test_plans, top=top)
