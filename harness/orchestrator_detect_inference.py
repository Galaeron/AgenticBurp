"""orchestrator_detect_inference.py -- the first analyze() steps, up to the model agents.

Context (partition, principal, prior context and cache keys), the response cache, the
scope / observation / budget admission, and inference: routing, the hypothesis cache, the
early-terminating dispatch and the adaptive re-spin. Each step takes the typed outputs of
orchestrator_detect_stages.py and returns its own; `DetectMixin._analyze_inner` wires them.
`self` state is initialised in Orchestrator.__init__ and resolved across mixins via the MRO.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import time as _time
from urllib.parse import urlparse

from harness import cache, review_outcome, run_inference, scope_discovery, store
from harness.models import AgentReport, AnalysisResponse, AnalysisReview, StageOutcome
from harness.orchestrator_detect_stages import (
    AnalyzeArgs,
    AnalyzeContext,
    DetectHost,
    HypothesisKey,
    InferenceOut,
)
from harness.orchestrator_helpers import log

# The reason prefix of an agent skipped for a known negative on the host.
KNOWN_NEGATIVE_REASON = "known controlled negative"

# Response fields a cache hit never replays: they belong to this call.
_CALL_FIELDS = {"effort_spent_tokens", "effort_usage_complete", "effort_budget_remaining",
                "effort_budget_warning", "summary", "engagement_id", "captured_principal_id",
                "observation_context"}


class DetectInferenceMixin(DetectHost):
    def _agent_prompt_versions(self) -> dict[str, str]:
        return {agent.name: json.dumps([agent._prompt_version(), agent._guide_version()])
                for agent in self.agent_manager.agents.values()}

    async def _detect_step_context(self, args: AnalyzeArgs) -> AnalyzeContext:
        # Elapsed wall-clock for the run summary, taken before the cache lookup so it spans
        # the whole call (a cache hit returns early and never emits a summary).
        run_start = _time.monotonic()
        exchange, run_context = args.exchange, args.run_context
        inference = run_inference.bind(self, run_context)
        # Findings, evidence and ledger events are partitioned by engagement. A standalone
        # analyze (no engagement_id) persists host-only (empty partition): every operator
        # surface (/report, the findings API, the Burp panel) reads back through
        # store.all_host_findings(url) with no engagement, so a partition derived from the
        # ephemeral run_id would file findings no operator read can see
        # (test_finding_is_persisted_with_api_shape). An explicit engagement_id partitions.
        engagement_partition = store._engagement_partition(args.engagement_id or "")
        captured_principal = await asyncio.to_thread(store.captured_principal_id, exchange)
        # This call's ledger owner, passed down by argument: concurrent analyze() calls
        # share the RunContext, so it cannot live on the run.
        from harness.evidence_ledger import LedgerAttribution
        ledger_attribution = LedgerAttribution(engagement_partition, captured_principal)
        prior_context = await asyncio.to_thread(store.prior_findings_summary,
            exchange.url, exclude_url=exchange.url, engagement_id=engagement_partition,
            captured_principal=captured_principal)
        # A standalone analysis of a supplied capture is retained as an observation (in the
        # admit step, once the host is in scope) and is given the earlier observations of
        # the same endpoint. Engagement- and discovery-driven analyses, and callers
        # analysing traffic the harness fetched itself (retain_observation=False), neither
        # retain nor read them. The rendered selection joins the prior context BEFORE its
        # digest, so the response and hypothesis caches change with every correction,
        # deletion or evidence expiry; an endpoint with no history leaves the prompt as is.
        retains = args.owns_run and not args.from_discovery and args.retain_observation
        attribution = args.observation_attribution
        observation_context: dict = {}
        if retains:
            attribution = store.clean_observation_attribution(attribution)
            prior_context, observation_context = await self._observation_selection(
                args, engagement_partition, captured_principal, attribution, prior_context)
        context_digest = hashlib.sha256(prior_context.encode()).hexdigest()
        from harness import config_schema
        analysis_config_identity = config_schema.config_fingerprint(self.config)
        return AnalyzeContext(
            run_start=run_start, inference=inference,
            engagement_partition=engagement_partition, captured_principal=captured_principal,
            ledger_attribution=ledger_attribution, prior_context=prior_context,
            retains_observation=retains, observation_attribution=attribution,
            observation_context=observation_context, context_digest=context_digest,
            response_cache_namespace=json.dumps([run_context.cache_namespace, engagement_partition,
                                                 context_digest, analysis_config_identity]),
            hypothesis_namespace=json.dumps([engagement_partition, context_digest]))

    async def _observation_selection(self, args: AnalyzeArgs, engagement_partition: str,
                                     captured_principal: str, attribution: dict | None,
                                     prior_context: str) -> tuple[str, dict]:
        """The earlier observations of this endpoint: (prior context with them, their record)."""
        exchange = args.exchange
        try:
            selection = await asyncio.to_thread(
                store.select_observations, exchange.url, engagement_id=engagement_partition,
                captured_principal=captured_principal, attribution=attribution,
                exclude_exchange_id=store.exchange_identity(exchange)[0])
        except Exception as exc:  # boundary: error outcome recorded
            log.warning("observation retrieval failed (%s); earlier observations unavailable",
                        type(exc).__name__)
            selection = {"status": "unavailable", "selected": [], "unavailable": [],
                         "excluded_counts": {}, "order_basis": "none", "digest": ""}
        observation_block = store.observation_context_block(selection)
        if observation_block:
            prior_context = "\n\n".join(
                part for part in (prior_context, observation_block) if part)
        return prior_context, {
            "status": selection["status"],
            "write": {"status": "not_attempted"},
            "selected": [{"observation_id": o["observation_id"], "reason": o["reason"],
                          "order_basis": o["order_basis"], "evidence_status": o["evidence_status"]}
                         for o in selection["selected"]],
            "unavailable": selection["unavailable"],
            "excluded_counts": selection["excluded_counts"],
            "order_basis": selection["order_basis"],
            "digest": selection["digest"],
        }

    def _detect_step_cache_lookup(self, args: AnalyzeArgs,
                                  ctx: AnalyzeContext) -> AnalysisResponse | None:
        """A clean cached response for this exchange (not bypassed, not forced), or None."""
        exchange = args.exchange
        if args.bypass_cache or args.force_agents:
            return None
        cached_result = cache.get_cache().get(
            exchange, self.coordinator_model, self._agent_prompt_versions(),
            namespace=ctx.response_cache_namespace)
        if cached_result is None or cached_result.degraded or any(
                report.raw_error for report in cached_result.agent_reports) or any(
                outcome.status == "failed" for outcome in cached_result.stage_outcomes):
            return None
        log.info("Cache hit for exchange %s",
                 cache.ExchangeCache.compute_exchange_hash(exchange)[:16])
        inference = ctx.inference
        return AnalysisResponse(
            **cached_result.model_dump(exclude=_CALL_FIELDS),
            summary=f"{cached_result.summary} (cached)",
            engagement_id=ctx.engagement_partition,
            captured_principal_id=ctx.captured_principal,
            # Recomputed for this call, never replayed from the cache.
            observation_context=({**ctx.observation_context,
                                  "write": {"status": "not_attempted", "reason": "cached response"}}
                                 if ctx.observation_context else {}),
            effort_spent_tokens=inference.budget.spent,
            effort_usage_complete=inference.budget.ledger.usage_complete,
            effort_budget_remaining=inference.budget.remaining,
            effort_budget_warning="",
        )

    async def _detect_step_admit(self, args: AnalyzeArgs,
                                 ctx: AnalyzeContext) -> AnalysisResponse | None:
        """Refuse an out-of-scope host, retain the observation, and stop on the effort budget.

        Returns the budget-blocked response, or None when the analysis goes on."""
        exchange = args.exchange
        # The hostname match is shared with scope_discovery's own per-URL re-check, so
        # there is one implementation (see is_host_allowed for why a feature that builds
        # URLs of its own after this point needs that second check).
        if not scope_discovery.is_host_allowed(exchange.url, self.allowed_hosts):
            hostname = (urlparse(exchange.url).hostname or "")
            raise ValueError(
                f"target host {hostname!r} is outside configured server.allowed_hosts scope")
        # Retain the supplied capture whether or not it yields a finding, and before the
        # effort budget can stop the analysis. A storage failure is reported, not hidden:
        # the analysis continues and observation_context.write says it was not kept.
        if ctx.retains_observation:
            try:
                ctx.observation_context["write"] = await asyncio.to_thread(
                    store.record_observation, exchange, engagement_id=ctx.engagement_partition,
                    captured_principal=ctx.captured_principal,
                    attribution=ctx.observation_attribution, run_id=args.run_context.run_id)
            except Exception as exc:  # boundary: error outcome recorded
                log.warning("observation not retained (%s)", type(exc).__name__)
                ctx.observation_context["write"] = {"status": "error"}
        inference = ctx.inference
        budget_allowed, budget_reason = inference.budget.allow()
        if budget_allowed:
            return None
        log.warning("Effort budget blocked this analysis: %s", budget_reason)
        return AnalysisResponse(
            engagement_id=ctx.engagement_partition,
            captured_principal_id=ctx.captured_principal,
            observation_context=ctx.observation_context,
            coordinator_model=self.coordinator_model,
            dispatched_agents=[],
            agent_reports=[],
            summary=f"Not analyzed: {budget_reason}",
            effort_spent_tokens=inference.budget.spent,
            effort_usage_complete=inference.budget.ledger.usage_complete,
            effort_budget_remaining=inference.budget.remaining,
            effort_budget_warning=budget_reason,
            review=AnalysisReview(**review_outcome.of_analysis(
                0, [], not_analyzed=f"no agent ran: {budget_reason}", limit=review_outcome.TOKENS)),
        )

    async def _detect_step_inference(self, args: AnalyzeArgs, ctx: AnalyzeContext) -> InferenceOut:
        """Reuse a hypothesis-cache hit, or route, dispatch and re-spin the model agents."""
        key = self._hypothesis_key(args, ctx)
        stage_outcomes: list[StageOutcome]
        if key.hit is not None:
            hit = key.hit
            dispatch, reason, reports, stage_outcomes = (
                hit.dispatch, hit.reason, hit.reports, hit.stage_outcomes)
        else:
            dispatch, reason = await self._route_agents(args, ctx)
            # Leave out a hardening agent whose host-wide header facts this run already
            # has (or csp on a non-HTML response). A forced dispatch is exact.
            agent_skips: list = []
            hardening_keys: dict = {}
            if not args.force_agents:
                dispatch, agent_skips, hardening_keys = self._apply_hardening_reuse(
                    args.exchange, dispatch, args.run_context, ctx.engagement_partition)
                dispatch, memory_skips = self._apply_known_negatives(args.exchange, dispatch)
                agent_skips.extend(memory_skips)
            # Live activity feed: announce what this analysis is about to do so a UI can
            # render it in real time. Never fails into the analysis.
            from harness import activity_feed
            exchange = args.exchange
            activity_feed.publish("dispatch", f"{exchange.method} {exchange.url}: dispatching {len(dispatch)} agent(s)",
                                  detail={"agents": dispatch, "reason": reason, "url": exchange.url,
                                          "method": exchange.method}, run_id=args.run_context.run_id)
            # stage_outcomes feeds AnalysisResponse.stage_outcomes/.degraded; it carries
            # the agent skips the hardening reuse recorded.
            stage_outcomes = []
            reports = await self._run_dispatch(args, ctx, dispatch)
            self._note_hardening_runs(args.run_context, hardening_keys, reports)
            stage_outcomes.extend(agent_skips)
            # Adaptive re-spin: if the pass found nothing actionable, the cloud coordinator
            # may challenge it and suggest a different specialist. A no-op unless both
            # adaptive_respin.enabled and coordinator.cloud_primary are set; bounded by
            # max_rounds and the effort budget. It runs before the deterministic detectors
            # and validation so re-spin findings get the same treatment.
            respin_reports = await self._maybe_adaptive_respin(
                exchange, reports, dispatch, ctx.prior_context, inference=ctx.inference,
                attribution=ctx.ledger_attribution)
            if respin_reports:
                reports.extend(respin_reports)
            self._store_hypothesis(args, ctx, key, dispatch, reason, reports, stage_outcomes,
                                   agent_skips)
        return InferenceOut(dispatch=dispatch, reason=reason, reports=reports,
                            stage_outcomes=stage_outcomes, model_reports=list(reports))

    def _hypothesis_key(self, args: AnalyzeArgs, ctx: AnalyzeContext) -> HypothesisKey:
        """The run-independent hypothesis cache: the pre-proof half of an earlier analysis.

        Unlike the run-namespaced response cache it is reused across runs on identical
        traffic. Gated behind runs.hypothesis_cache.enabled (default off: inert). A hit
        restores dispatch/reason/reports/stage_outcomes and the analysis goes on through
        the same validation, which mints fresh proof and case ids for this run: nothing
        proof-shaped is read from or written to it (see cache.HypothesisCacheEntry)."""
        if not (self.settings.runs.hypothesis_cache.enabled
                and not args.bypass_cache and not args.force_agents):
            return HypothesisKey(enabled=False)
        from harness import config_schema
        prompt_versions = self._agent_prompt_versions()
        fingerprint = config_schema.config_fingerprint(self.config)
        # Inference contains prior context owned by this engagement.
        fingerprint = hashlib.sha256(json.dumps([
            fingerprint, ctx.engagement_partition, ctx.context_digest]).encode()).hexdigest()
        hit = cache.get_cache().get_hypothesis(
            args.exchange, self.coordinator_model, prompt_versions,
            config_fingerprint=fingerprint, namespace=ctx.hypothesis_namespace)
        if hit is not None and (any(report.raw_error for report in hit.reports) or any(
                outcome.status == "failed" for outcome in hit.stage_outcomes)):
            hit = None
        return HypothesisKey(enabled=True, prompt_versions=prompt_versions,
                             config_fingerprint=fingerprint, hit=hit)

    async def _route_agents(self, args: AnalyzeArgs, ctx: AnalyzeContext) -> tuple[list[str], str]:
        """(dispatch, reason): the forced agents, or the routing plus pattern memory."""
        if args.force_agents:
            return ([a for a in args.force_agents if a in self.agent_manager.agents],
                    "explicit override from caller")
        # All routing (fast-path-primary or cloud-coordinator-primary) is in _choose_agents
        # so the two modes cannot drift.
        dispatch, reason = await self._choose_agents(args.exchange, inference=ctx.inference)
        # Cross-host pattern memory can only ADD a specialist worth trying on a
        # familiar-shaped endpoint, never subtract or override routing. Default off
        # (pattern_memory.enabled), so nothing reads harness/pattern_memory.jsonl unasked.
        pm_cfg = self.settings.pattern_memory
        if pm_cfg.enabled:
            from harness import pattern_memory
            pm_path = pm_cfg.path or pattern_memory.DEFAULT_PATH
            suggested_classes = pattern_memory.suggest_classes_for_exchange(args.exchange, path=pm_path)
            if suggested_classes:
                from harness.categories import canonicalize
                candidate_names = {canonicalize(c) or c for c in suggested_classes}
                pattern_agents = sorted(
                    a for a in candidate_names
                    if a in self.agent_manager.agents and a not in dispatch)
                if pattern_agents:
                    dispatch = sorted(set(dispatch) | set(pattern_agents))
                    reason = f"{reason}; pattern_memory added {pattern_agents} for a familiar shape"
        return dispatch, reason

    def _apply_known_negatives(self, exchange, dispatch: list[str]) -> tuple[list[str], list]:
        """Order last (or, with pattern_memory.skip_known_failures, leave out) the agents
        whose class tested as a controlled negative on this host and request shape.

        Reads the host's negative memory only when pattern_memory.enabled. An entry
        recorded under another config fingerprint or validator version is ignored
        (pattern_memory.known_negatives). Returns (dispatch, skips): one StageOutcome
        (status "skipped") per left-out agent, naming the date the negative was
        recorded, so a skip is never silent."""
        pm_cfg = self.settings.pattern_memory
        if not pm_cfg.enabled or not dispatch:
            return dispatch, []
        from harness import pattern_memory
        from harness.categories import canonicalize
        entries = pattern_memory.known_negatives(
            exchange.url, pattern_memory.shape_of(exchange),
            path=pattern_memory.negatives_path(pm_cfg.path or pattern_memory.DEFAULT_PATH),
            config_fingerprint=pattern_memory.memory_config_fingerprint(self.config),
            validator_versions=pattern_memory.registry_versions(
                getattr(self, "validator_registry", None)))
        known: dict[str, dict] = {}
        for entry in entries:  # newest first: keep each agent's latest negative
            vc = entry.get("vulnerability_class") or ""
            known.setdefault(canonicalize(vc) or vc, entry)
        negative = [a for a in dispatch if a in known]
        if not negative:
            return dispatch, []
        kept = [a for a in dispatch if a not in known]
        if not pm_cfg.skip_known_failures:
            return kept + negative, []
        skips = [StageOutcome(
            name=f"agent:{agent}", status="skipped",
            reason=(f"{KNOWN_NEGATIVE_REASON} on this host since {known[agent].get('date')} "
                    f"({known[agent].get('validator')}; pattern_memory.skip_known_failures)"))
            for agent in negative]
        log.info("pattern memory skipped %d agent(s) with a known negative on this host: %s",
                 len(negative), ", ".join(negative))
        return kept, skips

    async def _run_dispatch(self, args: AnalyzeArgs, ctx: AnalyzeContext,
                            dispatch: list[str]) -> list[AgentReport]:
        """Run the dispatched agents: a first batch, then the rest unless it ends early."""
        exchange, pipeline = args.exchange, ctx.inference.pipeline
        if len(dispatch) <= 1:
            return await pipeline.run_full_analysis(
                exchange, dispatch, ctx.prior_context, self.max_body_chars,
                attribution=ctx.ledger_attribution)
        first_batch_size = min(getattr(self, "early_termination_batch_size", 3), len(dispatch))
        first_batch = dispatch[:first_batch_size]
        remaining = dispatch[first_batch_size:]
        reports = await pipeline.run_full_analysis(
            exchange, first_batch, ctx.prior_context, self.max_body_chars,
            attribution=ctx.ledger_attribution)
        if remaining:
            should_stop, stop_reason = self.fast_path_selector.check_early_termination(
                reports, remaining)
            if should_stop:
                # Stopping early means the other agents did NOT run on this exchange: a
                # coverage decision the operator should see, so the skipped agents are named.
                log.warning(
                    "Early termination skipped %d remaining agent(s) on this "
                    "exchange (%s): %s",
                    len(remaining), ", ".join(remaining), stop_reason,
                )
            else:
                remaining_reports = await pipeline.run_full_analysis(
                    exchange, remaining, ctx.prior_context, self.max_body_chars,
                    attribution=ctx.ledger_attribution)
                reports.extend(remaining_reports)
        return reports

    def _store_hypothesis(self, args: AnalyzeArgs, ctx: AnalyzeContext, key: HypothesisKey,
                          dispatch: list[str], reason: str, reports: list[AgentReport],
                          stage_outcomes: list[StageOutcome], agent_skips: list) -> None:
        """Store complete inference for a later run (never a failed stage or a reuse cut)."""
        # A failed inference stage is an outage, not a reusable hypothesis: caching it
        # would replay the failure on identical traffic until TTL. A dispatch cut short by
        # this run's own reuse record would replay the missing agents for another run.
        if key.enabled and not any(
                getattr(o, "status", "") == "failed" for o in stage_outcomes) and not any(
                report.raw_error or report.dropped_items for report in reports) and not any(
                (o.reason or "").startswith(("already analysed", KNOWN_NEGATIVE_REASON))
                for o in agent_skips):
            # Only the pre-proof half is stored (put_hypothesis refuses anything proof-shaped).
            cache.get_cache().put_hypothesis(
                args.exchange,
                dispatch=dispatch, reason=reason, reports=reports,
                stage_outcomes=stage_outcomes,
                model=self.coordinator_model, prompt_versions=key.prompt_versions,
                config_fingerprint=key.config_fingerprint,
                namespace=ctx.hypothesis_namespace,
            )
