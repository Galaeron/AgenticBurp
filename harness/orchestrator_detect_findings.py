"""orchestrator_detect_findings.py -- the analyze() steps after the model agents.

Validation and the confirmation gate, known-vulnerability and passive detectors,
persistence and chain detection, scope discovery, the summary, the engagement
fold, the response and its teardown (feed, response cache, run summary). Each step takes
the typed outputs of orchestrator_detect_stages.py; `DetectMixin._analyze_inner` wires
them. `self` state is initialised in Orchestrator.__init__ and resolved across mixins.
"""
from __future__ import annotations

import asyncio
import time as _time

from harness import cache, chaining, coordinator, review_outcome, scope_discovery, store, telemetry
from harness.agents.base_agent import AgentReplySchemaError
from harness.circuit_breaker import ollama_breaker_for
from harness.models import AgentReport, AnalysisResponse, AnalysisReview
from harness.orchestrator_detect_stages import (
    AnalyzeArgs,
    AnalyzeContext,
    DetectHost,
    FindingsOut,
    InferenceOut,
    KnownVulnOut,
    SummaryOut,
    ValidationOut,
)
from harness.orchestrator_helpers import _SHAPE_LEG_AGENT, log

_CHAIN_PREFIX = "potential-attack-chain:"


class DetectFindingsMixin(DetectHost):
    async def _detect_step_validate(self, args: AnalyzeArgs, ctx: AnalyzeContext,
                                    inf: InferenceOut) -> ValidationOut:
        """Validate, prune unconfirmed shape legs, gate unconfirmed classes, fix labels."""
        exchange, reports = args.exchange, inf.reports
        validation_reports, proof_records = await self._validate_findings(
            exchange, reports, run_context=args.run_context, attribution=ctx.ledger_attribution)
        self._prune_shape_legs(reports)
        # Labels are not confirmations: a configuration fact (CORS, CSP, clickjacking,
        # missing headers, version disclosure) has no confirmation leg, so the gate leaves
        # it as an unconfirmed observation at its own severity. Only a validator that
        # actually tested the endpoint sets confirmed.
        # The confirmation-suppression gate: unconfirmed hypotheses in confirmable classes
        # (IDOR, SQLi, XSS, SSRF, XXE, CMDi, SSTI, Traversal, Redirect, JWT) never ship at
        # actionable severity (medium/high/critical).
        from harness import confirmation_gate
        # Run-derived trust tiers: None (default/offline) keeps the static
        # LIVE_VERIFIED_MARKERS table; with leg_self_test.enabled it is the classes this
        # run's leg self-test confirmed-true-and-refuted-false on the loopback fixture,
        # which overrides the static table (demotion only).
        live_markers = await self.get_run_derived_live_markers()
        confirmation_gate.apply_confirmation_suppression(
            reports, validation_reports, live_verified_markers=live_markers,
            config=getattr(self, "config", {}), run_id=args.run_context.run_id,
            attribution=ctx.ledger_attribution)
        # Category attribution: a confirmed finding's class comes from the leg that proved
        # it (relabel over a wrong agent label); an UNCONFIRMED finding whose class
        # contradicts the endpoint shape is flagged so a mislabel does not stand.
        from harness import attribution
        for report in reports:
            attribution.relabel_confirmed_findings(report.findings)
            attribution.annotate_shape_inconsistent(report.findings, exchange)
        return ValidationOut(validation_reports=validation_reports, proof_records=proof_records)

    @staticmethod
    def _prune_shape_legs(reports: list[AgentReport]) -> None:
        """Drop shape-precondition legs no validator confirmed (in place).

        They are hypotheses justified only by endpoint shape, so an XML endpoint with
        entities disabled must not leave a standing "XXE" finding (agent-produced XXE/SSRF
        findings live on their own reports, untouched). A shape candidate marked for a
        manual check (CSRF on a cookie-authenticated write) stays as a low-severity
        "needs manual check" item, never as a confirmed finding."""
        for report in reports:
            if report.agent == _SHAPE_LEG_AGENT:
                for f in report.findings:
                    if not f.confirmed and f.manual_verification:
                        f.severity = "low"
                        f.confidence = min(f.confidence, 0.3)
                        f.summary = ("NEEDS MANUAL CHECK - " + f.vulnerability_class.upper()
                                     + " candidate, not automatically verified: " + f.summary)
                report.findings = [f for f in report.findings if f.confirmed or f.manual_verification]
        reports[:] = [r for r in reports if r.agent != _SHAPE_LEG_AGENT or r.findings]

    async def _detect_step_known_vulnerabilities(self, args: AnalyzeArgs, ctx: AnalyzeContext,
                                                 inf: InferenceOut) -> KnownVulnOut:
        """Advisory matches, registry ages and the opt-in rediscovery, appended to reports.

        These come after the agents and are never model-reviewed: they come from an
        authoritative source (GitHub's Advisory Database), not model reasoning."""
        exchange, reports, run_id = args.exchange, inf.reports, args.run_context.run_id
        known_vuln_report = await self._resolve_known_vulnerabilities(exchange, reports,
                                                                      run_id=run_id)
        if known_vuln_report is not None:
            reports.append(known_vuln_report)
        registry_age_report = await self._check_registry_ages(exchange, reports, run_id=run_id)
        if registry_age_report is not None:
            reports.append(registry_age_report)
        # Opt-in only (AnalysisRequest.attempt_rediscovery): by default the advisory match
        # is trusted and the analysis stops there.
        if args.attempt_rediscovery and known_vuln_report is not None and known_vuln_report.findings:
            rediscovery_report = await self._attempt_rediscovery(
                exchange, known_vuln_report.findings, inference=ctx.inference)
            if rediscovery_report is not None:
                reports.append(rediscovery_report)
        return KnownVulnOut(known_vuln_report=known_vuln_report)

    def _detect_step_passive_findings(self, args: AnalyzeArgs, inf: InferenceOut) -> None:
        """Deterministic, offline scans of this response, each appended as its own report."""
        exchange, reports = args.exchange, inf.reports
        # Confidential info (secrets, PII, internal infrastructure) with redacted evidence.
        # Regex, no model: an AKIA key or a private-key block is an exact match.
        from harness import confidential_info_detector
        conf_findings = confidential_info_detector.findings_from_exchange(exchange)
        if conf_findings:
            reports.append(AgentReport(agent="confidential_info", model="deterministic",
                                       findings=conf_findings))
        # Verbose errors, stack traces and debug pages (Python tracebacks, Java stack
        # traces, Flask/Django debug pages) are confirmed on detection; weaker hints (a
        # path, a variable name) are one unconfirmed observation.
        from harness.validators.verbose_error_validator import findings_from_exchange as _ve_findings
        ve_findings = _ve_findings(exchange)
        if ve_findings:
            reports.append(AgentReport(agent="verbose_error_detector", model="deterministic",
                                       findings=ve_findings))
        # Secret disclosure: a string in this response that verifies the signature of the
        # JWT the client presents IS the signing key, a confirmed leak (forge any token).
        # One that only verifies a token printed in the same page stays unconfirmed.
        from harness import secret_disclosure
        sd_findings = secret_disclosure.findings_from_exchange(exchange)
        if sd_findings:
            reports.append(AgentReport(agent="secret_disclosure", model="deterministic",
                                       findings=sd_findings))

        # Header, cache and cleartext notes, information only (off by default).
        if self.settings.reporting.passive_hygiene:
            from harness import passive_hygiene
            notes = passive_hygiene.findings_from_exchange(exchange)
            if notes:
                reports.append(AgentReport(agent="passive_hygiene", model="deterministic", findings=notes))

    async def _detect_step_persist_and_chain(self, args: AnalyzeArgs, ctx: AnalyzeContext,
                                             inf: InferenceOut) -> None:
        """Persist every report, then detect chains over the host's whole finding history."""
        exchange, reports = args.exchange, inf.reports
        partition, run_id = ctx.engagement_partition, args.run_context.run_id
        # Persisting is what makes prior_context non-empty on the next call for this host.
        for report in reports:
            await asyncio.to_thread(
                store.persist_findings, exchange, report.agent, report.findings, report.model,
                report.prompt_version, engagement_id=partition, run_id=run_id)
        # Rule-based, after persistence so it sees what was just added. Earlier chain
        # findings are left out so they cannot re-trigger detection against themselves.
        host_findings = await asyncio.to_thread(store.all_host_findings, exchange.url,
                                                engagement_id=partition)
        host_findings = [f for f in host_findings
                         if not f["vulnerability_class"].startswith(_CHAIN_PREFIX)]
        chain_findings = [
            f for f in chaining.detect(host_findings)
            if not await asyncio.to_thread(
                store.is_chain_already_detected, exchange.url,
                f.vulnerability_class.split(":", 1)[-1], engagement_id=partition)
        ]
        if not chain_findings:
            return
        for f in chain_findings:
            await asyncio.to_thread(
                store.mark_chain_detected, exchange.url,
                f.vulnerability_class.split(":", 1)[-1], engagement_id=partition)
        reports.append(AgentReport(agent="chain_detector", model="rule-based",
                                   findings=chain_findings))
        await asyncio.to_thread(
            store.persist_findings, exchange, "chain_detector", chain_findings,
            engagement_id=partition, run_id=run_id)

    async def _detect_step_discovery(self, args: AnalyzeArgs, ctx: AnalyzeContext,
                                     fnd: FindingsOut) -> None:
        """Autonomous scope discovery (autonomous_discovery.enabled, default off).

        A discovery pass's own results never trigger another (from_discovery). Each
        discovered exchange gets its own full analyze() call whose findings persist
        normally; nothing is merged into this exchange's response."""
        if args.from_discovery:
            return
        discovered_exchanges = await scope_discovery.discover_from_scope_change(
            args.exchange, fnd.all_findings, self.config, self.allowed_hosts,
            run_context=args.run_context)
        for discovered in discovered_exchanges:
            await self.analyze(
                discovered, _from_discovery=True, run_context=args.run_context,
                engagement_id=ctx.engagement_partition)

    def _detect_step_summary(self, args: AnalyzeArgs, ctx: AnalyzeContext, inf: InferenceOut,
                             known: KnownVulnOut, fnd: FindingsOut) -> SummaryOut:
        """The summary line, the agent errors and the tool recommendations."""
        exchange, reports, model_reports = args.exchange, inf.reports, inf.model_reports
        errors = [f"{r.agent}: {r.raw_error}" for r in reports if r.raw_error]
        # Every dispatched model agent failing almost always means the backend is down or
        # the model is not pulled; some failing is a partial result, not a clean miss.
        # Both are degraded and lead the summary. Counted over model agents only.
        model_failures = [r for r in model_reports if r.raw_error]
        all_agents_failed = bool(model_reports) and len(model_failures) == len(model_reports)
        partial_inference = bool(model_failures) and not all_agents_failed
        dropped = [f"{r.agent}: {item}" for r in reports for item in r.dropped_items]
        summary_parts = []
        if all_agents_failed and all((r.raw_error or "").startswith(AgentReplySchemaError.__name__)
                                     for r in model_failures):
            summary_parts.append(
                f"WARNING: all {len(model_reports)} LLM agent(s) failed -- results below are from "
                "deterministic checks only, NOT model analysis. The model answered, but not in the "
                "form asked for; a different model may do better.")
        elif all_agents_failed:
            summary_parts.append(
                f"WARNING: all {len(model_reports)} LLM agent(s) failed -- results below are from "
                "deterministic checks only, NOT model analysis. Check that Ollama is running "
                "and the configured model is pulled (GET /health/details).")
        elif partial_inference:
            summary_parts.append(
                f"WARNING: {len(model_failures)} of {len(model_reports)} LLM agent(s) failed "
                f"({', '.join(r.agent for r in model_failures)}) -- results below are incomplete; "
                "an absent finding from a failed agent is not a clean miss.")
        if dropped:
            shown = "; ".join(dropped[:10]) + (f"; and {len(dropped) - 10} more" if len(dropped) > 10 else "")
            summary_parts.append(
                f"WARNING: {len(dropped)} malformed item(s) of the model's replies were left out ({shown}); "
                "the other items were kept.")
        if args.from_discovery:
            summary_parts.append(f"[Autonomous discovery] {exchange.analyst_note}.")
        summary_parts.append(f"Dispatched: {', '.join(inf.dispatch) or 'none'} ({inf.reason}).")
        summary_parts.append(f"{len(fnd.all_findings)} finding(s) across {len(reports)} agent(s).")
        known_vuln_report = known.known_vuln_report
        if known_vuln_report is not None and known_vuln_report.findings:
            summary_parts.append(
                f"{len(known_vuln_report.findings)} matched a known GitHub advisory.")
        if errors:
            summary_parts.append(f"{len(errors)} agent(s) failed: {'; '.join(errors)}")
        _, current_budget_reason = ctx.inference.budget.allow()
        return SummaryOut(summary=" ".join(summary_parts), errors=errors,
                          model_failures=model_failures, partial_inference=partial_inference,
                          current_budget_reason=current_budget_reason,
                          tool_recommendations=self._tool_recommendations(args, fnd))

    @staticmethod
    def _tool_recommendations(args: AnalyzeArgs, fnd: FindingsOut) -> list[dict]:
        """External tools the tester should reach for, each templated to this URL."""
        from harness import tool_catalog
        tool_recs: list[dict] = []
        seen_recs: set[tuple[str, str]] = set()
        for f in fnd.all_findings:
            for rec in tool_catalog.recommend_for_finding(f.vulnerability_class, args.exchange.url, limit=2):
                key = (rec.tool, rec.for_finding)
                if key not in seen_recs:
                    seen_recs.add(key)
                    tool_recs.append(rec.to_dict())
        return tool_recs

    async def _detect_step_engagement_fold(self, args: AnalyzeArgs, ctx: AnalyzeContext,
                                           fnd: FindingsOut) -> None:
        """Fold this exchange's findings into the host's shared surface model.

        Defensive: observability must never break the analysis it observes."""
        exchange, all_findings, partition = args.exchange, fnd.all_findings, ctx.engagement_partition
        try:
            from harness import engagement
            host = store.host_of(exchange.url)
            # The closed loop: detect the capabilities each finding grants (a learned
            # credential, a newly-reachable area) and fold them into the work queue.
            # Credential capabilities carry ephemeral headers used ONLY for the in-process
            # re-crawl below; they are never persisted.
            detected_caps = [engagement.detect_capabilities(
                f.model_dump(), exchange.response_headers, exchange.response_body, exchange.url)
                for f in all_findings]
            credential_caps: list = []

            def fold(snapshot):
                st = engagement.EngagementState.from_dict(snapshot)
                st.ingest_findings(exchange.url, exchange.method, all_findings)
                for f, caps in zip(all_findings, detected_caps):
                    credential_caps.extend(st.apply_capabilities(caps, exchange.url))
                    st.flag_business_logic(f.vulnerability_class, exchange.url)
                return st.to_dict()
            snapshot = await asyncio.to_thread(store.mutate_engagement, host, fold,
                                               engagement_id=partition)
            for f in all_findings:
                # Remember a CONFIRMED finding as a retrievable note, so similar surface
                # later gets grounded in it.
                if f.confirmed:
                    from harness import knowledge
                    await asyncio.to_thread(knowledge.remember_finding,
                                            f.vulnerability_class, exchange.url,
                                            engagement_id=partition)
            # Opt-in auto-escalation (engagement.auto_escalate, off by default: it sends
            # active traffic): a learned credential re-crawls the origin as that identity
            # now and folds the new surface back in.
            if credential_caps and self.engagement_auto_escalate:
                st = engagement.EngagementState.from_dict(snapshot)
                await self._auto_escalate(host, exchange.url, credential_caps, st,
                                          run_context=args.run_context)
                # Network work stays outside the transaction. A stale follow-up cannot
                # silently replace intervening passive observations.
                await asyncio.to_thread(store.save_engagement, host, st.to_dict(),
                    engagement_id=partition, expected_revision=snapshot["_snapshot_revision"])
        except Exception as e:  # boundary: logged at debug
            log.debug("engagement update skipped: %s", e)

    def _detect_step_respond(self, args: AnalyzeArgs, ctx: AnalyzeContext, inf: InferenceOut,
                             val: ValidationOut, fnd: FindingsOut,
                             summ: SummaryOut) -> AnalysisResponse:
        from harness import model_cost
        run_context, inference = args.run_context, ctx.inference
        # The shared circuit breaker's OPEN state, read-only, so a breaker-starved run is
        # distinguishable from a healthy clean one.
        circuit_open = ollama_breaker_for(run_context).is_open
        # `degraded` is the OR of every health signal: an open breaker (agent calls may
        # have short-circuited without reaching the model), any model agent failing, a
        # model reply with malformed items, or a failed stage. Findings are never dropped for it; it only adds a flag.
        degraded = (circuit_open or bool(summ.model_failures)
                    or any(r.dropped_items for r in inf.reports)
                    or any(o.status == "failed" for o in inf.stage_outcomes))
        return AnalysisResponse(
            engagement_id=ctx.engagement_partition,
            captured_principal_id=ctx.captured_principal,
            coordinator_model=self.coordinator_model,
            dispatched_agents=inf.dispatch,
            agent_reports=inf.reports,
            summary=summ.summary,
            highest_confidence_finding=fnd.top,
            validation_reports=val.validation_reports,
            proof_records=val.proof_records,
            test_plans=fnd.test_plans,
            effort_spent_tokens=inference.budget.spent,
            effort_usage_complete=inference.budget.ledger.usage_complete,
            effort_budget_remaining=inference.budget.remaining,
            effort_budget_warning=summ.current_budget_reason,
            tool_recommendations=summ.tool_recommendations,
            telemetry=telemetry.fail_open_stats(run_context),
            # This exchange's routing outcome as a flag. `in`, not `startswith`, so a
            # cloud-primary reason with the fallback nested inside is caught too.
            coordinator_fallback=coordinator.is_fallback_reason(inf.reason),
            agents_circuit_open=circuit_open,
            # Typed per-stage health (the agent skips) and the degraded flag; see
            # StageOutcome / AnalysisResponse.degraded in models.py for the contract.
            stage_outcomes=inf.stage_outcomes,
            degraded=degraded,
            partial_inference=summ.partial_inference,
            agent_errors=summ.errors + [
                f"{row['phase']}: {row['error']}" for row in model_cost.errors_of(run_context)],
            model_cost=model_cost.result_of(run_context).get("model_cost", {}),
            review=AnalysisReview(**review_outcome.of_analysis(
                len(inf.model_reports), [str(r.raw_error) for r in summ.model_failures],
                cost_limited=review_outcome.cost_limit_reached(run_context))),
            observation_context=ctx.observation_context,
        )

    def _detect_step_finish(self, args: AnalyzeArgs, ctx: AnalyzeContext, inf: InferenceOut,
                            val: ValidationOut, fnd: FindingsOut,
                            response: AnalysisResponse) -> None:
        """Publish the result, cache a clean response, and emit the owned run's summary."""
        from harness import activity_feed
        exchange, run_context, top = args.exchange, args.run_context, fnd.top
        activity_feed.publish(
            "analysis_done",
            f"{exchange.method} {exchange.url}: {len(fnd.all_findings)} finding(s), "
            f"{len(val.validation_reports)} validation(s)",
            detail={"url": exchange.url, "findings": len(fnd.all_findings),
                    "agents": [r.agent for r in inf.reports],
                    "top": top.vulnerability_class if top else None}, run_id=run_context.run_id)
        if (not args.bypass_cache and not args.force_agents and not response.degraded
                and not any(report.raw_error for report in inf.reports)):
            cache.get_cache().put(
                exchange, response, self.coordinator_model, self._agent_prompt_versions(),
                namespace=ctx.response_cache_namespace)
            log.debug("Cached analysis result for exchange %s",
                      cache.ExchangeCache.compute_exchange_hash(exchange)[:16])
        # One run summary per run, emitted only by the call that owns it, so an
        # engagement's shared analyze() calls do not multiply it per exchange.
        if args.owns_run:
            self._emit_run_summary(args, ctx, inf, val)

    def _emit_run_summary(self, args: AnalyzeArgs, ctx: AnalyzeContext, inf: InferenceOut,
                          val: ValidationOut) -> None:
        """The RUN_SUMMARY ledger event. Best-effort: a failure never reaches the response."""
        run_context, inference = args.run_context, ctx.inference
        try:
            from harness import evidence_ledger
            effort_ledger = inference.budget.ledger
            accounting = inference.budget.accounting()
            degraded = ollama_breaker_for(run_context).is_open
            evidence_ledger.emit(
                evidence_ledger.EventType.RUN_SUMMARY,
                run_context.run_id,
                f"run summary: {len(inf.dispatch)} agent(s) dispatched, "
                f"{len(val.validation_reports)} validation(s), "
                f"{accounting['known_tokens']} known token(s)"
                f"{' (lower bound; usage incomplete)' if not accounting['usage_complete'] else ''}"[:500],
                data={
                    **accounting,
                    "tokens_total": accounting["known_tokens"],
                    "tokens_lower_bound": not accounting["usage_complete"],
                    "tokens_breakdown": effort_ledger.breakdown(),
                    "elapsed_s": _time.monotonic() - ctx.run_start,
                    "degraded": degraded,
                    "validator_count": len(val.validation_reports),
                    "leg_count": len(inf.dispatch),
                },
                provenance=evidence_ledger.Provenance.capture(
                    config=self.config, model=self.coordinator_model),
                case_ref=run_context.run_id, run_id=run_context.run_id,
                attribution=ctx.ledger_attribution,
            )
        except Exception as e:  # boundary: best-effort: must never sink a run
            log.debug("ER-2: run-summary emit failed: %s", e)
