"""orchestrator_chain_worklist.py -- Stages 3-4 of investigate_engagement: the worklist sweep with its capture review, then
the chain rounds and second-order confirmation.

Two stages of `investigate_engagement`, cut at top-level statements. The stage takes the outputs it reads as typed parameters and returns its own output
(orchestrator_chain_stages.py). The worklist stage is a short driver over `_worklist_step_*`
steps and the rounds stage one over `_rounds_step_*` steps; `_WorklistSweep` holds the sweep callable (`_investigate`) every later round reuses."""
from __future__ import annotations

import time
from urllib.parse import urlsplit

# Need the module too -- aliased because
# investigate_engagement and several methods have a `run_context` parameter that would shadow it.
from harness.orchestrator_chain_stages import (
    DiscoveryOut, EngagementArgs, LegsOut, RoundsOut, WorklistOut,
)
from harness import run_context as _run_context_mod
from harness import (
    global_throttle,
    objective_completion as _objective_completion_mod,
    review_outcome,
    run_queue,
    scope_discovery,
    socket_messages,
)
from harness.intermediary_block import intermediary_block, throttled
from harness.models import HttpExchange
from harness.orchestrator_chain_support import _fold_worklist_summary
from harness.orchestrator_helpers import log, second_order_identities, shape_precondition_legs
from harness.orchestrator_review import review_captured_exchanges
from harness.safety_gate import run_gate

# `_WorklistSweep.investigate`'s deadline when the caller names none: the run's.
_RUN_DEADLINE = object()


def _responses_from(captures) -> dict:
    """The RESPONSE MAP link_findings needs to detect a leaked credential
    (url -> {headers, body}), built from the real captured exchanges. Without it
    no response body is inspected, so a leaked bearer/cookie never triggers a re-test."""
    out: dict = {}
    for cap in captures or []:
        try:
            ex = cap if isinstance(cap, HttpExchange) else HttpExchange(**cap)
        except (TypeError, ValueError):
            continue
        out[ex.url] = {"headers": dict(ex.response_headers or {}),
                       "body": ex.response_body or ""}
    return out


class _WorklistSweep:
    """The worklist sweeps of one engagement: the main sweep, its recrawl rounds and
    (through `investigate`) every chain round. One summary is folded over all of them."""

    def __init__(self, orch, args: EngagementArgs, disc: DiscoveryOut, legs: LegsOut, wl: WorklistOut):
        self.orch, self.args, self.disc, self.legs, self.wl = orch, args, disc, legs, wl
        self.sweep_outcomes: list[dict] = []

    async def investigate(self, st, rs, deadline=_RUN_DEADLINE, only=None, summary_out=None):
        # One summary per sweep, folded into worklist_summary: the main sweep,
        # every recrawl round, every chain round and the coverage gap feed share it,
        # so the run reports every sweep beside outcomes aggregated over all of them.
        # `only` limits the sweep to the "METHOD path" keys it names (the gap feed);
        # `summary_out`, when given, also gets this sweep's own summary and, as
        # "legs", the shape-leg dispatches this sweep made (the precondition leg log).
        from harness import worklist_investigator
        args, disc, legs = self.args, self.disc, self.legs
        if deadline is _RUN_DEADLINE:
            deadline = disc._investigation_deadline
        sweep: dict = {}
        leg_log = getattr(legs._precondition, "leg_log", None)
        legs_before = len(leg_log) if isinstance(leg_log, list) else 0
        outs = await worklist_investigator.investigate_worklist(
            legs._probe, st, args.base_url, rs, confirm_fn=legs._confirm, precondition_fn=legs._precondition,
            max_nodes=args.max_nodes, step_budget=args.step_budget, summary_out=sweep,
            max_precondition_legs=disc._max_precondition_legs,
            stop_on_confirm=args.stop_on_confirm, deadline=deadline, only_endpoints=only,
            **disc._worklist_kwargs)
        if summary_out is not None:
            summary_out.update(sweep)
            summary_out["legs"] = list(leg_log[legs_before:]) if isinstance(leg_log, list) else []
        self.sweep_outcomes.extend(outs)
        _fold_worklist_summary(self.wl.worklist_summary, sweep, self.sweep_outcomes)
        timed_out = (sweep.get("skipped_by_reason") or {}).get("time_budget", 0)
        if timed_out:
            disc._errors.append({"phase": "worklist",
                                 "error": f"investigation time budget reached: {timed_out} "
                                          "worklist node(s) not investigated"})
        return outs, [f for o in outs for f in o.get("findings_detail", [])]

    def route_feed(self):
        """From here on, every route the run first sees (validator and model-directed
        probes, browser XHRs) is offered back for re-crawl. None when recrawl is off."""
        from harness.route_feed import RouteFeed, endpoint_route_keys
        args, disc = self.args, self.disc
        if not (disc._recrawl_cfg.enabled and args.run_context is not None):
            return None
        feed = RouteFeed(
            origin=_run_context_mod.ScopePolicy.origin_of(args.base_url),
            in_scope=args.run_context.scope.in_scope,
            max_new_routes=disc._recrawl_cfg.max_new_routes,
            known={key for ep in disc.state.endpoints.values()
                   for key in endpoint_route_keys(ep)})
        args.run_context.route_feed = feed
        return feed

    async def worklist_sweep(self):
        """The main sweep over the discovered state, within the worklist phase's slice."""
        disc = self.disc
        deadline = disc._queue.deadline_for("worklist", disc._investigation_deadline)
        disc._instr.phases.set_budget("worklist", disc._budget_left(deadline))
        return await self.investigate(disc.state, self.args.roles, deadline=deadline)

    async def recrawl_rounds(self, feed):
        """engagement.recrawl: while routes seen after discovery are pending, re-crawl
        them as every principal and investigate them (bounded by max_rounds, the
        per-run route budget, cancellation and the recrawl time-slice)."""
        from harness import engagement_builder
        if feed is None:
            return
        args, disc, legs, wl = self.args, self.disc, self.legs, self.wl
        report, cfg = wl._recrawl_report, disc._recrawl_cfg
        deadline = disc._queue.deadline_for("recrawl", disc._investigation_deadline)
        disc._instr.phases.set_budget("recrawl", disc._budget_left(deadline))
        while report["rounds"] < cfg.max_rounds and feed.pending() >= cfg.min_new_routes:
            if args.run_context.cancel.cancelled:
                break
            if deadline is not None and time.monotonic() >= deadline:
                disc._errors.append({"phase": "recrawl",
                                     "error": f"recrawl time budget reached: {feed.pending()} "
                                              "new route(s) not re-crawled"})
                break
            report["rounds"] += 1
            fresh = feed.drain(cfg.max_routes_per_round)
            report["routes"] += len(fresh)
            st3, caps3 = await engagement_builder.recrawl_state(
                args.base_url, args.roles, fresh, run_context=args.run_context, host=disc.state.host,
                deadline=deadline)
            outs3, found3 = await self.investigate(st3, args.roles, deadline=deadline)
            wl.outcomes.extend(outs3)
            wl.all_findings.extend(found3)
            disc.state.merge_from(st3)
            legs._all_captured.extend(caps3)
            log.info("investigate_engagement: recrawl round %d -- %d new route(s), %d node(s)",
                     report["rounds"], len(fresh), len(outs3))
        report["feed"] = feed.stats()


class ChainWorklistMixin:
    async def _engagement_stage_worklist(self, args: EngagementArgs, disc: DiscoveryOut, legs: LegsOut) -> WorklistOut | dict:
        """Business context, experiments, the worklist sweep (with recrawl rounds) and the
        Phase-0.1 capture review. Returns the objective-mode result when the objective stops
        the run here; None otherwise."""
        wl = WorklistOut()
        # ONE business-context planning pass, BEFORE the worklist sweep, so
        # its business-impact re-ranking actually changes what the bounded node
        # budget investigates first (a checkout/payment/role endpoint ahead of a
        # generic page). Default off -- when off this is a no-op and the ranking
        # is unchanged. It sends nothing and confirms nothing; its model is the
        # result's application_semantic_model. Best-effort: an ASM failure must
        # never sink the engagement (same contract as the additive phases).
        disc._instr.phases.begin("business_context")
        wl._asm = None
        try:
            wl._asm = self._apply_business_context(disc.state, legs._all_captured, args.roles,
                                                   run_id=getattr(args.run_context, "run_id", "") or "")
        except Exception as e:  # boundary: error recorded in the result's errors
            log.warning("investigate_engagement: business-context pass failed: %s", e)
            disc._errors.append({"phase": "business_context", "error": f"{type(e).__name__}: {e}"})
        disc._instr.phases.begin("experiments")
        wl._experiments = await self._worklist_step_experiments(args, disc, legs, wl._asm)
        disc._instr.phases.begin("worklist")
        wl.worklist_summary: dict = {}
        objective_outcomes = await self._worklist_step_objective(args, disc, legs)
        sweep = _WorklistSweep(self, args, disc, legs, wl)
        wl._investigate = sweep.investigate
        wl._recrawl_report: dict = {"enabled": disc._recrawl_cfg.enabled, "rounds": 0, "routes": 0}
        wl._idle_review, review_groups = self._worklist_step_idle_review(args, disc, legs, objective_outcomes)
        if objective_outcomes:
            wl.outcomes = objective_outcomes
            wl.all_findings = [f for o in wl.outcomes for f in o["findings_detail"]]
        else:
            feed = sweep.route_feed()
            wl.outcomes, wl.all_findings = await sweep.worklist_sweep()
            disc._journal_phase("worklist")
            if feed is not None:
                disc._instr.phases.begin("recrawl")
            await sweep.recrawl_rounds(feed)
        # The capture review runs after deterministic confirmation. Broad engagements
        # retain the full content review. Objective runners may stop once a
        # validator has independently confirmed a vulnerability, avoiding a slow
        # model pass after their success condition is already satisfied.
        early_confirmed = any(
            f.get("confirmed") for o in wl.outcomes for f in (o.get("findings_detail", []) or []))
        wl._resume_report = lambda: self._worklist_resume_report(disc, wl)
        if args.stop_on_confirm and early_confirmed:
            # Objective mode has reached its independently verified success
            # condition. Return the evidence now; continuing through chaining,
            # coverage driving, and broad model review can consume minutes and
            # cause the outer wall-clock guard to discard an already-confirmed
            # result as a timeout.
            return self._worklist_objective_result(args, disc, legs, wl, True)
        if args.stop_on_confirm and args.objective_class:
            # A class-scoped benchmark is a bounded deterministic measurement.
            # If none of its eligible request shapes confirms, preserve that
            # negative result instead of silently changing the experiment into
            # an open-ended model review of unrelated vulnerability classes.
            return self._worklist_objective_result(args, disc, legs, wl, False)
        disc._instr.phases.begin("capture_review")
        wl._review_deadline, wl._overlap = await self._worklist_step_capture_review(
            args, disc, legs, wl._idle_review, review_groups)
        wl._responses_from = _responses_from
        wl._responses: dict = _responses_from(getattr(disc.rc, "captured", None))
        try:
            wl._responses.update(_responses_from(disc.feature_caps))
        except NameError:
            pass
        return wl

    async def _worklist_step_experiments(self, args: EngagementArgs, disc: DiscoveryOut, legs: LegsOut, asm):
        """The graph -> experiment -> workflow -> proof -> graph cycle for the
        business-context hypotheses. Default off (engagement.experiments); when off this
        returns None without a send. Best-effort like the passes around it: a failure
        is recorded as an "experiments" phase error."""
        if args.run_context is not None:
            args.run_context.experiment_context = {"state": disc.state, "asm": asm, "base_url": args.base_url, "captured": legs._all_captured}
        try:
            return await self._run_experiments(
                disc.state, asm, args.run_context, base_url=args.base_url, captured=legs._all_captured,
                ownership=legs.ownership)
        except Exception as e:  # boundary: error recorded in the result's errors
            log.warning("investigate_engagement: experiments phase failed: %s", e)
            disc._errors.append({"phase": "experiments", "error": f"{type(e).__name__}: {e}"})
            return None

    async def _worklist_step_objective(self, args: EngagementArgs, disc: DiscoveryOut, legs: LegsOut) -> list[dict]:
        """Objective mode gets one deterministic pass over the real captured
        request shapes before graph ranking. Ranking is intentionally generic
        and can put many object-detail routes ahead of a filter/search sink;
        spending the objective budget on those unrelated parameters recreates
        the same latency failure this mode exists to prevent. The first confirmed
        shape's outcome, or []."""
        if not (args.stop_on_confirm and args.objective_class):
            return []
        for captured in legs._all_captured:
            try:
                ex = captured if isinstance(captured, HttpExchange) else HttpExchange(**captured)
            except (TypeError, ValueError):
                continue
            path = urlsplit(ex.url).path or "/"
            node = {"method": ex.method, "path": path}
            warranted = [v for v, _ in shape_precondition_legs(
                node, ex, args.roles, args.base_url, gate=run_gate(args.run_context))]
            if args.objective_class not in warranted:
                continue
            finding = await legs._confirm_leg(args.objective_class, ex, path)
            if not finding:
                continue
            finding.setdefault("url", ex.url)
            disc.state.ingest_findings(ex.url, ex.method, [finding])
            entry = {
                "path": path,
                "method": ex.method,
                "specialty": args.objective_class,
                "findings": 1,
                "findings_detail": [finding],
                "precondition_findings": 1,
                "confirmed": True,
                "stop_reason": "deterministic_confirmation",
            }
            # Objective completion is a SEPARATE stage from confirmation
            # above and only ever runs when the caller declared an explicit
            # `objective_task` (never inferred from `objective_class`, a lab
            # title, or the finding's own text) -- see
            # harness/objective_completion.py's module docstring. Its
            # failure must never turn an already-confirmed finding back
            # into an unconfirmed one.
            if disc.objective_task is not None:
                entry["objective_completion"] = await self._worklist_objective_completion(
                    args, disc, finding, ex)
            return [entry]
        return []

    async def _worklist_objective_completion(self, args: EngagementArgs, disc: DiscoveryOut, finding, ex) -> dict:
        from harness.models import Finding
        try:
            from harness.validators.base import ValidationResult as _ValidationResult
            synthetic = _ValidationResult(
                validator=args.objective_class, status="confirmed",
                finding_class=args.objective_class,
                confidence=float(finding.get("confidence", 0.9) or 0.9))
            completion = await _objective_completion_mod.attempt_completion(
                disc.objective_task, Finding(
                    vulnerability_class=args.objective_class,
                    confidence=synthetic.confidence,
                    summary=finding.get("summary", ""),
                    evidence=finding.get("evidence", ""),
                    suggested_test="", basis="derived",
                    severity=finding.get("severity", "high")),
                ex, synthetic,
                run_context=args.run_context, provider=args.objective_provider)
            return {
                "status": completion.status,
                "action_class": completion.action_class,
                "summary": completion.summary,
                "evidence": completion.evidence,
                "requests_used": completion.requests_used,
            }
        except Exception as e:  # boundary: error outcome recorded
            log.warning("investigate_engagement: objective completion "
                        "stage failed: %s", e)
            return {
                "status": _objective_completion_mod.ERROR,
                "summary": f"{type(e).__name__}: {e}",
            }

    def _worklist_step_idle_review(self, args: EngagementArgs, disc: DiscoveryOut, legs: LegsOut, objective_outcomes):
        """(the idle review, its content groups). engagement.review_on_idle_seconds (0,
        off, by default): once the model has sat idle that long while the worklist and
        recrawl rounds send their requests, the capture review starts beside them, over
        the same captures, seen set, limit and time budget as the capture_review pass;
        that pass, which drains it first, then takes only what it left
        (harness/run_queue.py, IdleReview)."""
        if not (not objective_outcomes and not args.stop_on_confirm
                and run_queue.review_idle_seconds(self.config) > 0
                and run_queue.review_uses_model(self)):
            return None, None
        review_groups: dict = {}

        async def _idle_review_call(captured, **bounds):
            return await review_captured_exchanges(
                self, disc.state, captured, run_context=args.run_context,
                seen=disc._reviewed_captures, errors=disc._errors, stats=disc._review_stats,
                groups=review_groups, report_left=False, **bounds, **disc._review_kwargs)

        idle = run_queue.IdleReview(
            _idle_review_call, lambda: legs._all_captured,
            idle_seconds=run_queue.review_idle_seconds(self.config), queue=disc._queue,
            max_reviews=self.capture_review_limit, deadline=disc._investigation_deadline,
            review_seconds=(self.capture_review_seconds
                            if self.capture_review_seconds > 0 else None)).start()
        return idle, review_groups

    def _worklist_resume_report(self, disc: DiscoveryOut, wl: WorklistOut) -> dict:
        """What this run took from the journal instead of running; {} without one."""
        if disc._journal is None:
            return {}
        disc._resumed_units["worklist"] = sum(1 for o in wl.outcomes if o.get("resumed"))
        disc._resumed_units["review"] = disc._review_summary.get("resumed", 0)
        return {"resume": {"root_job_id": disc._journal.root_job_id, "resumed": disc._resuming,
                           "resumed_units": dict(disc._resumed_units), "journal": disc._journal.stats()}}

    def _worklist_objective_result(self, args: EngagementArgs, disc: DiscoveryOut, legs: LegsOut,
                                   wl: WorklistOut, stopped: bool) -> dict:
        from harness.experiment import task_dispositions
        from harness.ollama_client import context_window_error
        _context_error = context_window_error(self.ollama, disc._truncated_before)
        if _context_error:
            disc._errors.append(_context_error)
        from harness import model_cost
        disc._errors.extend(model_cost.errors_of(args.run_context))
        return {
            "experiment_preflight": task_dispositions(disc.state,args.run_context,
                enabled=self._experiments_config().enabled,
                max_runs=self._experiments_config().max_runs,
                planner_enabled=self._experiments_config().planner),
            **wl._resume_report(),
            "summary": disc.state.summary(),
            "worklist": disc.state.result_worklist(50),
            "outcomes": wl.outcomes,
            "worklist_summary": wl.worklist_summary,
            "chains": [],
            "chain_rounds": 0,
            "application_semantic_model": wl._asm.to_dict() if wl._asm else None,
            "experiments": wl._experiments,
            "execution_registry": disc._exec_registry.stats(),
            "coverage": {},
            "workflows": legs.workflow_results,
            "task_graph": disc.state.graph.to_dict(),
            "ready_tasks": disc.state.pending(),
            "blocked_tasks": disc.state.blocked(),
            "auth_bypass_candidates": disc.rc.auth_bypass_candidates,
            "idor_candidates": disc.rc.idor_candidates,
            "idor_findings": disc.rc.idor_findings,
            "errors": disc._errors,
            **model_cost.result_of(args.run_context),
            "review_stats": disc._review_stats,
            "degraded": bool(disc._errors),
            "stopped_on_confirmation": stopped,
            **disc._instr.result_blocks(),  # instrumentation + top-level costs
        }

    async def _worklist_step_capture_review(self, args: EngagementArgs, disc: DiscoveryOut, legs: LegsOut,
                                            idle_review, review_groups):
        """The capture review pass: (its deadline, the background overlap or None).
        The review taken up while the model sat idle stops here (its capture in flight
        finishes): this pass reviews only what it left, within what it left of the
        review limit and time budget."""
        main_limit = self.capture_review_limit
        review_seconds = float(self.capture_review_seconds)
        if idle_review is not None:
            await idle_review.drain()
            if idle_review.error:
                disc._errors.append({"phase": "capture_review", "error": idle_review.error})
            main_limit = max(0, self.capture_review_limit - idle_review.reviewed)
            if review_seconds > 0:
                review_seconds = max(0.0, review_seconds - idle_review.busy_seconds)
        # One review time budget covers this pass and every chain round's pass.
        deadline = review_seconds_end = (time.monotonic() + review_seconds
                                         if self.capture_review_seconds > 0 else None)
        if disc._investigation_deadline is not None:
            deadline = min(deadline or disc._investigation_deadline, disc._investigation_deadline)
        review_budget = deadline
        own_deadline = deadline is not None and deadline == review_seconds_end
        # phase_slices: review gets its share of what is left, so the chain rounds
        # after it are not starved; an explicit capture_review_seconds still binds.
        deadline = disc._queue.deadline_for("capture_review", deadline)
        disc._instr.phases.set_budget("capture_review", disc._budget_left(deadline))
        # engagement.review_overlap: when that share would stop a model-bound review
        # short of its own deadline, the review keeps going in the background while
        # the request-bound phases below send theirs, and is drained before the retry
        # rounds (harness/run_queue.py, ReviewOverlap). Otherwise it runs inline.
        if (deadline is not None
                and (review_budget is None or deadline < review_budget)
                and run_queue.review_overlap_enabled(self.config)
                and run_queue.review_uses_model(self)):
            review_outcome.name_deadline(args.run_context, own=own_deadline)
            return deadline, await self._worklist_review_overlap(
                args, disc, legs, deadline, review_budget, main_limit, review_groups)
        review_outcome.name_deadline(args.run_context, own=own_deadline and deadline == review_budget)
        await review_captured_exchanges(
            self, disc.state, legs._all_captured, run_context=args.run_context,
            seen=disc._reviewed_captures, errors=disc._errors, stats=disc._review_stats,
            max_reviews=main_limit, deadline=deadline,
            groups=review_groups, **disc._review_kwargs)
        disc._journal_phase("review")
        return deadline, None

    async def _worklist_review_overlap(self, args: EngagementArgs, disc: DiscoveryOut, legs: LegsOut,
                                       deadline, review_budget, main_limit, review_groups):
        main_batch = list(legs._all_captured)

        async def _overlap_review(captured, **bounds):
            # This pass's captures share the idle review's limit and content
            # groups; a chain round's captures are their own call.
            main = captured is main_batch
            return await review_captured_exchanges(
                self, disc.state, captured, run_context=args.run_context,
                seen=disc._reviewed_captures, errors=disc._errors, stats=disc._review_stats,
                max_reviews=main_limit if main else self.capture_review_limit,
                groups=review_groups if main else None,
                **bounds, **disc._review_kwargs)

        overlap = run_queue.ReviewOverlap(
            _overlap_review, deadline=review_budget, queue=disc._queue).start(main_batch)
        await overlap.hold(deadline)
        return overlap

    async def _engagement_stage_rounds(self, args: EngagementArgs, disc: DiscoveryOut, wl: WorklistOut) -> RoundsOut:
        """Chain rounds (re-test as a credential a finding leaked) and second-order
        auto-confirmation."""
        rounds_out = RoundsOut()
        disc._instr.phases.begin("chain_rounds")
        await self._rounds_step_chain(args, disc, wl, rounds_out)
        disc._journal_phase("chain")

        disc._instr.phases.begin("second_order")
        await self._rounds_step_second_order(args, disc, wl)
        self._rounds_step_flag_unconfirmable(disc, wl)
        return rounds_out

    async def _rounds_step_chain(self, args: EngagementArgs, disc: DiscoveryOut, wl: WorklistOut,
                                 rounds_out: RoundsOut) -> None:
        """Link findings into escalation edges and composed chains, then re-test as each
        credential a finding leaked, round by round, within the chain-rounds deadline."""
        from harness import chain_linker
        # Milestone C: link findings into escalation edges + composed chains, then
        # walk the closed loop -- re-test AS any credential a finding leaked.
        link = chain_linker.link_findings(disc.state, wl.all_findings, responses=wl._responses)
        rounds_out.chains = list(link["chain_findings"])
        creds, rounds_out.rounds = link["credential_caps"], 0
        seen_ident: set[str] = set()
        _chain_deadline = disc._queue.deadline_for("chain_rounds", disc._investigation_deadline)
        disc._instr.phases.set_budget("chain_rounds", disc._budget_left(_chain_deadline))
        while creds and rounds_out.rounds < args.max_chain_rounds:
            if _chain_deadline is not None and time.monotonic() >= _chain_deadline:
                disc._errors.append({"phase": "chain_rounds",
                                   "error": f"investigation time budget reached: chain round "
                                         f"{rounds_out.rounds + 1} of up to {args.max_chain_rounds} not started"})
                break
            rounds_out.rounds += 1
            derived = await self._rounds_derived_identities(args, creds, seen_ident)
            if len(derived) < 2:
                break
            await self._rounds_chain_round(args, disc, wl, derived, _chain_deadline)
            link = chain_linker.link_findings(disc.state, wl.all_findings, responses=wl._responses)
            rounds_out.chains = list(link["chain_findings"])
            creds = link["credential_caps"]

    async def _rounds_derived_identities(self, args: EngagementArgs, creds, seen_ident: set) -> list:
        """Anonymous plus every leaked credential not tried before that grants access
        (added to `seen_ident`)."""
        from harness import role_crawl
        derived = [role_crawl.RoleSession(role="anonymous", headers={})]
        for c in creds:
            ident = f"{c.get('kind')}@{c.get('source_url')}"
            if ident in seen_ident:
                continue
            if await self._credential_grants_access(c.get("source_url", args.base_url), c.get("headers", {})):
                derived.append(role_crawl.RoleSession(role="derived", headers=c.get("headers", {})))
                seen_ident.add(ident)
        return derived

    async def _rounds_chain_round(self, args: EngagementArgs, disc: DiscoveryOut, wl: WorklistOut,
                                  derived: list, deadline) -> None:
        """One chain round: discover and sweep as the derived identities, review its
        captures, and merge its state, findings and responses into the run's."""
        from harness import engagement_builder
        st2, rc2 = await engagement_builder.build_engagement(
            args.base_url, derived, allowed_hosts=self.allowed_hosts,
            crawl_max_pages=args.discovery_max_pages,
            max_endpoints=disc.discovery_max_endpoints,
            active_discovery=args.active_discovery,
            discovery_max_probes=args.discovery_max_probes, run_context=args.run_context,
            **self._discovery_ffuf_kw(), **self._discovery_recursion_kw())
        outs2, new_findings = await wl._investigate(st2, derived, deadline=deadline)
        _review_round = not (args.stop_on_confirm and any(f.get("confirmed") for f in new_findings))
        _round_in_background = _review_round and wl._overlap is not None and wl._overlap.accepting
        if _review_round and not _round_in_background:
            await review_captured_exchanges(
                self, st2, getattr(rc2, "captured", None), run_context=args.run_context,
                seen=disc._reviewed_captures, errors=disc._errors, stats=disc._review_stats,
                max_reviews=self.capture_review_limit, deadline=wl._review_deadline,
                **disc._review_kwargs)
        wl.outcomes.extend(outs2)
        wl.all_findings.extend(new_findings)
        # Merge the derived-identity state back into the primary state, so
        # the surface + findings reachable ONLY as the leaked credential appear
        # in the final summary/worklist/coverage/report -- not just in a local
        # list. Also feed the re-crawl's responses into credential detection.
        disc.state.merge_from(st2)
        if args.run_context is not None and getattr(disc.state, "client_routes", None) is not None:
            args.run_context.client_routes = disc.state.client_routes
        if _round_in_background:   # reviewed into the merged state, in the background
            wl._overlap.extend(list(getattr(rc2, "captured", None) or []))
        wl._responses.update(wl._responses_from(getattr(rc2, "captured", None)))

    async def _rounds_step_second_order(self, args: EngagementArgs, disc: DiscoveryOut,
                                        wl: WorklistOut) -> None:
        """Second-order auto-confirmation over the findings' and the capture surface's
        (write, read) pairs, when mutating replay is allowed."""
        # Second-order auto-confirmation (V22 SQLi / V17 IDOR): actively run the
        # plant->trigger differential over each composed (A,B) pair. The plant is a
        # mutating write, so this is gated on allow_mutating_replay; inert by
        # default. Confirmed pairs fold in as confirmed findings.
        try:
            import harness.chaining as _chaining
            import harness.second_order as _so
            if run_gate(args.run_context).config.allow_mutating_replay:
                oracles = _SecondOrderOracles(self, args)

                def plantable(url: str) -> bool:
                    # A socket message has fields of its own; a body of ours says nothing to its server.
                    return scope_discovery.is_host_allowed(url, self.allowed_hosts) and not socket_messages.is_message(url)
                _cands = _chaining.second_order_candidates(wl.all_findings)
                _confirmed_so = await _so.auto_confirm_candidates(
                    _cands, confirm_sqli=oracles.confirm_sqli, confirm_idor=oracles.confirm_idor,
                    is_allowed=plantable)
                for cf in _confirmed_so:
                    wl.all_findings.append(cf)
                    disc.state.ingest_findings(cf["url"], "GET", [cf])
                _disc_as_so = _second_order_discovery_pairs(disc, _cands)
                if _disc_as_so:
                    _disc_confirmed = await _so.auto_confirm_candidates(
                        _disc_as_so, confirm_sqli=oracles.confirm_sqli,
                        confirm_idor=oracles.confirm_idor,
                        is_allowed=plantable)
                    for cf in _disc_confirmed:
                        wl.all_findings.append(cf)
                        disc.state.ingest_findings(cf["url"], "GET", [cf])
        except Exception as e:  # boundary: auto-confirm is additive -- never sink the run
            log.warning("investigate_engagement: second-order auto-confirm failed: %s", e)
            disc._errors.append({"phase": "second_order_auto_confirm", "error": f"{type(e).__name__}: {e}"})

    def _rounds_step_flag_unconfirmable(self, disc: DiscoveryOut, wl: WorklistOut) -> None:
        """Flag-only hand-off: an UNCONFIRMED finding whose class has no automated
        leg (and isn't business-logic, which has its own richer hand-off) is
        surfaced as a BLOCKED human-verification task -- reported-not-verified,
        never fabricated as confirmed and never dropped. This is the honest
        disposition for the no-leg classes (V2/V37 and any other)."""
        for f in wl.all_findings:
            if f.get("confirmed"):
                continue
            url = f.get("url") or ""
            vc = f.get("vulnerability_class") or ""
            if not url or not vc:
                continue
            if not disc.state.flag_business_logic(vc, url):
                disc.state.flag_unconfirmable(vc, url)


def _second_order_discovery_pairs(disc: DiscoveryOut, cands: list) -> list[dict]:
    """Discovery-driven chain candidates as second-order SQLi pairs, the finding-based
    pairs left out."""
    import harness.chaining as _chaining
    # Discovery-driven chain candidates: POST-that-stores +
    # GET-that-renders pairs from the raw capture surface, catching
    # chains the finding-based path misses. TYPED ROUTING: each pair is
    # sent to the oracle its kind actually supports, never force-routed
    # to SQLi. auto_confirm_candidates only has the boolean-SQLi and
    # cross-identity oracles; a single-identity write->json-read pair
    # fits the boolean-SQLi differential (as second_order_sqli), while
    # an html-read (stored-XSS) pair is left to the stored_xss leg, not
    # fake-confirmed here. Source the exchanges from the REAL capture
    # store (rc.captured + feature_caps), not the never-populated
    # state.captured_exchanges.
    _all_exchanges = list(getattr(disc.rc, "captured", None) or [])
    try:
        _all_exchanges.extend(disc.feature_caps)
    except NameError:
        pass
    _disc_cands = _chaining.discovery_chain_candidates(_all_exchanges)
    _existing_pairs = {(c["a"].get("url"), c["b"].get("url")) for c in cands}
    _disc_as_so = []
    for dc in _disc_cands:
        if dc.get("kind") != "second_order":
            continue  # stored_xss -> stored_xss leg, not the sqli/idor oracles
        if (dc["write_url"], dc["read_url"]) in _existing_pairs:
            continue
        _disc_as_so.append({
            "signature": "second_order_sqli",
            "kind": "sqli",
            "a": {"url": dc["write_url"], "vulnerability_class": "stored_write",
                  "summary": f"write at {dc['write_url']}"},
            "b": {"url": dc["read_url"], "vulnerability_class": "sqli",
                  "summary": f"read at {dc['read_url']}"},
        })
    return _disc_as_so


class _SecondOrderOracles:
    """The second-order plant and read, sent through the owning run, and the SQLi and
    cross-identity IDOR confirmations built on them."""

    _MARK_FIELDS = ("q", "name", "value", "comment", "data", "note", "subject", "title")

    def __init__(self, orch, args: EngagementArgs) -> None:
        self.orch, self.args = orch, args
        # Plant AS an authenticated attacker/owner (never anonymously),
        # and read AS the appropriate identity -- the planter for the SQLi
        # differential, a DISTINCT identity for the cross-identity IDOR read.
        self.plant_headers, self.other_headers = second_order_identities(args.roles)
        self.plant_send_headers = dict(self.plant_headers)
        self.plant_send_headers.setdefault("Content-Type", "application/json")

    async def plant(self, a_url, marker, case_ref=""):
        import json as _json
        import harness.second_order as _so
        await global_throttle.acquire()
        body = _json.dumps({f: marker for f in self._MARK_FIELDS})
        # The plant travels the owning run's ONE TargetTransport
        # (scope + gate + request budget + evidence, under the run's TLS
        # trust), exactly like the read below -- never a separate
        # verify=False client that bypassed central accounting and trust.
        try:
            out = await _so.send_through_run(
                self.args.run_context, "POST", a_url, allowed_hosts=self.orch.allowed_hosts,
                config=self.orch.config, capability="second_order_plant",
                headers=self.plant_send_headers, body=body, case_ref=case_ref)
        except Exception as e:  # boundary: logged at debug
            log.debug("second_order plant to %s failed: %s", a_url, e)
            return False
        # A failed write is surfaced, not silently swallowed -- the
        # confirmation must not proceed as if the value was stored. A
        # blocked/budget/scope/cancelled outcome (out.ok False) or a non-2xx/3xx
        # status is NOT a successful plant.
        if not (out.ok and out.status is not None and 200 <= out.status < 400):
            log.debug("second_order plant to %s returned %s/%s", a_url,
                      out.outcome, out.status)
            return False
        return True

    async def read(self, b_url, headers=None, case_ref=""):
        import harness.second_order as _so
        await global_throttle.acquire()
        # default the read identity to the PLANTER (so the SQLi differential
        # reads its own stored value back); a cross-identity read passes the
        # other identity explicitly.
        hdrs = self.plant_headers if headers is None else headers
        hdrs = {k: v for k, v in (hdrs or {}).items() if (k or "").lower() != "content-type"}
        # second-order read through the single TargetTransport
        # (this run's when present, else standalone), sharing the plant's
        # case_ref so per-case accounting cannot be sidestepped.
        try:
            out = await _so.send_through_run(
                self.args.run_context, "GET", b_url, allowed_hosts=self.orch.allowed_hosts,
                config=self.orch.config, capability="second_order_read",
                headers=hdrs, case_ref=case_ref)
            # Only the application's own successful answer is a reading: a rate
            # limiter's 429, an error page or a login redirect says nothing about SQL.
            answered = out.ok and out.status is not None and 200 <= out.status < 300
            return (out.body or "") if answered and not intermediary_block(out.body or "") else None
        except Exception:  # boundary: read error = no evidence; the candidate stays unconfirmed, never cleared
            return None

    async def confirm_sqli(self, a_url, b_url):
        import harness.second_order as _so
        # One stable case ref ties the plant and the trigger-read
        # of THIS pair together, so per-case budget/evidence cannot be
        # bypassed by omitting the case identity on either leg.
        cr = f"second_order_sqli:{a_url}=>{b_url}"
        return await _so.confirm_second_order_sqli(
            plant=lambda m: self.plant(a_url, m, case_ref=cr),
            trigger=lambda: self.read(b_url, case_ref=cr))

    async def confirm_idor(self, a_url, b_url):
        import harness.second_order as _so
        if not self.other_headers:
            # No DISTINCT second identity -> a cross-identity read would be a
            # self-comparison. Do not fake-confirm.
            return _so.SecondOrderResult(
                confirmed=False,
                reason="no distinct second identity configured for a cross-identity "
                       "second-order IDOR read (would be a self-comparison)")
        cr = f"second_order_idor:{a_url}=>{b_url}"
        return await _so.confirm_second_order_idor(
            plant=lambda m: self.plant(a_url, m, case_ref=cr),
            read_as_other=lambda: self.read(b_url, self.other_headers, case_ref=cr),
            read_anonymous=lambda: self.read_denied(b_url, case_ref=cr),
            entitled=self._other_entitled(b_url))

    async def read_denied(self, b_url, case_ref=""):
        """The read without a credential: its text, "" when it was refused, None when
        it was not answered (never sent, or a rate limiter)."""
        import harness.second_order as _so
        await global_throttle.acquire()
        try:
            out = await _so.send_through_run(
                self.args.run_context, "GET", b_url, allowed_hosts=self.orch.allowed_hosts,
                config=self.orch.config, capability="second_order_read", headers={}, case_ref=case_ref)
        except Exception:  # boundary: no control, so nothing confirms
            return None
        if not out.ok or out.status is None or throttled(out.status):
            return None
        return (out.body or "") if 200 <= out.status < 300 else ""

    def _other_entitled(self, b_url) -> bool | None:
        """What the declared ownership says about the second identity reading `b_url`."""
        import harness.principals as _pr
        from harness.validators.cross_identity_fields import _principal_for
        ledger = getattr(self.orch.validator_registry, "ownership", None)
        role = next((r for r in self.args.roles or [] if dict(getattr(r, "headers", None) or {})
                     == self.other_headers), None)
        if ledger is None or role is None:
            return None
        principal = _principal_for({"name": role.principal_id(), "role": role.role})
        run_id = getattr(self.args.run_context, "run_id", "") or ""
        decision = ledger.authorization(principal, _pr.object_reference(b_url, run_id=run_id), "GET")
        if decision == _pr.AuthzDecision.UNAUTHORIZED and not principal.provisional:
            return False
        return True if decision == _pr.AuthzDecision.AUTHORIZED else None
