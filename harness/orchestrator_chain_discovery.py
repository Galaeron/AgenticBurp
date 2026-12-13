"""orchestrator_chain_discovery.py -- Stage 1 of investigate_engagement: setup and discovery.

ARC-9 split of the old 2,600-line `investigate_engagement`: the body moved verbatim, cut at
top-level statements. The stage takes the outputs it reads as typed parameters and returns its own output
(orchestrator_chain_stages.py, refactor item 3)."""
from __future__ import annotations

import time

# FR-6: need the module too (the driver scope reads its ambient run) -- aliased because
# investigate_engagement and several methods have a `run_context` parameter that would shadow it.
from harness.orchestrator_chain_stages import DiscoveryOut, EngagementArgs
from harness import run_context as _run_context_mod
from harness import run_journal
from harness.execution_registry import ExecutionRegistry
from harness.models import HttpExchange
from harness.orchestrator_helpers import log


class ChainDiscoveryMixin:
    async def _engagement_stage_discovery(self, args: EngagementArgs) -> DiscoveryOut:
        """Setup and discovery: the run's clocks, instrumentation, journal, discovery, operator
        declarations, retry/final-pass ledgers and review-stats seeds. Leaves everything the
        later stages read on `ns`."""
        disc = DiscoveryOut()
        disc.discovery_max_endpoints = args.discovery_max_endpoints
        disc.objective_task = args.objective_task
        # SEC-1: a cloud-suffixed model in any slot, without
        # ollama.allow_cloud_models, refuses the run here, before any model call.
        from harness import model_egress
        model_egress.refuse_cloud_models(
            self.config, model_egress.agent_models_of(getattr(self, "agent_manager", None)))
        from harness import engagement_builder
        from harness import worklist_investigator
        from harness import chain_linker
        # LB-6: a runner declares its objective on the RunContext it owns; an
        # explicit `objective_task` argument still takes precedence.
        if disc.objective_task is None and args.run_context is not None:
            disc.objective_task = getattr(args.run_context, "objective_task", None)
        from harness import role_crawl
        from harness.instrumentation import RunInstrumentation
        from harness.assessment_health import new_review_stats
        # Stage reservations: the coverage drive runs last, so withhold its share of
        # the one run ceiling from every earlier stage (released just before the
        # drive), and bound the investigation stages by wall-clock time.
        disc._investigation_deadline = (time.monotonic() + self.investigation_seconds
                                      if self.investigation_seconds > 0 else None)
        if disc.discovery_max_endpoints is None:
            disc.discovery_max_endpoints = (self.config.get("engagement") or {}).get(
                "discovery_max_endpoints", 0)
        disc.discovery_max_endpoints = max(0, int(disc.discovery_max_endpoints or 0))
        # Crawl loop (all off by default): per-principal crawls, route feedback with
        # re-crawl rounds, and per-phase time-slices of the deadline above.
        from harness.phase_schedule import PhaseSchedule
        from harness.route_feed import RecrawlConfig, RouteFeed, endpoint_route_keys
        disc._schedule = PhaseSchedule.from_config(self.config, disc._investigation_deadline,
                                                 clock=time.monotonic)

        def _budget_left(deadline):
            """R11-4: a phase's wall-time budget, for phase_timings (None: unbounded)."""
            return None if deadline is None else max(0.0, deadline - time.monotonic())
        disc._budget_left = _budget_left
        disc._recrawl_cfg = RecrawlConfig.from_config(self.config)
        disc._per_principal = bool((self.config.get("engagement") or {}).get("crawl_per_principal", False))
        disc._run_budget = getattr(args.run_context or _run_context_mod.current_run_context(), "budget", None)
        disc._coverage_hold = (disc._run_budget.hold(self.coverage_request_reserve)
                             if self.coverage_request_reserve > 0 and hasattr(disc._run_budget, "hold") else 0)
        # E9: observation only. Each `phases.begin(...)` below closes the previous
        # phase and opens the next; nothing is reordered or skipped by it.
        disc._instr = RunInstrumentation(self, args.run_context or _run_context_mod.current_run_context(),
                                       disc._run_budget)
        # R11-4b: the server reads it from the run when the job is cancelled before
        # this returns, so a cancelled job still reports its phase_timings.
        _instr_run = args.run_context or _run_context_mod.current_run_context()
        if _instr_run is not None:
            try:
                _instr_run.instrumentation = disc._instr
            except Exception:   # a stand-in run object without the slot: observation only
                log.debug("run context takes no instrumentation", exc_info=True)
        # Warn before the run when a local model's context window cannot hold the
        # harness's largest prompt (job 0574e29a0799: Ollama cut 88 prompts). Not
        # instrumentation: it runs either way and asks Ollama, never the target.
        # The report rides in the instrumentation block.
        from harness.instrumentation import ollama_models
        from harness.ollama_client import (context_truncated_count, context_window_error,
                                           run_context_preflight)
        disc._truncated_before = context_truncated_count(self.ollama)
        disc._instr.context_preflight = await run_context_preflight(self.ollama, ollama_models(self))
        disc._instr.phases.begin("discovery")

        # E7: with a journal on the run, each finished unit is written as it completes, and
        # a journal that already holds units for this root job (an interrupted earlier
        # run, or the same run's earlier attempt) is resumed from instead of repeated.
        disc._journal = getattr(args.run_context, "run_journal", None)
        disc._resumed_units = {"discovery": False, "worklist": 0, "review": 0, "coverage_checkpoint": False}

        def _journal_read(read, default):
            """A journal read that fails is a journal with nothing in it: the run goes on."""
            try:
                return read()
            except Exception as e:
                log.warning("investigate_engagement: journal read failed (%s)", type(e).__name__)
                return default
        disc._journal_read = _journal_read

        disc._resuming = disc._journal is not None and _journal_read(disc._journal.has_any, False)

        def _journal_put(unit, payload):
            if disc._journal is None:
                return
            try:
                disc._journal.put(unit, payload)
            except Exception as e:  # losing a unit costs a repeat on resume, never the run
                log.warning("investigate_engagement: journal write of %s failed: %s", unit, e)
        disc._journal_put = _journal_put

        def _journal_phase(name):
            _journal_put(f"phase:{name}", {"finished_at": time.time()})
        disc._journal_phase = _journal_phase

        _stored_discovery = _journal_read(lambda: disc._journal.get("discovery"), None) if disc._resuming else None
        if _stored_discovery is not None:
            try:
                disc.state, disc.rc = run_journal.restore_discovery(_stored_discovery, args.roles)
                # Discovery registers the roles' sessions with the run; restoring it must too.
                engagement_builder.register_role_sessions(args.run_context, args.base_url, args.roles)
                disc._resumed_units["discovery"] = True
            except Exception as e:
                log.warning("investigate_engagement: journaled discovery unusable (%s); "
                            "discovering again", type(e).__name__)
        if not disc._resumed_units["discovery"]:
            # Forms on fetched HTML documents as request templates (form_capture.py).
            _form_templates_cfg = ((self.config.get("engagement") or {})
                                   .get("form_templates") or {})
            disc.state, disc.rc = await engagement_builder.build_engagement(
                args.base_url, args.roles, allowed_hosts=self.allowed_hosts,
                crawl_max_pages=args.discovery_max_pages,
                max_endpoints=disc.discovery_max_endpoints,
                active_discovery=args.active_discovery,
                discovery_max_probes=args.discovery_max_probes, run_context=args.run_context,
                **self._discovery_ffuf_kw(),
                **self._discovery_recursion_kw(),
                **({"per_principal": True} if disc._per_principal else {}),
                **({"seed_exchanges": args.seed_exchanges} if args.seed_exchanges else {}),
                **({"driver_capture_config": self.config["driver_capture"]}
                   if (self.config.get("driver_capture") or {}).get("enabled") else {}),
                **({"form_templates_config": _form_templates_cfg}
                   if _form_templates_cfg.get("enabled") else {}))
            if disc._journal is not None:
                try:
                    _journal_put("discovery", run_journal.discovery_payload(disc.state, disc.rc, args.roles))
                    _journal_phase("discovery")
                except Exception as e:
                    log.warning("investigate_engagement: journaling discovery failed: %s", e)

        # Client-side routes (client_routes.py), built or restored with discovery: the
        # XSS legs load the page route that issued an API call.
        if args.run_context is not None and getattr(disc.state, "client_routes", None) is not None:
            args.run_context.client_routes = disc.state.client_routes

        # I16: the operator's declarations for this engagement, added after discovery
        # (built or restored) so both paths carry them. Malformed entries are left to
        # the readers, which ignore them with a warning (fail closed).
        for _field, _declared in (("protected_paths", args.protected_paths), ("owners", args.owners)):
            if _declared:
                _have = getattr(disc.state, _field)
                _have.extend(entry for entry in _declared if entry not in _have)

        # Units an earlier attempt finished, passed to the phases that skip them. Their
        # findings come back marked `resumed_from`, a confirmation only while its proof
        # still resolves (run_journal.resume_finding).
        disc._worklist_kwargs: dict = {}
        disc._review_kwargs: dict = {}
        disc._review_summary: dict = {}
        if disc._journal is not None:
            _root = disc._journal.root_job_id
            disc._worklist_kwargs = {
                "completed": (_journal_read(lambda: {
                    unit[len("worklist:"):]: run_journal.resume_outcome(payload, _root)
                    for unit, payload in disc._journal.units("worklist:").items()}, {})
                              if disc._resuming else None),
                "on_outcome": lambda key, outcome: _journal_put(f"worklist:{key}", outcome)}
            disc._review_kwargs = {
                "resumed": (_journal_read(lambda: {
                    unit[len("review:"):]: {"findings": [run_journal.resume_finding(f, _root)
                                                         for f in payload.get("findings") or []]}
                    for unit, payload in disc._journal.units("review:").items()}, {})
                            if disc._resuming else None),
                "on_review": lambda key, payload: _journal_put(f"review:{key}", payload),
                "journal_key": disc._journal.exchange_key,
                "summary_out": disc._review_summary}
        # engagement.retry_rounds (off by default): record what every sweep and review
        # settles, so the time left after the coverage drive goes to the work they left.
        from harness import retry_rounds
        disc._retry_cfg = retry_rounds.RetryRoundsConfig.from_config(self.config)
        disc._retry_ledger = None
        disc._retry_report: dict = {"enabled": False}
        if disc._retry_cfg.enabled and disc._investigation_deadline is None:
            disc._retry_report = {"enabled": True, "rounds": [], "stopped_by": "no_deadline"}
        elif disc._retry_cfg.enabled:
            disc._retry_ledger = retry_rounds.RetryLedger()
            disc._worklist_kwargs = disc._retry_ledger.wire(disc._worklist_kwargs)
            disc._review_kwargs["model_failed"] = disc._retry_ledger.review_failed
        # R11-4 engagement.final_pass (off by default): before finalise, the time left
        # goes to the budget-skipped worklist nodes, the drive legs never attempted and
        # the replays the per-endpoint share held (harness/final_pass.py). It needs the
        # retry ledger's record of what each sweep settled; it shares the retry rounds'.
        from harness import final_pass as _final_pass_mod
        disc._final_cfg = _final_pass_mod.FinalPassConfig.from_config(self.config)
        disc._final_ledger = disc._retry_ledger
        disc._final_report: dict = {"enabled": False}
        if disc._final_cfg.enabled and disc._investigation_deadline is None:
            disc._final_report = {"enabled": True, "steps": [], "stopped_by": "no_deadline"}
        elif disc._final_cfg.enabled and disc._final_ledger is None:
            disc._final_ledger = retry_rounds.RetryLedger()
            disc._worklist_kwargs = disc._final_ledger.wire(disc._worklist_kwargs)
        # The shape-driven legs one sweep may attempt: by default no count bound when
        # the run is time-boxed (its deadline bounds them), else 24.
        disc._max_precondition_legs = worklist_investigator.resolve_precondition_legs(
            (self.config.get("engagement") or {}).get("max_precondition_legs"),
            time_boxed=disc._investigation_deadline is not None)

        # Operator/capture supplied shapes (for example the runner's successful
        # login setup exchange) are first-class evidence. They do not trigger new
        # traffic here; they only prevent session-setup forms from disappearing at
        # the discovery boundary before deterministic validators can inspect them.
        # build_engagement now imports these captures with their actual identity
        # and request shape, instead of granting every supplied capture anonymous
        # reachability here.

        # R30: operational failures in the additive phases below are caught so one
        # broken phase can't sink the run -- but they must not vanish silently. Each
        # is recorded here and surfaced in the result as `errors` + `degraded`, so a
        # run that skipped a phase is declared incomplete rather than looking clean.
        disc._errors: list[dict] = [
            {"phase": "discovery", "error": message}
            for message in getattr(disc.rc, "errors", [])
            if not message.startswith("[discovery] used spec ")
        ]
        disc._reviewed_captures: set[str] = set()
        disc._review_stats = new_review_stats()
        disc.workflow_results: list[dict] = []

        # Preserve real request shapes before any worklist leg runs. Full model
        # review is deliberately deferred until after the bounded deterministic
        # precondition sweep below; otherwise a handful of discovery captures can
        # consume the wall-clock budget before a three-request validator runs.
        for _cap in list(getattr(disc.rc, "captured", None) or []):
            try:
                _ex = _cap if isinstance(_cap, HttpExchange) else HttpExchange(**_cap)
                disc.state.record_template(_ex.url, _ex.method, _ex)
            except Exception:
                pass

        # Emit findings for sensitive files discovered during active probing
        # (/.env, /backup/, etc.). WL-05 (E39): a status code alone is only an
        # existence signal. A finding is confirmed only when discovery's record
        # says the 2xx body carried the artifact's content signature; a redirect,
        # an empty or HTML body or an unrecognised type stays an existence-only
        # candidate quoting the real status. A hit with no record (an older
        # producer) is never confirmed.
        from harness.api_surface_discovery import sensitive_file_finding
        _sf_recorded: set[str] = set()
        for sf_record in getattr(disc.rc, "sensitive_file_evidence", None) or []:
            sf_path = str(sf_record.get("path") or "")
            _sf_recorded.add(sf_path)
            disc.state.ingest_findings(f"{args.base_url}{sf_path}", "GET",
                                     [sensitive_file_finding(sf_record)])
        for sf_path in getattr(disc.rc, "sensitive_file_hits", None) or []:
            if sf_path not in _sf_recorded:
                disc.state.ingest_findings(f"{args.base_url}{sf_path}", "GET",
                                         [sensitive_file_finding({"path": sf_path})])

        # Stateful agent-role feature crawling (default off). Drive each role
        # through the app's real workflows and fold the captured, session-bearing
        # exchanges into the surface + content review -- the frontier gap
        # route-guessing can't close (sessions 11/13/15). The submits inside are
        # gated by allow_mutating_replay, so with mutating replay off this reduces
        # to an authenticated read-only walk.
        if self.engagement_feature_crawl:
            try:
                import harness.engagement as _eng
                from harness.safety_gate import get_default_gate as _get_gate
                discovered_paths = [ep.path for ep in disc.rc.endpoints] if disc.rc.endpoints else None
                # ARC-7: the crawl sends only through a run: this one, the enclosing
                # one, or a standalone one closed here.
                _fc_run = args.run_context or _run_context_mod.current_run_context()
                _fc_owned = None
                if _fc_run is None:
                    _fc_owned = _fc_run = _run_context_mod.standalone_context(
                        self.allowed_hosts, config=self.config, active_mode=True)
                try:
                    disc.feature_caps = await engagement_builder.feature_crawl_captures(
                        args.base_url, args.roles, allowed_hosts=self.allowed_hosts,
                        submit_forms=_get_gate().config.allow_mutating_replay,
                        seed_paths=discovered_paths, run_context=_fc_run, errors=disc._errors,
                        **({"per_principal": True} if disc._per_principal else {}))
                finally:
                    if _fc_owned is not None:
                        await _fc_owned.aclose()
                # Make workflow routes and their real request shapes visible to
                # prioritisation. Content-level model review remains deferred.
                for ex in disc.feature_caps:
                    disc.state._ep(ex.method, _eng.normalize_path(ex.url))
                    disc.state.record_template(ex.url, ex.method, ex)
            except Exception as e:  # feature crawl is additive -- never sink the run
                log.warning("investigate_engagement: feature crawl failed: %s", e)
                disc._errors.append({"phase": "feature_crawl", "error": f"{type(e).__name__}: {e}"})

        # E4/E2: the run's one execution registry, made before the header audit so the
        # audit's csp/cors checks are recorded in it and the model-review path (which
        # reads it through run_context) does not run them again for the same route and
        # identity, nor the worklist or the drive any other check.
        disc._exec_registry = getattr(args.run_context, "execution_registry", None)
        if not isinstance(disc._exec_registry, ExecutionRegistry):
            disc._exec_registry = ExecutionRegistry(budget=getattr(args.run_context, "budget", None))
            if args.run_context is not None:
                args.run_context.execution_registry = disc._exec_registry
        return disc
