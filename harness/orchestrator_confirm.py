"""orchestrator_confirm.py -- ConfirmMixin mixin for Orchestrator.

Confirmation/validation: coverage-proof binding, the _validate_findings
fan-out (a short driver over the `_confirm_step_*` steps and the module-level
helpers before ConfirmMixin), and the active-probe / retry-agent entry points.

Split out of orchestrator.py verbatim; `self` state is initialised in
Orchestrator.__init__ and resolved across mixins via the MRO.
"""
from __future__ import annotations

import asyncio
import functools
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from harness import access_control_gate, confirmation_gate, evidence, scope_discovery, store
from harness.coverage_status import leg_of
from harness.execution_registry import ExecutionRegistry
from harness.models import (
    AgentReport,
    HttpExchange,
    ValidationReport,
    ValidationSubmission,
)
from harness.orchestrator_helpers import (
    _CROSS_IDENTITY_REJECT_CAP,
    _split_off_finding,
    gather_sources_first,
    log,
    per_run_gate_config,
)
from harness.validators.base import (
    ValidationResult,
    answers_for_own_class,
    capped_severity,
    mechanism_class_of,
    observed_result_of,
    proof_artifact_kwargs,
    proof_limitation_of,
    proves_finding_class,
)

if TYPE_CHECKING:
    from harness.config_model import Settings


def _fallback_result_binds(result, routed) -> bool:
    """The agent-fallback class binding: a confirmation reached only through the
    producing-agent routing token binds to the finding only when the validator
    reports that same token back (see _validate_findings). A named seam so a
    caller test can prove its removal is detected; there is no bypass flag."""
    tested_class = (result.finding_class or "").strip().lower()
    fallback_label = (routed.vulnerability_class or "").strip().lower()
    return tested_class == fallback_label


class ProbeScopeRefused(PermissionError):
    """A standalone active probe was refused for scope. Its message names
    only the host and the configured scope, so a route may return it verbatim."""


def _require_standalone_probe_scope(url: str, allowed_hosts) -> None:
    """A standalone probe (no owning run) sends requests the model chooses,
    so it needs an explicit scope that covers the probed exchange. Unlike passive
    review, an empty allowed_hosts refuses here instead of admitting any host."""
    from harness import scope_lock
    if scope_lock.host_in_scope(url, allowed_hosts, active_mode=True):
        return
    if not scope_lock.configured_entries(allowed_hosts):
        raise ProbeScopeRefused(
            "active probe refused: no server.allowed_hosts configured; a standalone "
            "probe sends model-chosen requests and fails closed without an explicit scope")
    raise ProbeScopeRefused("active probe refused: " + scope_lock.out_of_scope_reason(url, allowed_hosts))


@dataclass
class _ConfirmCall:
    """One _validate_findings call: its run, the run's execution registry (None when
    the run has none), the ledger owner and what each finding's case is made from."""
    run_context: Any
    registry: ExecutionRegistry | None
    attribution: Any
    template_id: str
    capture_principal: str

    def case_for(self, finding, report, report_index: int, finding_index: int):
        """The finding's test case (its finding_id is set here when it has none)."""
        from harness.categories import canonicalize
        check = canonicalize(finding.vulnerability_class) or (finding.vulnerability_class or "")
        finding_ref = finding.finding_id or evidence._short(
            report.agent, report_index, finding_index, finding.vulnerability_class,
            finding.summary, finding.evidence, finding.suggested_test, finding.basis)
        finding.finding_id = finding_ref
        return evidence.TestCaseRef.make(
            run_id=self.run_context.run_id,
            request_template_id=finding.request_template_id or self.template_id,
            check_id=check, principal_id=finding.principal_id or self.capture_principal or "captured",
            parameter_location=finding.parameter_location,
            parameter_name=finding.parameter_name,
            workflow_state_id=finding.workflow_state_id,
            finding_ref=finding_ref,
        )


@dataclass
class _ConfirmDispatch:
    """The validator jobs of one call, with their plans and (original finding,
    validator, exact case, routed finding), in parallel lists."""
    jobs: list = field(default_factory=list)
    plans: list = field(default_factory=list)
    metas: list = field(default_factory=list)

    def add(self, work, plan, finding, validator, case, routed) -> None:
        if plan is not None and routed is not finding:
            plan = plan.model_copy(update={"finding_class": finding.vulnerability_class})
        self.jobs.append(work)
        self.plans.append(plan)
        self.metas.append((finding, validator, case, routed))


@dataclass
class _ConfirmOutput:
    """What one call returns (its reports and proofs) and the proofs it files apart."""
    output: list[ValidationReport] = field(default_factory=list)
    proofs: list[dict] = field(default_factory=list)
    split_offs: list = field(default_factory=list)  # (proof, validator, source finding, proved class)


def _routed_finding(validator, finding, agent, exchange):
    """The finding the validator is run on: `finding` itself, or a private copy
    labelled with the producing agent when only that label applies; None when
    neither applies. Applicability must survive validators' plan/validate rechecks;
    the copy retains the original evidence and case coordinates."""
    applies = getattr(validator, "applies", None)
    if agent and applies is not None and not applies(finding, exchange):
        candidate = finding.model_copy(deep=True, update={"vulnerability_class": agent})
        if not applies(candidate, exchange):
            return None
        return candidate
    return finding


def _bound_result(result, finding, validator, routed, exchange, out: _ConfirmOutput):
    """The result as this finding's verdict. Results may come from a cache, so the
    shared value is never mutated.

    A result reached via the agent-fallback (`routed` carries the bare
    PRODUCING-AGENT name, e.g. "auth", a routing token, not a claim) confirms this
    finding only when the validator echoes that token back as its finding_class. A
    validator that returns some OTHER hardcoded class naming a sub-check it ran
    (auth_sequence's session_fixation/weak_password/username_enumeration/2fa_bypass)
    could otherwise stamp confirmed=True on a finding it was never about (a
    confirmed username-enumeration result validated an unrelated
    cleartext_transmission finding in 6/30 findings per run). auth_sequence's own
    dispatch also declines an unrelated check (AuthSequenceValidator._which_checks).

    A confirmation is this finding's proof only when the validator's mechanism is
    the finding's class. A leg routed here by path or response evidence (the
    .well-known probe, the exposure oracle) that proved something else leaves this
    finding's verdict open; its proof is filed as a finding of the class it does
    prove (`out.split_offs`). An observation never confirms a vulnerability class."""
    from dataclasses import replace
    if routed is not finding:
        if result.confirmed and not _fallback_result_binds(result, routed):
            result = replace(
                result, status="skipped",
                finding_class=finding.vulnerability_class,
                summary=(
                    f"{result.validator} confirmed {result.finding_class!r} via the "
                    f"agent-fallback route (producing agent {routed.vulnerability_class!r}), "
                    f"which does not match this finding's own class "
                    f"{finding.vulnerability_class!r} -- not treated as confirmation of "
                    f"this finding."),
            )
        else:
            result = replace(result, finding_class=finding.vulnerability_class)
    judged = finding if answers_for_own_class(validator, finding) else routed
    if judged is not routed and not result.confirmed and not proves_finding_class(validator, result, finding, exchange):
        result = replace(result, status="skipped", control_outcome="", confidence=0.0)   # another class's negative
    if result.confirmed and not proves_finding_class(validator, result, judged, exchange):
        proved_class = mechanism_class_of(validator, result)
        out.split_offs.append((result, validator, finding, proved_class))
        result = replace(
            result, status="skipped", confidence=0.0,
            finding_class=finding.vulnerability_class,
            summary=(f"{result.validator} proved {proved_class!r}, not this finding's "
                     f"class {finding.vulnerability_class!r}; filed as its own "
                     f"{proved_class!r} finding ({result.summary})"))
    return result


async def _persist_plan_submission(exchange, result, plan, finding) -> None:
    """Persist the validator's plan and record the result against it, with the input it
    tested and what its control said."""
    if plan is not None and not await asyncio.to_thread(
            store.persist_test_plans, exchange, [plan]):
        # The plan id is already stored for another capture of this
        # request (one that differs only in a cache-buster parameter):
        # that row holds its own result; this capture's proof record
        # is kept, and no submission is bound to a foreign capture.
        return
    if plan is None:
        return
    # One confirmation policy (store.capability_can_confirm): a plan
    # whose capability cannot confirm (CSP/header and recon
    # validators) records what it saw as an observation. The proof
    # record is unchanged; the accounting labels it hardening
    # or reconnaissance, so submitting confirmed=True here only
    # produced a refusal warning per result.
    observed = bool(result.confirmed) and not store.capability_can_confirm(plan.capability)
    submission = ValidationSubmission(
        plan_id=plan.id,
        status="observed" if observed else result.status,
        confidence=result.confidence,
        confirmed=result.confirmed and not observed,
        summary=f"observation: {result.summary}" if observed else result.summary,
        evidence=result.evidence or result.raw_output,
        executor=f"{plan.execution_plane}:{plan.capability}",
        source_exchange_hash=plan.source_exchange_hash,
    )
    tested = [leg_of(result, method=getattr(exchange, "method", ""), parameter=getattr(finding, "parameter_name", ""),
                     location=getattr(finding, "parameter_location", ""),
                     principal_id=getattr(finding, "principal_id", ""))]
    ok, reason = await asyncio.to_thread(store.persist_validation_submission, submission, tested=tested)
    if not ok:
        log.warning(
            "failed to persist local-tool validation result for plan %s: %s",
            plan.id, reason
        )


def _downgrade_cross_identity_rejects(results, metas) -> None:
    """Deterministic cross-identity REJECT -> downgrade. A validator normally may only
    CONFIRM, never lower a finding -- but an ACTIVE cross-identity probe that showed
    every other identity and the anon baseline were denied is direct, non-LLM evidence
    the single-exchange access-control hypothesis is false, exactly like
    access_control_gate's denial rule. Confidence and severity are capped so the guess
    stops reading as actionable, while it is kept (at low) for audit.

    cross_identity_validator returns status="not_confirmed" for THREE outcomes -- a
    genuine control-held reject, an ownership-authorized observation, and a BFLA
    reached-but-unproven observation. Only the first is a refutation;
    control_outcome=="control_held" is the discriminator (getattr for older/foreign
    ValidationResult instances that predate the field)."""
    for result, meta in zip(results, metas):
        finding, validator, _case, routed = meta
        if routed is not finding and answers_for_own_class(validator, finding) \
                and not access_control_gate._is_access_control_class(finding.vulnerability_class):
            continue   # tested as the producing agent's class, not as the finding's own
        if (not isinstance(result, Exception)
                and result.validator == "cross_identity"
                and result.status == "not_confirmed"
                and getattr(result, "control_outcome", "") == "control_held"
                and not finding.confirmed
                and finding.confidence > _CROSS_IDENTITY_REJECT_CAP):
            finding.original_confidence = finding.confidence
            finding.confidence = _CROSS_IDENTITY_REJECT_CAP
            if finding.severity not in ("info", "low"):
                finding.severity = "low"
            finding.review_verdict = "downgraded"
            finding.review_note = (finding.review_note or "") + (
                " " if finding.review_note else "") + (
                "Cross-identity probe: access correctly restricted (every configured other "
                "identity and the anonymous baseline were denied), so this single-exchange "
                "access-control claim is not demonstrated.")


def _publish_step(specialty: str, step, run_id: str) -> None:
    """One iterative-agent step on the live activity feed."""
    from harness import activity_feed
    activity_feed.publish(
        "iterative_step",
        f"{specialty} step {step.n}: {step.action.get('action', '?')} -> "
        f"{step.response_status if step.response_status is not None else (step.blocked or '-')}",
        agent=f"iterative:{specialty}",
        level="warn" if step.blocked else "info",
        detail={"n": step.n, "status": step.response_status},
        run_id=run_id)


class ConfirmMixin:
    # Set by Orchestrator.__init__ or another mixin; declared so mypy checks
    # their reads here (a misspelt settings key is an error).
    settings: Settings
    config: dict
    allowed_hosts: list[str]
    validator_registry: Any
    agent_manager: Any
    effort_budget: Any
    iterative_agent_enabled: Any
    iterative_agent_max_steps: Any
    max_body_chars: Any
    ollama: Any
    retry_budget_policy: Any
    _experiment_catalog: Any
    _has_actionable_finding: Any
    reasoning_model: Any

    async def get_run_derived_live_markers(self) -> frozenset[str] | None:
        """The run-derived confirmation-trust-tier override.

        Off unless `leg_self_test.enabled` is set in config -- the static
        LIVE_VERIFIED_MARKERS table (finding_triage.py) stays the offline
        default for every run that doesn't opt in, so this changes nothing
        for the harness's existing default configuration or test suite.

        When enabled, runs harness.leg_self_test.run_self_test() (fires each
        active confirmation leg against the owned loopback fixture and its
        paired negative control -- see that module) AT MOST ONCE per
        Orchestrator instance, cached on `self`, and returns the resulting
        frozenset. That frozenset is meant to be passed straight through as
        `live_verified_markers` to finding_triage.leg_tier() /
        confirmation_gate.apply_confirmation_suppression(): a class not in
        it is never treated as "live" this run, only "provisional" (capped at medium) --
        DEMOTION only, never promotion beyond what confirmation_gate already
        allows for an explicit override.

        FAIL-SAFE: any exception out of the self-test (fixture wouldn't
        start, an import failed, anything) is swallowed and produces an
        EMPTY frozenset -- "could not measure" demotes every confirmable
        class to provisional this run, it never falls back to trusting the
        static table while claiming to be run-derived.

        The per-case report (`run_self_test(report_out=...)`) is kept on
        `self.leg_self_test_report`, so a class left out because its tool is
        unavailable says so; it never changes the markers."""
        if not self.settings.leg_self_test.enabled:
            return None  # override absent -- confirmation_gate uses its static offline default
        cached = getattr(self, "_leg_self_test_cache", None)
        if cached is not None:
            return cached
        from harness import leg_self_test
        report: dict = {}
        try:
            markers = await asyncio.to_thread(leg_self_test.run_self_test, report_out=report)
        except Exception:  # boundary: logged
            log.warning(
                "leg self-test crashed this run -- every confirmable class "
                "falls back to provisional (fail-safe)", exc_info=True)
            markers = frozenset()
        self.leg_self_test_report = report
        for marker, entry in sorted(report.items()):
            if entry.get("status") == "unavailable":
                log.info("leg self-test: %s left provisional this run -- %s",
                         marker, entry.get("reason") or "unavailable")
        self._leg_self_test_cache = markers
        return markers

    async def _oracle_gate(self, finding, exchange, *, routing_finding=None, run_context=None) -> None:
        """P0.1-WIRE: run the deterministic verification oracle over a just-
        confirmed finding, behind config `oracle.enabled` (default false).

        Three operating modes, controlled by the `oracle` config section:

        1. `enabled=false, safe_passive_default=false` (old default): stamps
           the finding as a candidate WITHOUT any probe -- pure bookkeeping.
        2. `enabled=false, safe_passive_default=true` (new safe default): runs
           the oracle ONLY for validators with `active=False` (no live traffic).
           Pure re-analysis of the already-captured exchange; safe to ship ON.
        3. `enabled=true`: full oracle -- all applicable validators, including
           active ones (3x+ probes per finding). Must be explicitly opted in.
        4. `enabled=false, read_only_default=true` (VG-8): runs the oracle only
           for validators whose declared effects are read-only (VG-2 labels).

        `run_context` is the run that confirmed the finding: the re-runs send through it."""
        from harness import oracle_framework
        cfg = self.settings.oracle
        enabled = cfg.enabled
        safe_passive_default = cfg.safe_passive_default
        read_only_default = cfg.read_only_default

        if not enabled and not safe_passive_default and not read_only_default:
            oracle_framework.stamp_finding(finding, None)
            return

        n_required = cfg.n_required or 3
        registry = oracle_framework.OracleRegistry(
            self.validator_registry, n_required=n_required, run_context=run_context)

        oracle_finding = routing_finding if routing_finding is not None else finding
        if enabled:
            capsule = await registry.verify(oracle_finding, exchange)
        elif read_only_default:
            # VG-8 (owner decision 2026-12-08): re-run only read-only checks.
            oracle = registry.oracle_for(oracle_finding, exchange, read_only=True)
            capsule = await oracle.run(oracle_finding, exchange) if oracle is not None else None
        else:
            # safe_passive_default: passive-only oracle, zero new requests
            oracle = registry.oracle_for(oracle_finding, exchange, passive_only=True)
            capsule = await oracle.run(oracle_finding, exchange) if oracle is not None else None

        oracle_framework.stamp_finding(finding, capsule)

    def _standalone_probe_gate(self):
        """A SafetyGate of this probe's own -- never the process-wide default
        gate, whose policy is frozen at startup (it misses the /settings
        active_enabled toggle) and whose audit log and per-finding mutation counts
        every standalone probe shared. The validators policy with the LIVE
        active_enabled, scoped to this orchestrator's hosts (as RunContext.create
        folds them)."""
        from harness.safety_gate import SafetyGate, SafetyGateConfig
        from harness.target_request_policy import TargetRequestPolicy
        validators = self.settings.validators
        registry = getattr(self, "validator_registry", None)
        if registry is not None:
            validators = validators.model_copy(update={
                "active_enabled": getattr(registry, "active_enabled", validators.active_enabled)})
        return SafetyGate(SafetyGateConfig.from_settings(
            validators, allowed_hosts=self.allowed_hosts,
            target_policy=TargetRequestPolicy.from_config(self.settings)))

    async def run_active_probe(
        self,
        exchange: HttpExchange,
        hypothesis: str,
        specialty: str,
        *,
        model: str = "",
        step_budget: int | None = None,
        on_step=None,
        run_context=None,
        deadline: float | None = None,
        facts: list[str] | None = None,
    ) -> dict:
        """Drive the iterative agent (F4) against one captured exchange, then integrate its
        result through F2 (pivot_memory): hold the findings as unconfirmed, build
        independent-verification plans, remember them, and combine + pivot over the host's
        history. Returns both the raw iterative result and the integration outcome.

        Off unless iterative_agent.enabled is set in config -- a fundamentally more active
        mode than the passive pipeline. Mutating steps remain gated by the safety gate on
        top of that flag; scope is enforced against allowed_hosts inside the agent.
        `deadline` (a time.monotonic() value) is the owning run's: the agent's model-retry
        waits stop short of it. `facts`: what the run knows on this endpoint (run_knowledge)."""
        if not self.iterative_agent_enabled:
            raise RuntimeError(
                "iterative agent is disabled (set iterative_agent.enabled in config.yaml)")

        from harness import (backup_models, iterative_workers, pivot_memory, planted_secrets, prompt_budget,
                             run_steering, web_search)
        from harness.iterative_agent import IterativeAgent

        # Phase 4 cloud-coordinator seam: the iterative agent's reasoning runs on
        # the cloud model when the seam is toggled on (else local).
        chosen_model = model or self.reasoning_model()
        effective_budget = step_budget or self.iterative_agent_max_steps
        probe_ctx, owned_ctx = self._probe_context(exchange, run_context, effective_budget)
        _ia_cfg = self.settings.iterative_agent
        async def experiment_handoff(action):
            async with iterative_workers.proof():
                return await self._handoff_experiment(action, probe_ctx)
        agent = IterativeAgent(
            self.ollama, chosen_model, self.allowed_hosts,
            max_steps=self.iterative_agent_max_steps, run_context=probe_ctx,
            experiment_handoff=experiment_handoff,
            experiment_catalog=lambda: self._experiment_catalog(probe_ctx),
            model_error_retries=_ia_cfg.model_error_retries, deadline=deadline,
            history_window=_ia_cfg.history_window,
            # The window the passive agents fit to.
            prompt_budget=prompt_budget.for_run(self.config),
        )
        agent.facts, agent.search = list(facts or []), web_search.for_run(self.settings, probe_ctx)

        # Each step goes to the live feed (V1) and to a caller-supplied on_step.
        def _feed_step(step) -> None:
            _publish_step(specialty, step, getattr(probe_ctx, "run_id", "") or "")
            if on_step is not None:
                on_step(step)

        try:
            with (backup_models.watch() as switches,
                  run_steering.agent_at_work(probe_ctx, exchange, specialty) as agent.steer):
                result = await agent.run(exchange, hypothesis, specialty, step_budget=effective_budget,
                                         effort_budget=self.effort_budget, on_step=_feed_step)
            chosen_model = backup_models.label(chosen_model, switches)
            async def _review(findings, plans):
                await self._review_iterative_findings(
                    exchange, specialty, findings, plans, model=chosen_model,
                    run_context=probe_ctx)
            async with iterative_workers.proof():
                outcome = await pivot_memory.integrate(result, exchange, model=chosen_model, review=_review,
                                                       run_id=getattr(run_context, "run_id", "") or "")
                if proven := await planted_secrets.settle(self, probe_ctx, exchange):
                    outcome.held_findings += proven
            return {"iterative_result": result.to_dict(), "integration": outcome.to_dict()}
        finally:
            # Close ONLY a context this call owns (the standalone probe).
            # A context borrowed from an engagement is never closed here -- its
            # lifetime belongs to investigate_engagement.
            if owned_ctx is not None:
                await owned_ctx.aclose()

    def _probe_context(self, exchange, run_context, effective_budget):
        """(the run the probe sends through, the context this call owns or None).

        The probe must spend the OWNING run's budget and travel its ONE
        TargetTransport. Inside an engagement, run_context is the engagement's
        (passed by investigate_engagement), and the agent borrows it. A
        standalone probe (e.g. the /active-probe endpoint, which passes no
        run_context) owns ONE properly-configured context for the WHOLE probe,
        with an explicit request ceiling, closed by run_active_probe -- never
        a throwaway per-send client that escapes all accounting.
        The ceiling defaults to a generous multiple of the step budget
        (each step issues at most one send) and is overridable via
        config iterative_agent.max_requests."""
        from harness.run_context import standalone_context
        if run_context is not None:
            return run_context, None
        # No owning run means no run scope to inherit; refuse before
        # building the context or calling the model.
        _require_standalone_probe_scope(exchange.url, self.allowed_hosts)
        _cfg_max = self.settings.iterative_agent.max_requests
        ceiling = effective_budget * 2 + 10 if _cfg_max is None else _cfg_max
        if isinstance(ceiling, bool) or not isinstance(ceiling, int) or ceiling < 0:
            raise ValueError("iterative_agent.max_requests must be a nonnegative integer")
        owned_ctx = standalone_context(self.allowed_hosts, config=self.config,
                                       gate=self._standalone_probe_gate(), active_mode=True,
                                       max_requests=ceiling)
        return owned_ctx, owned_ctx

    async def _review_iterative_findings(self, exchange, specialty, findings, plans, *,
                                         model="", run_context=None) -> dict:
        """Review and plan an iterative agent's held findings before they persist.

        The worklist path folded these findings into the graph as bare
        `candidate` rows: no validator ran on them, no case, no review verdict
        (the 8h Juice Shop run's login "Authentication Bypass / SQL Injection"
        findings). Their plans are dispatched here in priority order within the
        plan-dispatch cap; a finding with no plan gets the normal agent-routed
        validation, as analyze() gives every finding. The confirmation gate then
        sets each finding's review verdict from what actually ran. All sends go
        through _validate_findings, so scope, safety gate and mutating ceilings
        apply unchanged."""
        from harness import confirmation_gate, plan_dispatch
        report = AgentReport(agent=specialty, model=model or "iterative", findings=list(findings))
        validation_reports: list = []
        batch = [report]
        summary = await plan_dispatch.dispatch_plans(
            self, exchange, plans, batch, validation_reports, run_context=run_context)
        planned = {p.finding_class for p in plans}
        unplanned = [f for f in findings if f.vulnerability_class not in planned]
        cases = dict(summary.get("cases") or {})
        if unplanned:
            extra = [AgentReport(agent=specialty, model=report.model, findings=unplanned)]
            more, proofs = await self._validate_findings(exchange, extra, run_context=run_context)
            batch.extend(extra[1:])
            validation_reports.extend(more)
            for proof in proofs:
                if proof.get("finding_ref") and proof.get("case_id"):
                    cases.setdefault(proof["finding_ref"], proof["case_id"])
        for f in findings:
            if not f.case_id and f.finding_id in cases:
                f.case_id = cases[f.finding_id]
        # A proof of another class than the finding it was routed for was
        # filed by _validate_findings as its own confirmed finding, in a report
        # appended to the batch. `findings` is the held list the caller persists
        # after this review (pivot_memory.integrate), so the filed finding is
        # stored with its proof instead of leaving that proof without a finding.
        findings.extend(f for r in batch[1:] for f in r.findings)
        confirmation_gate.apply_confirmation_suppression(
            batch, validation_reports,
            live_verified_markers=await self.get_run_derived_live_markers(),
            config=getattr(self, "config", {}), run_id=getattr(run_context, "run_id", "") or "")
        return summary

    async def run_retry_agents(
        self,
        exchange: HttpExchange,
        agent_class: str,
        *,
        policy_overrides: dict | None = None,
        granted_tokens: int | None = None,
        prior_context: str = "",
    ) -> dict:
        """F5 retry loop: re-dispatch the SAME specialist agent on one exchange
        up to the per-vulnerability policy's cap, stopping as soon as it produces
        an actionable finding. Distinct from adaptive_respin, which spins a
        DIFFERENT agent; this spins the same one (the tester's "give this
        vulnerability N more tries" knob).

        Bounded by the PerVulnSpend tracker: max_retries, max_agents, an optional
        per-vuln token cap, an optional allocator-granted sub-cap, AND the global
        effort budget -- the loop stops the moment any of them says no. Every
        round's real token cost (measured from the ledger delta) is charged to
        the per-vuln spend so the caps mean tokens, not just call counts."""
        from harness import resource_governor
        if agent_class not in self.agent_manager.agents:
            raise ValueError(f"unknown agent class {agent_class!r}")

        policy = self.retry_budget_policy.merged_with(policy_overrides)
        spend = resource_governor.PerVulnSpend(
            policy=policy, global_budget=self.effort_budget, granted_tokens=granted_tokens)

        rounds: list[dict] = []
        all_reports: list[AgentReport] = []
        stop_reason = ""
        while True:
            ok, reason = spend.can_start_round(planned_agents=1)
            if not ok:
                stop_reason = reason
                break
            before = self.effort_budget.spent
            reports = await self.agent_manager.run_multiple_agents(
                [agent_class], exchange, self.max_body_chars, prior_context, self.effort_budget)
            spent = max(0, self.effort_budget.spent - before)
            found = self._has_actionable_finding(reports)
            spend.record_round(agents_run=1, tokens_spent=spent, found=found)
            all_reports.extend(reports)
            rounds.append({
                "pass": spend.passes_used, "tokens": spent, "found": found,
                "findings": [f.model_dump() for r in reports for f in r.findings],
            })
            if found and policy.stop_on_found:
                stop_reason = "actionable finding produced"
                break

        best = max((f for r in all_reports for f in r.findings),
                   key=lambda f: f.confidence, default=None)
        return {
            "agent_class": agent_class,
            "stop_reason": stop_reason,
            "found": spend.found,
            "spend": spend.to_dict(),
            "rounds": rounds,
            "best_finding": best.model_dump() if best else None,
        }

    def _coverage_case(self, *, identity: str, check, exchange, case_key=None, run_context=None):
        """The case a coverage-driven leg runs for, built before its sends so the
        leg's exchanges are recorded under it (bind_case)."""
        _template_id = evidence._short(
            (exchange.method or "").upper(), exchange.url or "", exchange.request_body or "")
        from harness.categories import canonicalize as _canon
        check_id = check.id or _canon(check.vulnerability_class) or (check.vulnerability_class or "")
        ck = case_key
        if run_context is None:
            from harness.run_context import RunContext
            run_context = RunContext.create(
                config=self.config, allowed_hosts=self.allowed_hosts)
        return evidence.TestCaseRef.make(
            run_id=run_context.run_id, request_template_id=_template_id, check_id=check_id,
            principal_id=identity or "",
            parameter_location=(ck.parameter_location if ck else ""),
            parameter_name=(ck.case_parameter_name() if ck else ""),
            workflow_state_id=(ck.workflow_state_id if ck else ""))

    async def _coverage_proof(self, *, identity: str, check, exchange,
                              result, case_key=None, run_context=None, case=None) -> tuple[str, str]:
        """Build and persist a case-bound ProofRecord for a coverage-DRIVEN leg
        result, so a coverage-driven confirmation is evidence with a
        stable case id -- the same case contract the captured-exchange path uses --
        instead of only a matrix cell. The case coordinates carry the concrete
        parameter (`case_key`) when the driver fanned out to one, else the
        endpoint/no-parameter case. Returns (proof_id, case_id), or ("","") if the
        proof could not be persisted. Best-effort: coverage is a report layer and
        never sinks the run."""
        try:
            if case is None:
                case = self._coverage_case(identity=identity, check=check, exchange=exchange,
                                           case_key=case_key, run_context=run_context)
            pr = evidence.ProofRecord.from_validation_result(
                case=case, validator=result.validator,
                validator_version=getattr(result, "version", "") or "",
                status=result.status, confirmed=result.confirmed,
                observed_result=observed_result_of(result),
                limitation=proof_limitation_of(result),
                **proof_artifact_kwargs(result, getattr(exchange, "url", "") or ""))
            ok, reason = await asyncio.to_thread(store.persist_proof_record, pr)
            if ok:
                return pr.proof_id, case.case_id
            log.warning("failed to persist coverage proof for %s: %s", result.validator, reason)
        except Exception as e:  # boundary: proof bookkeeping must never break coverage
            # Surfaced at WARNING, not debug: a confirmed finding whose proof
            # record silently fails to persist is exactly the "confirmation
            # without a proof record" integrity gap the project already tracks,
            # and a debug line is invisible on the default log level.
            log.warning("coverage proof bookkeeping failed (proof record NOT persisted): %s", e)
        return "", ""

    async def _persist_confirmation_proof(
        self, *, case, validator_name: str, status: str, confirmed: bool,
        finding_ref: str, ledger_summary: str, ledger_data: dict,
        validator_version: str = "", observed_result: str = "",
        expected_invariant: str = "", proof_artifacts: dict | None = None,
        limitation: str = "", run_id: str = "", attribution=None,
    ) -> tuple[bool, dict | None, str]:
        """Shared proof+ledger persistence.

        The ONE place a case-bound ProofRecord is built/persisted
        (store.persist_proof_record) and the matching evidence_ledger
        VALIDATION_DECISION is emitted, so every confirmation call site --
        PASS1's _validate_findings below, AND PASS2's engagement graph loop
        (orchestrator_chain.py::_apply) -- reuses the SAME mechanism instead of
        a second, divergent implementation (no second ledger).

        Returns (ok, proof.to_dict() or None, reason). Read-only w.r.t.
        verdict/severity/scope/gate: this only ever adds a durable record. The
        ledger emit is best-effort and never raises (matches
        _validate_findings' original discipline for this call); a proof
        persistence failure DOES propagate to the caller (ok=False, or an
        exception from a malformed case/ProofRecord), exactly as
        _validate_findings' own try/except around this step already expects.

        `proof_artifacts` (validators.base.proof_artifact_kwargs) carries the
        executed baseline/attack/control exchange ids a migrated validator
        named; without it the proof stays legacy (a candidate, never counted).
        """
        from harness import evidence_ledger
        try:
            evidence_ledger.emit(
                evidence_ledger.EventType.VALIDATION_DECISION, finding_ref,
                ledger_summary, data=ledger_data,
                provenance=evidence_ledger.Provenance.capture(
                    config=getattr(self, "config", {})),
                case_ref=case.case_id, run_id=run_id, attribution=attribution)
        except Exception:  # boundary: evidence-ledger bookkeeping; never changes the verdict
            pass
        pr = evidence.ProofRecord.from_validation_result(
            case=case, validator=validator_name, validator_version=validator_version,
            status=status, confirmed=confirmed, observed_result=observed_result,
            expected_invariant=expected_invariant, limitation=limitation,
            **(proof_artifacts or {}))
        ok, reason = await asyncio.to_thread(store.persist_proof_record, pr)
        if ok:
            return True, pr.to_dict(), reason
        return False, None, reason

    # Names scoped for the reproduction-replay determinism gate. A
    # single successful observation can confirm one of these active legs; a
    # flaky one-shot confirmation would not reproduce, inflating precision.
    _CONFIRM_REPLAY_SCOPE = frozenset({"ssrf", "ssti", "command_injection"})

    async def _maybe_replay(self, validator, finding, exchange):
        """Optional determinism gate wrapping validator.validate().

        DEFAULT OFF (self.confirm_replay false, or not set on this instance):
        awaits validate() exactly ONCE and returns that result object
        UNCHANGED -- byte-for-byte identical to calling validator.validate()
        directly. This is the common/shipped path.

        When confirm_replay is on AND validator.name is in the scoped set
        AND the first attempt confirmed, awaits validate() a SECOND time (via
        the same validate() path, so scope lock / global_throttle / safety
        gate budget / allow_mutating_replay the leg already enforces still
        apply -- no hand-rolled re-send). If the second run agrees
        (confirmed), the original (first) confirmed result is returned
        unchanged. If it disagrees, a downgraded ValidationResult (confirmed
        False, status "not_confirmed") is returned instead -- this is NOT a
        new downgrade mechanism, it simply means the finding never gets
        the confirm_finding call at the call site, so
        confirmation_gate routes it through the existing provisional/unproven
        path exactly as it would any other not-confirmed active leg.
        """
        first = await validator.validate(finding, exchange)
        if not getattr(self, "confirm_replay", False):
            return first
        if getattr(validator, "name", None) not in self._CONFIRM_REPLAY_SCOPE:
            return first
        if not first.confirmed:
            return first
        second = await validator.validate(finding, exchange)
        if second.confirmed:
            return first
        # Disagreement: downgrade. Let the existing provisional/unproven path
        # (confirmation_gate) handle this finding from here -- no new
        # mechanism, just a not-confirmed result like any other.
        note = "replay disagreed: second confirmation attempt did not reproduce"
        summary = (first.summary or "") + ((" " + note) if first.summary else note)
        return ValidationResult(
            validator=first.validator,
            status="not_confirmed",
            finding_class=first.finding_class,
            confidence=first.confidence,
            summary=summary,
            evidence=first.evidence,
            raw_output=first.raw_output,
            command=first.command,
        )

    async def _file_split_offs(self, exchange, reports, split_offs, case_for, run_context,
                               output, proofs, attribution=None) -> None:
        """File each proof a validator reached for a finding of another class as one finding
        of the class it proves, in its own report appended to `reports` -- once per (validator,
        class, proof) per run, and not when a finding of that class there rests on that validator."""
        from harness.issues import issue_class
        seen = getattr(run_context, "_r11_split_offs", None)
        if seen is None:
            seen = set()
            try:
                run_context._r11_split_offs = seen
            except Exception:  # boundary: stand-in run object without the slot
                pass
        held = {(f.confirmed_by_leg, issue_class(f.vulnerability_class))
                for r in reports for f in r.findings if f.confirmed}
        added: dict[str, AgentReport] = {}
        for proved, validator, source, proved_class in split_offs:
            classes = {issue_class(c) for c in (proved.mechanism_classes or (proved_class,)) if c}
            if any((proved.validator, c) in held for c in classes):
                continue
            key = (proved.validator, issue_class(proved_class),
                   (proved.summary or "").split(" (probed once per origin")[0], proved.evidence or "")
            if key in seen:
                continue
            seen.add(key)
            report = added.get(proved.validator)
            if report is None:
                report = added[proved.validator] = AgentReport(
                    agent=proved.validator, model="validator", findings=[])
            new = _split_off_finding(proved, source, proved_class)
            report.findings.append(new)
            case = case_for(new, report, len(reports) + len(added), len(report.findings) - 1)
            ok, proof_dict, reason = await self._persist_confirmation_proof(
                case=case, validator_name=proved.validator, run_id=getattr(run_context, "run_id", "") or "",
                attribution=attribution,
                validator_version=getattr(validator, "version", ""),
                status=proved.status, confirmed=True,
                observed_result=observed_result_of(proved),
                expected_invariant=getattr(validator, "expected_invariant", ""),
                proof_artifacts=proof_artifact_kwargs(proved, getattr(exchange, "url", "") or ""),
                limitation=proof_limitation_of(proved),
                finding_ref=new.finding_id,
                ledger_summary=(f"{proved.validator}: confirmed {proved_class} (filed apart "
                                f"from {source.vulnerability_class!r}) -- {proved.summary}"),
                ledger_data={"validator": proved.validator, "status": proved.status,
                             "confirmed": True, "confidence": proved.confidence,
                             "proved_class": proved_class,
                             "routed_from": source.finding_id,
                             "evidence": (proved.evidence or "")[:1000]},
            )
            if not ok:
                log.warning("failed to persist split-off proof for %s: %s", proved.validator, reason)
                report.findings.pop()
                continue
            proofs.append(proof_dict)
            confirmation_gate.confirm_finding(new, {**(proof_dict or {}), "case_id": case.case_id},
                                              leg=proved.validator)
            new.review_verdict = "validator-confirmed"
            new.review_note = proved.summary
            new.header_fingerprint = getattr(proved, "header_fingerprint", "") or ""
            held.add((proved.validator, issue_class(proved_class)))
            output.append(ValidationReport(
                validator=proved.validator, status=proved.status, finding_class=proved_class,
                confidence=proved.confidence, confirmed=True, summary=proved.summary,
                evidence=proved.evidence, url=getattr(exchange, "url", ""),
                method=getattr(exchange, "method", ""), principal_id=new.principal_id))
            await self._oracle_gate(new, exchange, run_context=run_context)
        reports.extend(r for r in added.values() if r.findings)

    async def _validate_findings(
        self, exchange: HttpExchange, reports: list[AgentReport], *, run_context=None,
        only_validators=None, attribution=None,
    ) -> tuple[list[ValidationReport], list[dict]]:
        """Run bounded, opt-in validators against model-generated hypotheses.

        Validators receive the original captured exchange, never a model-generated URL
        or shell command: the LLM is a planner and evidence extractor, the
        deterministic/tool-backed validators the confirmation layer. `only_validators`
        (Validator.name values) restricts dispatch (plan_dispatch runs one plan's
        capability this way). `attribution` (evidence_ledger.LedgerAttribution) is the
        calling analysis' ledger owner, registered for each case before its validators
        run. A short driver over the `_confirm_step_*` steps (`_ConfirmCall`,
        `_ConfirmDispatch`, `_ConfirmOutput` carry their inputs and outputs).
        """
        call = self._confirm_step_admit(exchange, run_context, attribution)
        if call is None:
            return [], []
        run_context = call.run_context
        from harness.run_context import bind_case
        dispatch = _ConfirmDispatch()
        for report_index, report in enumerate(reports):
            for finding_index, finding in enumerate(report.findings):
                case = call.case_for(finding, report, report_index, finding_index)
                if attribution is not None:
                    run_context.case_attribution[case.case_id] = attribution
                if self._confirm_step_fold(call, exchange, finding, case, only_validators):
                    continue
                validators = self.validator_registry.for_finding(
                    finding, exchange, agent=report.agent, run_context=run_context)
                validators = self._confirm_step_bind(call, finding, case, validators, only_validators)
                for validator in validators:
                    # The job's own copy sends under its case, so every send it makes
                    # is a case-bound exchange artifact its result can name.
                    validator = bind_case(validator, case.case_id)
                    routed = _routed_finding(validator, finding, report.agent, exchange)
                    if routed is None:
                        continue
                    if call.registry is None:
                        work = self._maybe_replay(validator, routed, exchange)
                    else:
                        # Ask the run's registry first, so a check the worklist
                        # or the coverage drive already ran on this shape is not run
                        # again. The run still happens inside this case's scope.
                        work = call.registry.run(
                            validator, routed, exchange, case_ref=case.case_id,
                            call=functools.partial(self._maybe_replay, validator, routed, exchange))
                    dispatch.add(work, validator.plan(routed, exchange), finding, validator, case, routed)
        if not dispatch.jobs:
            return [], []
        # Bound this phase's concurrency instead of firing every finding x validator
        # job at once: unbounded fan-out let dozens of live probes hit the target
        # simultaneously. Mutating validators already serialise through the safety
        # gate's per-finding budget. The getattr default tolerates test instances
        # built via object.__new__ (which bypass __init__).
        results = await gather_sources_first(dispatch.jobs, [getattr(m[1], "name", "") for m in dispatch.metas],
                                             getattr(self, "max_concurrent_validations", 6))
        out = _ConfirmOutput()
        for result, plan, meta in zip(results, dispatch.plans, dispatch.metas):
            await self._confirm_step_record(call, exchange, result, plan, meta, out)
        if out.split_offs:
            await self._file_split_offs(exchange, reports, out.split_offs, call.case_for,
                                        run_context, out.output, out.proofs, attribution)
        _downgrade_cross_identity_rejects(results, dispatch.metas)
        # Every verdict of this call is recorded and bound above: a step that acts on
        # the validated findings as they arrive goes here.
        return out.output, out.proofs

    def _confirm_step_admit(self, exchange, run_context, attribution) -> _ConfirmCall | None:
        """The call's run, registry and case maker; None when the exchange is out of scope.

        Central scope backstop: no validator is dispatched against an exchange whose
        host is out of scope, whether or not each validator also self-enforces (one
        constructed without allowed_hosts would otherwise send unscoped live traffic).
        analyze()'s entry-point check covers the captured-exchange path; this guards
        every other route into validator dispatch (the graph loop, autonomous
        discovery, credential re-tests). active_mode makes an EMPTY scope fail closed
        once active testing is on; passive analysis is unaffected."""
        _active = getattr(self.validator_registry, "active_enabled", False)
        if not scope_discovery.is_host_allowed(
            exchange.url, getattr(self, "allowed_hosts", []), active_mode=_active
        ):
            log.warning(
                "validator dispatch skipped: exchange host %r is outside scope "
                "(active_mode=%s)",
                (urlparse(exchange.url).hostname or ""), _active,
            )
            # A run producing no confirmations because everything was out
            # of scope should say so at /telemetry, not silently.
            from harness import telemetry
            telemetry.record_event("validator_dispatch_scope_denied",
                                   run_id=getattr(run_context, "run_id", "") or "")
            return None
        if run_context is None:
            from harness.run_context import RunContext
            # Fallback create for direct callers that pass no context (the real
            # analyze() path builds and seeds the context itself). Carry the
            # operator's active/mutating policy into the per-run gate so a
            # validator authorizing a mutating send through run_context.gate is
            # not blocked by a flag-less default gate when active mode is on
            # (see per_run_gate_config / orchestrator_detect.analyze).
            _cfg = getattr(self, "config", {}) or {}
            run_context = RunContext.create(
                allowed_hosts=getattr(self, "allowed_hosts", []),
                config=_cfg,
                gate_config=per_run_gate_config(_cfg, getattr(self, "validator_registry", None)))
        registry = getattr(run_context, "execution_registry", None)
        # The identity whose credentials the capture carries: a finding naming no
        # principal is that identity's, not an anonymous "captured" one (r9 split
        # one forged-JWT root cause between the user's name and "captured").
        sessions = getattr(run_context, "sessions", None)
        return _ConfirmCall(
            run_context=run_context,
            registry=registry if isinstance(registry, ExecutionRegistry) else None,
            attribution=attribution,
            template_id=evidence._short(
                (exchange.method or "").upper(), exchange.url or "", exchange.request_body or ""),
            capture_principal=(sessions.identity_principal(exchange.request_headers or {})
                               if hasattr(sessions, "identity_principal") else ""))

    def _confirm_step_fold(self, call: _ConfirmCall, exchange, finding, case, only_validators) -> bool:
        """True when `finding` exactly duplicates a candidate already queued this run
        (arrival_dedupe.fold_key): it is folded into that one -- counted on the run,
        linked by an OBSERVATION naming it -- and not validated again."""
        from harness import arrival_dedupe, evidence_ledger
        key = arrival_dedupe.fold_key(finding, exchange, principal=call.capture_principal,
                                      only_validators=only_validators)
        primary = arrival_dedupe.admit(call.run_context, key, finding.finding_id)
        if not primary:
            return False
        try:
            evidence_ledger.emit(
                evidence_ledger.EventType.OBSERVATION, finding.finding_id,
                f"folded into {primary}: an exact duplicate already queued for validation",
                data={"folded_into": primary, "reason_code": arrival_dedupe.FOLD_REASON_CODE},
                case_ref=case.case_id, run_id=getattr(call.run_context, "run_id", "") or "",
                attribution=call.attribution)
        except Exception:  # boundary: evidence-ledger bookkeeping; the fold stands
            pass
        return True

    def _confirm_step_bind(self, call: _ConfirmCall, finding, case, validators, only_validators) -> list:
        """The finding's validators, restricted to `only_validators` and bound to the run.
        With none (and no restriction), an honest "never tested" record: no
        VALIDATION_DECISION will ever be emitted for this finding's class. Recorded as
        an OBSERVATION (never VALIDATION_DECISION/FINDING_REVISION), so reconstruct()'s
        `complete` stays False for it, as it should for a finding that was never
        actually confirmed or refuted. Read-only bookkeeping; does not affect dispatch."""
        if only_validators is not None:
            validators = [v for v in validators
                          if getattr(v, "name", "") in only_validators]
        bind_context = getattr(self.validator_registry, "bind_run_context", None)
        if bind_context is not None:
            validators = bind_context(validators, call.run_context)
        if not validators and only_validators is None:
            try:
                from harness import evidence_ledger
                evidence_ledger.emit(
                    evidence_ledger.EventType.OBSERVATION, finding.finding_id,
                    f"no confirmation validator available for class "
                    f"{finding.vulnerability_class!r}",
                    data={"not_tested": f"no validator applies to "
                                         f"vulnerability_class={finding.vulnerability_class!r}",
                          "reason_code": "no_applicable_leg"},
                    provenance=evidence_ledger.Provenance.capture(
                        config=getattr(self, "config", {})),
                    case_ref=case.case_id, run_id=getattr(call.run_context, "run_id", "") or "",
                    attribution=call.attribution)
            except Exception:  # boundary: evidence-ledger bookkeeping; never changes the verdict
                pass
        return validators

    async def _confirm_step_record(self, call: _ConfirmCall, exchange, result, plan, meta,
                                   out: _ConfirmOutput) -> None:
        """Record one validator's result: its report, proof, finding binding and plan
        submission (an error proof when the validator raised)."""
        finding, validator, case, routed = meta
        if isinstance(result, Exception):
            await self._confirm_step_errored(call, exchange, result, finding, validator, case, out)
            await _persist_plan_submission(exchange, ValidationResult(
                getattr(validator, "name", "validator"), "error", finding.vulnerability_class,
                summary=out.output[-1].summary), plan, finding)
            return
        result = _bound_result(result, finding, validator, routed, exchange, out)
        out.output.append(ValidationReport(
            validator=result.validator,
            status=result.status,
            finding_class=result.finding_class,
            confidence=result.confidence,
            confirmed=result.confirmed,
            summary=result.summary,
            evidence=result.evidence,
            # Case identity for this validation attempt -- lets the
            # confirmation gate bind a controlled negative to the SAME
            # parameter it actually tested, not just the class.
            url=getattr(exchange, "url", ""),
            method=getattr(exchange, "method", ""),
            parameter=getattr(finding, "parameter_name", ""),
            # Bind this validation attempt to the principal it ran
            # under, so the gate can't let a negative from one principal
            # suppress a finding discovered under a different principal.
            principal_id=getattr(finding, "principal_id", ""),
            control_outcome=getattr(result, "control_outcome", "") or "",
            manual_verification=getattr(result, "manual_verification", "") or "",
        ))
        # The host's negative memory: a controlled negative is remembered for later
        # runs, a confirmation clears it (pattern_memory.enabled; default off).
        from harness import pattern_memory
        pattern_memory.remember_validation(
            getattr(getattr(self, "settings", None), "pattern_memory", None),
            getattr(self, "config", {}) or {}, exchange, finding, result, validator)
        # A check that cannot confirm automatically but leaves a
        # human-verifiable candidate surfaces its steps as the finding's next
        # step (Burp details pane, reports, API). Guidance, never authority.
        if getattr(result, "manual_verification", "") and not result.confirmed:
            _previous = (finding.suggested_test or "").strip()
            finding.manual_verification = result.manual_verification
            finding.suggested_test = result.manual_verification + (
                f"\n\nAgent suggestion: {_previous}"
                if _previous and result.manual_verification not in _previous else "")
        await self._confirm_step_proof(call, exchange, result, finding, validator, case, routed, out)
        await _persist_plan_submission(exchange, result, plan, finding)

    async def _confirm_step_errored(self, call: _ConfirmCall, exchange, result, finding,
                                    validator, case, out: _ConfirmOutput) -> None:
        """A validator raised. Count the crashed leg so a run where a validator throws
        on every exchange (and thus confirms nothing) is visible at /telemetry, and
        preserve the failure as an ERROR proof: recorded honestly, never dropped and
        never read as a boundary that held."""
        log.warning("validator failed: %s", result)
        from harness import telemetry
        telemetry.record_swallowed_exception(
            f"validator_dispatch.{getattr(validator, 'name', 'validator')}", result,
            run_id=getattr(call.run_context, "run_id", "") or "")
        summary = f"validator failed: {type(result).__name__}: {result}"[:300]
        try:
            ep = evidence.ProofRecord.from_validation_result(
                case=case,
                validator=getattr(validator, "name", "validator"),
                validator_version=getattr(validator, "version", ""),
                status="error", confirmed=False, observed_result=str(result)[:300],
                limitation=summary)
            ok, reason = await asyncio.to_thread(store.persist_proof_record, ep)
            if ok:
                out.proofs.append(ep.to_dict())
            else:
                log.warning("failed to persist validator error proof: %s", reason)
                summary = f"proof persistence failed: {reason}"
        except Exception as e:  # boundary: proof bookkeeping must never break analysis
            log.warning("proof bookkeeping failed for errored validator: %s", e)
            summary = f"proof persistence failed: {e}"
        # Return the failed attempt on the same path that records it,
        # so the operator sees why confirmation did not run.
        out.output.append(ValidationReport(
            validator=getattr(validator, "name", "validator"), status="error",
            finding_class=finding.vulnerability_class, confirmed=False,
            summary=summary, evidence=str(result)[:300],
            url=getattr(exchange, "url", ""), method=getattr(exchange, "method", ""),
            parameter=getattr(finding, "parameter_name", ""),
            principal_id=getattr(finding, "principal_id", "")))

    async def _confirm_step_proof(self, call: _ConfirmCall, exchange, result, finding, validator,
                                  case, routed, out: _ConfirmOutput) -> None:
        """VALIDATION_DECISION -- "why was it concluded (vulnerable or not)" -- plus the
        case-bound structured proof for this attempt, built/persisted together by
        _persist_confirmation_proof, the one mechanism the analyze() and engagement
        paths share. Recorded for every reached verdict (confirmed, not_confirmed,
        skipped), so a REFUTED/UNVERIFIED finding's reconstruction is just as complete,
        and each attempt gets its OWN proof (unique proof_id). A failure replaces the
        attempt's report with an error one."""
        try:
            ok, proof_dict, reason = await self._persist_confirmation_proof(
                case=case, validator_name=result.validator, run_id=getattr(call.run_context, "run_id", "") or "",
                attribution=call.attribution,
                validator_version=getattr(validator, "version", ""),
                status=result.status, confirmed=result.confirmed,
                observed_result=observed_result_of(result),
                expected_invariant=getattr(validator, "expected_invariant", ""),
                proof_artifacts=proof_artifact_kwargs(result, getattr(exchange, "url", "") or ""),
                limitation=proof_limitation_of(result),
                finding_ref=finding.finding_id,
                ledger_summary=(
                    f"{result.validator}: {result.status}"
                    + (" (confirmed)" if result.confirmed else "")
                    + (f" -- {result.summary}" if result.summary else "")),
                ledger_data={"validator": result.validator, "status": result.status,
                             "confirmed": result.confirmed, "confidence": result.confidence,
                             "evidence": (result.evidence or "")[:1000]},
            )
            if ok:
                out.proofs.append(proof_dict)
                if result.confirmed:
                    await self._confirm_step_bind_proof(exchange, result, finding, case, routed,
                                                        proof_dict, call.run_context)
                return
            log.warning("failed to persist proof for %s: %s", result.validator, reason)
            failure = f"proof persistence failed: {reason}"
        except Exception as e:  # boundary: error outcome recorded
            log.warning("proof bookkeeping failed for %s: %s", result.validator, e)
            failure = f"proof persistence failed: {e}"
        out.output[-1] = ValidationReport(
            validator=result.validator, status="error",
            finding_class=result.finding_class, confidence=0.0, confirmed=False,
            summary=failure, evidence=result.evidence,
            url=getattr(exchange, "url", ""), method=getattr(exchange, "method", ""),
            parameter=getattr(finding, "parameter_name", ""))

    async def _confirm_step_bind_proof(self, exchange, result, finding, case, routed, proof_dict,
                                       run_context) -> None:
        """Mark the finding confirmed by its persisted proof, then run the oracle gate."""
        # Confirmed, proof_id, case_id and confirmed_by_leg (the STRUCTURED leg
        # name, not regex-parsed evidence) are set together by the one writer.
        confirmation_gate.confirm_finding(
            finding, {**(proof_dict or {}), "case_id": case.case_id},
            leg=result.validator)
        finding.confidence = max(finding.confidence, result.confidence)
        capped = capped_severity(finding.severity, getattr(result, "severity_cap", ""))
        if capped != finding.severity:
            if finding.original_severity is None:
                finding.original_severity = finding.severity
            finding.severity = capped
        # An earlier review verdict is an annotation (kept in review_note), never a
        # demotion of a finding a deterministic leg just proved (r5: proven
        # jwt/idor rows stayed "downgraded").
        if (not finding.review_verdict
                or confirmation_gate.is_demoting_verdict(finding.review_verdict)):
            finding.review_verdict = "validator-confirmed"
        finding.review_note = (finding.review_note or "") + (
            " " if finding.review_note else "") + result.summary
        # Shape-precondition placeholders start with empty evidence.
        # Preserve any agent evidence; otherwise retain the
        # confirming validator's observation on the finding.
        if not finding.evidence:
            finding.evidence = result.evidence or finding.evidence
        # The header policy a csp/cors confirmation rests on (issue grouping).
        finding.header_fingerprint = (getattr(result, "header_fingerprint", "")
                                      or finding.header_fingerprint)
        # The oracle gate runs (or no-ops, per config) at the exact moment a
        # finding is first confirmed.
        if routed is finding:
            await self._oracle_gate(finding, exchange, run_context=run_context)
        else:
            await self._oracle_gate(finding, exchange, routing_finding=routed, run_context=run_context)
