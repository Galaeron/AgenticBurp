"""orchestrator_chain_legs.py -- Stage 2 of investigate_engagement: the header audit and the confirmation legs.

One stage of `investigate_engagement`, cut at top-level statements. The stage takes the outputs it reads as typed parameters and returns its own output
(orchestrator_chain_stages.py). The stage is a short driver over `_legs_step_*` steps;
`_EngagementLegs` holds the leg callables the later stages drive."""
from __future__ import annotations

import asyncio
from urllib.parse import urlsplit
import uuid

# Need the module too -- aliased because
# investigate_engagement and several methods have a `run_context` parameter that would shadow it.
from harness.orchestrator_chain_stages import (
    DiscoveryOut, EngagementArgs, EngagementValidators, LegsOut, carry,
)
from harness import run_context as _run_context_mod
from harness import confirmation_gate, evidence, global_throttle, scope_discovery, security, store
from harness.orchestrator_chain_support import (
    _ConfirmationCache,
    _access_control_shape_gap,
    _auth_sequence_shape_gap,
    _harvest_object_ids,
    _record_no_applicable_leg,
    _ssti_readback_urls,
)
from harness.models import Finding
from harness.orchestrator_helpers import java_object_finding, log, shape_precondition_legs
from harness.orchestrator_review import universal_header_audit
# The single TargetTransport. Imported by name (not as the module) because
# investigate_engagement has a `run_context` parameter that would shadow the module;
# `transport_for(run_context, ...)` then reads as "use this run's transport, or a
# standalone one when it is None".
from harness.run_context import transport_for
from harness.safety_gate import SafetyGateBlocked, run_gate
from harness.telemetry import record_error as _record_error
from harness.telemetry import record_swallowed_exception as _record_swallowed


def _run_id(run) -> str:
    """The run's id for its telemetry bucket ("" when the engagement has no run)."""
    return getattr(run, "run_id", "") or ""


def _leg_failed(error: Exception, exchange, run=None, finding=None) -> None:
    """A confirmation leg raised: count and log it for `run`. The finding stays
    unconfirmed and no verdict changes. A shape leg's finding (one carrying
    `_leg_runs`, see `_EngagementLegs.confirm_leg`) also gets the failure: "blocked"
    when the safety gate refused the send, otherwise "error"."""
    _record_error("chain_leg", error, detail=exchange.url, run_id=_run_id(run))
    runs = finding.get("_leg_runs") if isinstance(finding, dict) else None
    if runs is not None:
        runs.append({"leg": None, "status": "blocked" if isinstance(error, SafetyGateBlocked) else "error",
                     "confirmed": False, "reason": f"{type(error).__name__}: {error}"[:180]})


# The engagement legs a declared label routes to (validators/routing.py), by factory
# name: (EngagementValidators field, class the finding is validated as, leg label
# stamped on confirmed_by_leg, confidence floor). auth_sequence is dispatched apart
# (it has a shape gap and validates the label itself), and so is inband_injection
# (its class is the query language the label names).
ENGAGEMENT_LEGS: dict[str, tuple[str, str, str, float]] = {
    "dom_xss": ("_domxss", "dom_xss", "dom-xss", 0.95),
    "browser_xss": ("_bxss", "xss", "browser-xss", 0.95),
    "jwt_forge": ("_jwt", "jwt", "jwt-forge", 0.9),
    "ssrf": ("_ssrf", "ssrf", "ssrf", 0.95),
    "xxe": ("_xxe", "xxe", "xxe", 0.95),
    "sqlmap": ("_sqlmap", "sqli", "sqlmap", 0.95),
    "access_bypass": ("_abypass", "access_bypass", "access-bypass", 0.95),
    "graphql": ("_graphql", "graphql", "graphql", 0.95),
    "nosql": ("_nosql", "nosql", "nosql", 0.95),
    "race_condition": ("_race", "race_condition", "race-condition", 0.95),
    "command_injection": ("_cmdi", "command_injection", "command-injection", 0.95),
    "ssti": ("_ssti", "ssti", "ssti", 0.95),
    "path_traversal": ("_path", "path_traversal", "path-traversal", 0.95),
    "open_redirect": ("_redir", "open_redirect", "open-redirect", 0.9),
    "toctou": ("_toctou", "toctou", "toctou", 0.85),
    "sequence": ("_seq", "mass_assignment", "sequence", 0.9),
    "deserialization_oob": ("_deser", "deserialization", "deserialization", 0.95),
    "client_trust": ("_ct", "business_logic", "client-trust", 0.9),
    "rate_limit": ("_rate", "rate_limit", "rate-limit", 0.85),
    "csrf": ("_csrf", "csrf", "csrf", 0.95),
    "reset_token": ("_reset", "reset_token", "reset-token", 0.9),
}


def engagement_factory(orch):
    """The validator factory for an engagement: the orchestrator's config and scope,
    and the registry's collaborator (one OOB listener per orchestrator)."""
    from harness.validators.factory import CONFIGURED, ValidatorFactory
    collaborator = getattr(getattr(orch, "validator_registry", None), "collaborator", None)
    return ValidatorFactory(orch.config, allowed_hosts=orch.allowed_hosts,
                            collaborator=collaborator if collaborator is not None else CONFIGURED)


def build_engagement_validators(orch, *, run_context, ownership, roles, all_captured, state,
                                stop_on_confirm, objective_class) -> EngagementValidators:
    """Every engagement leg, bound to `run_context`, from the one validator factory."""
    factory = engagement_factory(orch)
    run = run_context
    legs = EngagementValidators()

    def build(name, **overrides):
        return factory.build(name, run_context=run, **overrides)

    # The declared-ownership source (D1 seam); None means a cross-identity
    # match is a `supported` lead, never a confirmation.
    legs._xval = build("cross_identity", ownership=ownership)
    # Single-principal IDOR read-differential, seeded with foreign ids observed in the
    # run and any target ids the operator declared. Alone it never confirms.
    legs._idor_read = build("idor_read", ownership=ownership, candidate_ids=(
        list(factory.option("idor_read", "candidate_ids", []) or [])
        + _harvest_object_ids(all_captured, {r.principal_id() for r in roles})))
    legs._bxss = build("browser_xss")
    legs._jwt = build("jwt_forge")
    legs._ssrf = build("ssrf")
    legs._xxe = build("xxe")
    legs._cmdi = build("command_injection")
    # Stored SSTI often evaluates on a separate public render: only GET pages already
    # observed in this engagement; the validator keeps the set bounded and same-origin.
    readbacks = _ssti_readback_urls(all_captured)
    readbacks.sort(key=lambda u: ("/post" not in urlsplit(u).path.lower(), u))
    legs._ssti = build("ssti", readback_urls=readbacks)
    legs._path = build("path_traversal")
    legs._redir = build("open_redirect")
    legs._seq = build("sequence")
    legs._deser = build("deserialization_oob")
    legs._auth = build("auth_sequence")
    legs._ct = build("client_trust")
    # Write integrity: restore routes are the operator's declarations plus every
    # route this engagement observed; nothing is written for a create with no DELETE.
    legs._wi_cfg = factory.section("write_integrity")
    legs._wi = build("write_integrity", route_inventory=lambda: list(state.endpoints))
    legs._wi.ownership = ownership
    legs._sxss = build("stored_xss")
    legs._rate = build("rate_limit")
    legs._reset = build("reset_token")
    legs._domxss = build("dom_xss")
    legs._toctou = build("toctou")
    legs._csrf = build("csrf")
    legs._nosql = build("nosql")
    legs._inband = build("inband_injection")
    legs._abypass = build("access_bypass")
    legs._graphql = build("graphql")
    # The record-set matrix, off by default: None unless it is switched on.
    legs._query_matrix = build("query_injection") if factory.enabled("query_injection") else None
    # auto_arm false holds this finding-driven run of the cross-user check too,
    # unless validators.cross_identity.enabled names it on.
    xid = factory.section("cross_identity")
    legs._xid_held = xid.auto_arm is False and xid.enabled is not True
    legs._race = build("race_condition")
    legs._sqlmap = build("sqlmap", quick_only=bool(stop_on_confirm and objective_class == "sqli"))
    return legs


def _as_finding(finding, default_class):
    """A Finding for a validator, from an engagement finding dict."""
    return Finding(vulnerability_class=finding.get("vulnerability_class") or default_class,
                   confidence=float(finding.get("confidence", 0.5) or 0.5),
                   severity=finding.get("severity") or "medium",
                   summary=finding.get("summary") or default_class,
                   evidence=finding.get("evidence") or "",
                   suggested_test=finding.get("suggested_test") or "", basis="derived",
                   parameter_location=str(finding.get("parameter_location") or ""),
                   parameter_name=str(finding.get("parameter_name") or ""))


def _proven_parameter(finding, res) -> tuple[str, str]:
    """(location, name) of the input the leg proved: the finding's own
    parameter, else the one the leg reports (tested_parameters for a
    per-parameter leg, sqlmap's single injection point), else ("", "")."""
    name = str(finding.get("parameter_name") or "")
    if name:
        return str(finding.get("parameter_location") or ""), name
    tested = tuple(getattr(res, "tested_parameters", ()) or ())
    if len(tested) == 1:
        return str(tested[0][0] or ""), str(tested[0][1] or "")
    points = {(p.get("place", ""), p.get("parameter", ""))
              for p in (getattr(res, "injection_points", ()) or ())
              if isinstance(p, dict) and p.get("parameter")}
    if len(points) == 1:
        return next(iter(points))
    return "", ""


def _put_guidance(finding, res) -> None:
    """An unconfirmed check that leaves a human-verifiable candidate
    puts its copy-ready steps in the finding's next step."""
    guide = getattr(res, "manual_verification", "") if res is not None else ""
    if guide and not res.confirmed:
        previous = (finding.get("suggested_test") or "").strip()
        finding["manual_verification"] = guide
        finding["suggested_test"] = guide + (
            f"\n\nAgent suggestion: {previous}"
            if previous and guide not in previous else "")


class ChainLegsMixin:
    async def _engagement_stage_legs(self, args: EngagementArgs, disc: DiscoveryOut) -> LegsOut:
        """Header audit and the confirmation legs: the run's execution registry, the validators the
        worklist confirms with, and the `_probe`/`_confirm`/`_apply`/`_precondition` callables
        the later stages drive (`_EngagementLegs`)."""
        legs = LegsOut()
        legs.workflow_results = carry(disc, 'workflow_results')
        legs._all_captured = await self._legs_step_header_audit(args, disc)
        workflows = await self._legs_step_declared_workflows(args, disc)
        if workflows is not None:
            legs.workflow_results = workflows
        legs.ownership = self._legs_step_identities(args, disc)
        # Every leg comes from the one validator factory, from this
        # run's config and bound to this run (build_engagement_validators).
        legs.validators = build_engagement_validators(
            self, run_context=args.run_context, ownership=legs.ownership, roles=args.roles,
            all_captured=legs._all_captured, state=disc.state,
            stop_on_confirm=args.stop_on_confirm, objective_class=args.objective_class)
        bound = _EngagementLegs(self, args, disc, legs)
        legs._probe = bound.probe
        # Memoisation cache: avoid re-running the same validator on the same
        # endpoint during one investigate_engagement() call (see _ConfirmationCache).
        # `_exec_registry` (made before the header audit) is also read by the
        # model-review path (orchestrator_confirm._validate_findings) through
        # run_context, so a check that ran for the worklist is not run again for the
        # review or the drive.
        legs._cached_validate = _ConfirmationCache(
            args.run_context, lambda cls, exchange: bound.case(cls, exchange).case_id,
            registry=disc._exec_registry,
            disabled=getattr(getattr(self, "validator_registry", None), "config_disabled", None)).confirm
        legs._bind_stored = bound.bind_stored
        legs._as_finding = _as_finding
        legs._confirm = bound.confirm
        legs._confirm_leg = bound.confirm_leg

        async def _precondition(node, exchange):
            return await bound.precondition(node, exchange)
        # Lets the worklist spend its precondition budget only on nodes that
        # warrant a leg (pure: shape routing sends nothing).
        _precondition.warranted = bound.warranted
        _precondition.leg_log = bound.leg_log
        legs._precondition = _precondition
        await self._legs_step_workflow_misuse(args, disc, legs, bound)
        await self._legs_step_public_backends(args, disc, legs, bound)
        await self._legs_step_platform_packs(args, disc, legs, bound)
        await self._legs_step_source(args, disc, legs, bound)
        await self._legs_step_outside_tools(args, disc, legs, bound)
        await self._legs_step_extras(args, disc, legs, bound)
        return legs

    async def _legs_step_extras(self, args, disc, legs, bound) -> None:
        """Ports and services, leaked keys and names seen from outside (engagement_extras, each off by
        default). Their findings lie beside the application and go to the result as they are."""
        legs.engagement_extras = None
        from harness import engagement_extras
        try:
            reports, found = {}, []
            for leg, (report, records) in (await engagement_extras.run(
                    args, legs._all_captured, lambda cls, exchange: bound.case(cls, exchange).case_id)).items():
                reports[leg] = report
                for finding, res, exchange in records:
                    if res is not None:
                        await bound.apply(finding, res, leg, 0.9, exchange)
                    found.append(finding)
            if reports:
                legs.engagement_extras = {"reports": reports, "findings": found}
        except Exception as e:  # boundary: error recorded in the result's errors
            disc._errors.append({"phase": "engagement_extras", "error": type(e).__name__})

    async def _legs_step_source(self, args, disc, legs, bound) -> None:
        """Paths of the application's own source (engagement.source): each goes to the check of its class first."""
        legs.source = None
        from harness import source_stage
        try:
            made = await source_stage.decide(args, disc, legs._all_captured, bound.decide_lead)
            if made is not None:
                legs.source = {"report": made[0], "findings": made[1]}
                await source_stage.add_scans(args, disc, self.settings, made[0])
        except Exception as e:  # boundary: error recorded in the result's errors
            disc._errors.append({"phase": "source", "error": type(e).__name__})

    async def _legs_step_outside_tools(self, args, disc, legs, bound) -> None:
        """Other people's scanners in containers (outside_tools, off by default). Each lead of
        their reports is given to the check of its class; only that check confirms."""
        legs.outside_tools = None
        from harness.outside_tools import stage
        try:
            reports = await stage.run_enabled(args, legs._all_captured, self.settings.outside_tools)
            if reports is None:
                return
            exchanges, found = stage.as_exchanges(legs._all_captured), []
            for report, lead in stage.merge(reports):
                finding = stage.finding_of(lead)
                exchange = await stage.exchange_for(args.run_context, lead, exchanges)
                if exchange is None:
                    finding["not_checked"] = "its address was not requested: it did not answer, or may not be sent"
                else:
                    await bound.decide_lead(finding, exchange)
                if finding["confirmed"]:
                    finding["severity"] = stage.confirmed_severity(finding)
                    report.confirmed += 1
                found.append(finding)
            legs.outside_tools = {"report": {"tools": [r.to_dict() for r in reports]}, "findings": found}
        except Exception as e:  # boundary: error recorded in the result's errors
            disc._errors.append({"phase": "outside_tools", "error": type(e).__name__})

    async def _legs_step_public_backends(self, args, disc, legs, bound) -> None:
        """Hosted databases and file stores the page talks to itself (validators.public_backends,
        off by default). Its findings lie on another company's host, so they go to the result
        as they are: as endpoints of this engagement, other checks would send there."""
        legs.public_backends = None
        from harness import public_backend_run
        from harness.validators import public_backend_validator as check
        try:
            report = await public_backend_run.run(
                args, disc.rc, legs._all_captured,
                lambda exchange: bound.case(check.FINDING_CLASS, exchange).case_id)
            if report is None:
                return
            found = []
            for finding, res, exchange in check.finding_records(report):
                if res is not None:
                    await bound.apply(finding, res, check.LEG, 0.9, exchange)
                found.append(finding)
            legs.public_backends = {"report": report.to_dict(), "findings": found}
        except Exception as e:  # boundary: error recorded in the result's errors
            disc._errors.append({"phase": "public_backends", "error": type(e).__name__})

    async def _legs_step_platform_packs(self, args, disc, legs, bound) -> None:
        """Known platforms and their settings (validators.platform_packs, off by default). Its findings go to
        the result as they are: a console that is open must not become an endpoint other checks send to."""
        legs.platform_packs = None
        from harness import platform_pack_run
        from harness.validators import platform_packs_validator as check
        try:
            report = await platform_pack_run.run(
                args, legs._all_captured, lambda exchange: bound.case(check.FINDING_CLASS, exchange).case_id,
                self.gha_client.snapshot if self.gha_enabled else None)
            if report is None:
                return
            found = []
            for finding, res, exchange in check.finding_records(report):
                if res is not None:
                    await bound.apply(finding, res, check.LEG, 0.9, exchange)
                found.append(finding)
            legs.platform_packs = {"report": report.to_dict(), "findings": found}
        except Exception as e:  # boundary: error recorded in the result's errors
            disc._errors.append({"phase": "platform_packs", "error": type(e).__name__})

    async def _legs_step_workflow_misuse(self, args, disc, legs, bound) -> None:
        """The declared workflows' misuse blocks (skip, repeat, switch principal), after
        the declared workflows ran. Off by default and gated in the leg; a confirmation is
        filed like any leg's (`_EngagementLegs.apply`), its class set by the harness."""
        declarations = self.settings.engagement.declared_workflows or []
        if args.run_context is None or not any(
                isinstance(d, dict) and d.get("misuse") for d in declarations):
            return
        from harness.engagement import normalize_path
        from harness.validators import workflow_misuse_validator
        try:
            for report in await workflow_misuse_validator.run_declared_misuse(
                    declarations, args.run_context, self.config):
                entry = next((w for w in legs.workflow_results
                              if w.get("workflow_id") == report.workflow_id), None)
                if entry is None:
                    legs.workflow_results.append(entry := {"workflow_id": report.workflow_id})
                entry["misuse"] = report.to_dict()
                for finding, res, exchange in workflow_misuse_validator.finding_records(report):
                    await bound.apply(finding, res, workflow_misuse_validator.LEG, 0.9, exchange)
                    disc.state._ep(exchange.method, normalize_path(exchange.url)).add_finding(finding)
        except Exception as e:  # boundary: error recorded in the result's errors
            disc._errors.append({"phase": "workflow_misuse", "error": f"{type(e).__name__}: {e}"})

    async def _legs_step_header_audit(self, args: EngagementArgs, disc: DiscoveryOut) -> list:
        """Every captured exchange of discovery and the feature crawl, after the universal
        header audit (CORS, CSP, verbose-error validators) ran over them: it catches
        header-level issues the LLM agents never labelled."""
        disc._instr.phases.begin("header_audit")
        captured = list(getattr(disc.rc, "captured", None) or [])
        try:
            captured.extend(disc.feature_caps)  # set only when the feature crawl ran
        except NameError:
            pass
        if not (args.stop_on_confirm and args.objective_class):
            try:
                await universal_header_audit(self, disc.state, captured, run_context=args.run_context)
            except Exception as e:  # boundary: error recorded in the result's errors
                log.warning("investigate_engagement: universal header audit failed: %s", e)
                disc._errors.append({"phase": "universal_header_audit", "error": f"{type(e).__name__}: {e}"})
                _record_swallowed("universal_header_audit", e, run_id=_run_id(args.run_context))
        return captured

    async def _legs_step_declared_workflows(self, args: EngagementArgs, disc: DiscoveryOut) -> list | None:
        """The operator's declared workflows, executed in this run; None when none ran."""
        from harness import engagement_builder
        if args.run_context is None:
            return None
        declarations = self.settings.engagement.declared_workflows or []
        if not declarations:
            return None
        try:
            executed = await engagement_builder.execute_declared_workflows(
                declarations, args.run_context)
            return [r.to_dict() for r in executed]
        except Exception as e:  # boundary: error recorded in the result's errors
            disc._errors.append({"phase": "declared_workflows",
                                 "error": f"{type(e).__name__}: {e}"})
            return None

    def _legs_step_identities(self, args: EngagementArgs, disc: DiscoveryOut):
        """Register the roles as replay identities and return the ownership source the
        access-control legs consult. The cross-identity replay turns the iterative
        agent's unconfirmed access-control guesses into deterministically CONFIRMED
        findings, so a proven bug lands as `validated` and outranks the model's claims."""
        from harness import identity_headers
        host = urlsplit(args.base_url).hostname or ""
        for r in args.roles:
            if r.headers:
                # Register under a DISTINCT principal id: two same-role users
                # with different credentials must not overwrite each other under a
                # shared `role` key. Role is still carried for privilege checks.
                identity_headers.set_identity(host, r.principal_id(), dict(r.headers), r.role,
                                              lease=args.identity_lease)
        ownership = self._configure_ownership(args.base_url, engagement_owners=getattr(disc.state, "owners", None),
                                              run_context=args.run_context, install=False)
        if args.run_context is not None:
            # The engagement's protected routes, for the write checks.
            args.run_context.protected_paths = list(getattr(disc.state, "protected_paths", None) or [])
        if (ownership is None and args.run_context is not None
                and self._experiments_config().enabled):
            # Share ONE ledger between the experiment cycle and the
            # cross-identity validator, so an ownership fact an experiment
            # establishes is what that validator consults.
            ownership = self._experiment_ownership(disc.state, args.run_context, args.base_url)
        return ownership


class _EngagementLegs:
    """The engagement's confirmation legs over the typed stage outputs they read: the
    `_confirm` dispatcher, its proof binding (`_apply`) and the shape-driven
    precondition legs."""

    def __init__(self, orch, args: EngagementArgs, disc: DiscoveryOut, legs: LegsOut):
        self.orch, self.args, self.disc, self.legs = orch, args, disc, legs
        self.val = legs.validators
        # Agent findings (worklist_investigator's confirm_fn) and every shape-driven
        # leg dispatch (its precondition_fn) confirm through `apply`, which persists a
        # ProofRecord and an evidence_ledger VALIDATION_DECISION behind each
        # confirmation. One run-scoped id (not per-call) so every case `apply` builds
        # this run shares a stable run_id, matching how the analyze() path's
        # RunContext-derived run_id is stable across one call.
        self.run_id = args.run_context.run_id if args.run_context is not None else uuid.uuid4().hex
        self._protected: list = []   # This target's declared routes, built on first use
        self.leg_log: list[dict] = []   # every shape-leg dispatch (`precondition`)

    async def probe(self, exchange, hypothesis, specialty, sb):
        # Forward THIS engagement's run_context so the iterative
        # probe's sends spend the run's budget/transport, not a throwaway one.
        known = self.disc._knowledge.facts(self.disc.state, exchange) if self.disc._knowledge is not None else []
        return await self.orch.run_active_probe(exchange, hypothesis, specialty,
                                                step_budget=sb, run_context=self.args.run_context,
                                                deadline=self.disc._investigation_deadline,
                                                **({"facts": known} if known else {}))

    def principal_for(self, exchange) -> str:
        """Best-effort identity label for the case: the role whose headers
        match this exchange's request headers, else "" (anonymous/unlabelled).
        Only affects case-identity bookkeeping, never the confirmation verdict."""
        hdrs = dict(exchange.request_headers or {})
        if not hdrs:
            return "anonymous"
        for r in self.args.roles:
            if dict(r.headers or {}) == hdrs:
                pid = getattr(r, "principal_id", None)
                return str(pid()) if callable(pid) else (getattr(r, "role", None) or "")
        return ""

    def case(self, vulnerability_class, exchange):
        """The case `apply` binds a graph-loop confirmation to."""
        from harness.categories import canonicalize
        check_id = canonicalize(vulnerability_class or "") or (vulnerability_class or "")
        template_id = evidence._short(
            (exchange.method or "").upper(), exchange.url or "", exchange.request_body or "")
        return evidence.TestCaseRef.make(
            run_id=self.run_id, request_template_id=template_id,
            check_id=check_id, principal_id=self.principal_for(exchange))

    async def bind_stored(self, finding, res, validator_name, exchange, **binding):
        # `binding`: store.bind_confirmation_proof's narrowing keywords; the
        # coverage drive passes them (its proofs prove no particular row).
        try:
            location, name = _proven_parameter(finding, res)
            proven = Finding(
                vulnerability_class=finding.get("vulnerability_class") or validator_name,
                confidence=float(finding.get("confidence", 0.9) or 0.9),
                severity=finding.get("severity") or "high",
                summary=finding.get("summary") or f"{validator_name} confirmed on {exchange.url}",
                evidence=finding.get("evidence") or "",
                suggested_test=finding.get("suggested_test") or "", basis="derived",
                review_verdict="validator-confirmed",
                parameter_location=location, parameter_name=name)
            confirmation_gate.confirm_finding(
                proven, {"proof_id": finding["proof_id"], "case_id": finding["case_id"]},
                leg=validator_name)
            await asyncio.to_thread(store.bind_confirmation_proof, exchange, proven, validator_name,
                                    run_id=_run_id(self.args.run_context), **binding)
        except Exception as e:  # boundary: bookkeeping never sinks the graph loop
            log.debug("r5: binding %s proof to stored findings failed on %s: %s",
                      validator_name, exchange.url, e)

    async def apply(self, finding, res, leg, floor, exchange):
        _put_guidance(finding, res)
        runs = finding.get("_leg_runs")
        if runs is not None:   # a shape leg's own verdict, read by the coverage gap feed
            runs.append({"leg": leg.replace("-", "_"), "status": getattr(res, "status", None),
                         "confirmed": bool(res is not None and res.confirmed),
                         "reason": (getattr(res, "summary", "") or "")[:180]})
        if res is None or not (evidence.status_confirms(res.status) and res.confirmed):
            return
        # The STRUCTURED leg name, set with the flag by the one
        # writer; the proof is bound below once persisted.
        confirmation_gate.confirm_finding(finding, None, leg=leg.replace("-", "_"))
        finding["confidence"] = max(float(finding.get("confidence", 0) or 0), float(res.confidence or floor))
        finding["evidence"] = ((finding.get("evidence") or "") + f" || {leg} CONFIRMED: "
                               + (res.summary or "")).strip(" |")
        if getattr(res, "header_fingerprint", ""):
            finding["header_fingerprint"] = res.header_fingerprint   # issue grouping
        await self._persist_proof(finding, res, leg, exchange)

    async def _persist_proof(self, finding, res, leg, exchange):
        """Route a GENUINE confirmation through the SAME proof persistence +
        evidence_ledger emission the analyze() path's _validate_findings uses
        (ConfirmMixin._persist_confirmation_proof) -- reused, not reimplemented. Only
        reached for a confirmed result, so a suppressed/not-confirmed leg NEVER builds a
        case or persists a proof here -- no orphan proofs. Best-effort: any failure is
        logged and swallowed, exactly like the coverage-driven leg's _coverage_proof --
        a proof/ledger hiccup must never sink the graph loop or alter the confirmation
        `apply` already decided."""
        from harness import evidence_ledger
        from harness.validators.base import observed_result_of, proof_artifact_kwargs
        run_id = _run_id(self.args.run_context)
        try:
            case = self.case(finding.get("vulnerability_class") or "", exchange)
            validator_name = leg.replace("-", "_")
            ok, proof_dict, reason = await self.orch._persist_confirmation_proof(
                case=case, validator_name=validator_name,
                status=res.status, confirmed=res.confirmed,
                observed_result=observed_result_of(res),
                proof_artifacts=proof_artifact_kwargs(res, getattr(exchange, "url", "") or ""),
                finding_ref=case.case_id,
                ledger_summary=(f"{validator_name}: {res.status} (confirmed)"
                                + (f" -- {res.summary}" if res.summary else "")),
                ledger_data={"validator": validator_name, "status": res.status,
                             "confirmed": True, "confidence": res.confidence,
                             "evidence": (res.evidence or "")[:1000]},
                run_id=run_id)
            if not ok:
                log.debug("RB-4: engagement-path proof persistence failed for "
                          "%s leg on %s: %s", validator_name, exchange.url, reason)
                return
            confirmation_gate.confirm_finding(
                finding, {**proof_dict, "case_id": case.case_id}, leg=validator_name)
            # Bind the proof to the stored finding of its own
            # class (and proven parameter) on this route, so the
            # findings table carries the confirmation too.
            await self.bind_stored(finding, res, validator_name, exchange)
            # The shape-driven legs' own probes (e.g. CrossIdentityValidator) don't
            # thread case_ref through the shared TargetTransport, so a real
            # reconstruct_persisted() read would otherwise see no EXECUTION event at
            # all for this case. Stamp one summary EXECUTION event from data already
            # in hand here -- instrumentation only, via the SAME evidence_ledger.emit
            # API, never a second ledger.
            shown = security.redact_secrets_in_url(exchange.url)
            evidence_ledger.emit(
                evidence_ledger.EventType.EXECUTION, case.case_id,
                f"{validator_name} probe against {shown}"[:500],
                data={"request": f"{(exchange.method or 'GET').upper()} {shown}",
                      "response": (res.evidence or res.summary or "")[:1000]},
                provenance=evidence_ledger.Provenance.capture(
                    config=getattr(self.orch, "config", {})),
                case_ref=case.case_id, run_id=run_id)
        except Exception as e:  # boundary: logged at debug
            log.debug("RB-4: engagement-path proof bookkeeping failed for "
                      "%s leg on %s: %s", leg, exchange.url, e)

    async def _validate(self, validator, finding, routed, exchange):
        return await self.legs._cached_validate(validator, _as_finding(finding, routed), exchange,
                                                routed_class=routed)

    async def confirm(self, finding, exchange):
        """Dispatch a finding to the deterministic confirmation leg for its class:
        access-control -> cross-identity replay; xss -> headless-browser execution.
        A confirmed finding is upgraded in place; anything else is left untouched."""
        from harness.validators.routing import (ACCESS_CONTROL, MISSING_AUTH, NO_LEG,
                                                WRITE_INTEGRITY, engagement_leg)
        vc = (finding.get("vulnerability_class") or "")
        method = (exchange.method or "GET").upper()
        # The leg is decided by validators/routing.py -- the
        # shape rules first, then each leg class's `engagement_labels`.
        leg = engagement_leg(vc, method, exchange, write_integrity_enabled=(
            self.orch.settings.validators.write_integrity.enabled is not False))
        if leg == MISSING_AUTH:
            return await self._missing_auth(finding, exchange)
        if leg == WRITE_INTEGRITY:
            # Before access control: "cross_identity_write" and friends are
            # creates this leg reads back and deletes, not object reads.
            try:
                await self.apply(finding, await self._validate(self.val._wi, finding, "write_integrity", exchange),
                                 "write-integrity", 0.9, exchange)
            except Exception as _leg_error:  # boundary: the leg error is recorded; the finding stays unconfirmed
                return _leg_failed(_leg_error, exchange, self.args.run_context, finding)
            return None
        if leg == ACCESS_CONTROL:
            return await self._access_control(finding, exchange, method)
        if leg == "auth_sequence":
            return await self._auth_sequence(finding, exchange, vc.lower())
        if leg == "inband_injection":
            return await self._query_language(finding, exchange, vc.lower())
        if leg != NO_LEG:
            return await self._registered(finding, exchange, leg, method)
        # "Information Disclosure", "Exposed ... Data" on a non-admin
        # read: no engagement leg tests the class. Say so; never a negative.
        _record_no_applicable_leg(
            finding, "", f"no engagement confirmation leg tests class {vc!r}")
        return None

    async def _missing_auth(self, finding, exchange):
        """Replay the captured read with every credential stripped. This is not an
        IDOR/BFLA comparison and needs no second user. An anonymous payload confirms
        only for a route declared protected. A model label or a privileged-looking path
        is a hypothesis, not that declaration; the operator's list of protected path
        patterns is (authz.protected_paths in config, plus the engagement's
        protected_paths). A listed route must also return the authenticated baseline's
        payload to the anonymous replay; an unlisted route stays an unconfirmed
        `unauthenticated_access` candidate."""
        try:
            from harness import protected_routes
            parts = urlsplit(exchange.url)
            path = parts.path or "/"
            if parts.query:
                path += "?" + parts.query
            method = (exchange.method or "GET").upper()
            if not self._protected:
                self._protected.append(protected_routes.ProtectedRoutes.for_target(
                    self.orch.config, self.args.base_url,
                    engagement_paths=getattr(self.disc.state, "protected_paths", None)))
            declared = self._protected[0].match(method, exchange.url)
            # The anonymous replay keeps only public headers, so a supplied
            # identity's custom header (X-Tenant) never rides along on it;
            # the same names count as the baseline's credentials, so an app
            # that authenticates only through one can confirm.
            supplied = {k.lower() for r in self.args.roles for k in (r.headers or {})}
            baseline = self._missing_auth_baseline(exchange, declared, supplied)
            outcome = await self._missing_auth_probe(method, path, baseline, declared, supplied)
            if outcome.finding is not None:
                await self._missing_auth_result(finding, exchange, outcome.finding, declared, method)
        except Exception as _leg_error:  # boundary: the leg error is recorded; the finding stays unconfirmed
            return _leg_failed(_leg_error, exchange, self.args.run_context, finding)
        return None

    def _missing_auth_baseline(self, exchange, declared, supplied):
        from harness import missing_auth_probe, role_crawl
        baseline = exchange.request_headers

        def _credential(name):
            return missing_auth_probe.credential_header(name, supplied)

        if declared is not None and not any(_credential(k) for k in (baseline or {})):
            # The probe identity of an anonymously reached node is
            # anonymous, so the baseline borrows the highest-trust
            # supplied identity's credential headers.
            authed = [r for r in self.args.roles if any(_credential(k) for k in (r.headers or {}))]
            if authed:
                top = max(authed, key=lambda r: role_crawl._trust(r.role))
                baseline = {**(baseline or {}), **{
                    k: v for k, v in top.headers.items() if _credential(k)}}
        return baseline

    async def _missing_auth_probe(self, method, path, baseline, declared, supplied):
        """The probe sends only through a run: this analysis's run when there is one,
        else a standalone one that is closed here."""
        from harness import missing_auth_probe
        orch = self.orch
        probe_run = self.args.run_context
        probe_owned = None
        if probe_run is None:
            probe_owned = probe_run = _run_context_mod.standalone_context(
                orch.allowed_hosts, config=orch.config, active_mode=True)
        try:
            return await missing_auth_probe.probe(
                self.args.base_url, (method, path),
                allowed_hosts=orch.allowed_hosts,
                baseline_headers=baseline,
                send_garbage_token=False,
                expected_protected=declared is not None,
                protected_baseline=True,
                run_context=probe_run,
                identity_headers=supplied)
        finally:
            if probe_owned is not None:
                await probe_owned.aclose()

    async def _missing_auth_result(self, finding, exchange, proof, declared, method):
        from harness.validators.base import ValidationResult
        why = (f" Route declared protected by {declared.describe()}."
               if declared is not None else "")
        await self.apply(
            finding,
            ValidationResult(
                validator="missing_auth_probe",
                status="confirmed" if proof.confirmed else "inconclusive",
                finding_class="missing_authentication",
                confidence=proof.confidence,
                summary=proof.summary + why, evidence=proof.evidence + why),
            "missing-auth", 0.85, exchange)
        if proof.confirmed and declared is not None:
            finding["protected_route"] = declared.to_dict()
        elif declared is None and not finding.get("confirmed"):
            # The route served data anonymously but is not declared:
            # say how to declare it, in the next step only, so
            # the summary and evidence stay as they were.
            hint = self._protected[0].declaration_hint(method, exchange.url)
            previous = (finding.get("suggested_test") or "").strip()
            if hint and hint not in previous:
                finding["suggested_test"] = (
                    f"{hint}\n\n{previous}" if previous else hint)

    async def _access_control(self, finding, exchange, method):
        gap = _access_control_shape_gap(exchange, self.val._xval)
        if gap:
            # No baseline GET to a POST route, no replay of a list read.
            _record_no_applicable_leg(finding, "cross-identity", gap)
            return None
        # Populate the candidate baseline: the probe role's own response.
        # A write takes its own owner baseline inside the write leg.
        if (method == "GET" and exchange.response_status is None
                and scope_discovery.is_host_allowed(exchange.url, self.orch.allowed_hosts)):
            if not await self._baseline_read(exchange):
                return None
        try:
            if self.val._xid_held:   # not tested, never a negative; the handoff names the switch
                from harness import guardrails, run_changes
                run_changes.note_guardrail(
                    self.args.run_context, method=method, url=exchange.url, capability="cross_identity",
                    guardrail=guardrails.make(
                        "check_disabled", setting="validators.cross_identity.auto_arm",
                        reason="auto_arm is false and cross_identity.enabled is not true").to_dict())
            else:
                await self.apply(finding, await self._validate(self.val._xval, finding, "idor", exchange),
                                 "cross-identity", 0.9, exchange)
            # Single-principal follow-up: if no second identity confirmed a
            # cross-identity breach, run the object-id read differential
            # (own vs foreign vs absent) as the captured principal. It never
            # confirms, so `apply` leaves the finding unconfirmed
            # and keeps only any manual-verification guidance it carries.
            if not finding.get("confirmed"):
                await self.apply(finding, await self._validate(self.val._idor_read, finding, "idor", exchange),
                                 "idor-read", 0.75, exchange)
        except Exception as _leg_error:  # boundary: the leg error is recorded; the finding stays unconfirmed
            return _leg_failed(_leg_error, exchange, self.args.run_context, finding)
        return None

    async def _baseline_read(self, exchange) -> bool:
        """Baseline read through the single TargetTransport (this run's when present,
        else a standalone one). send_creds forwards the probe role's own credentials;
        max_redirects=0 == follow_redirects=False. False when the leg stops here."""
        orch = self.orch
        tt, owned = transport_for(self.args.run_context, allowed_hosts=orch.allowed_hosts,
                                  config=orch.config, active_mode=True)
        try:
            await global_throttle.acquire()
            out = await tt.send_creds("GET", exchange.url,
                                      capability="access_control_baseline",
                                      headers=exchange.request_headers, max_redirects=0)
            if not out.ok:
                return False
            exchange.response_status, exchange.response_body = out.status, (out.body or "")
        except Exception as _leg_error:  # boundary: the leg error is recorded; the finding stays unconfirmed
            _leg_failed(_leg_error, exchange, self.args.run_context)
            return False
        finally:
            if owned is not None:
                await owned.aclose()
        return True

    async def _auth_sequence(self, finding, exchange, low):
        # Only an ACCOUNT enumeration is this leg's ("Broken Object/Resource
        # Enumeration" is not), and only on a captured credential write.
        gap = _auth_sequence_shape_gap(exchange)
        if gap:
            _record_no_applicable_leg(finding, "auth-sequence", gap)
            return None
        try:
            await self.apply(finding, await self._validate(
                self.val._auth, finding, low or "broken_authentication", exchange),
                "auth-sequence", 0.85, exchange)
        except Exception as _leg_error:  # boundary: the leg error is recorded; the finding stays unconfirmed
            return _leg_failed(_leg_error, exchange, self.args.run_context, finding)
        return None

    async def _query_language(self, finding, exchange, low):
        """LDAP and XPath: the in-band differentials, then the record-set matrix
        (validators.query_injection, off by default) when nothing confirmed."""
        routed = "ldap_injection" if "ldap" in low else "xpath_injection"
        try:
            await self.apply(finding, await self._validate(self.val._inband, finding, routed, exchange),
                             "inband-injection", 0.95, exchange)
            if self.val._query_matrix is not None and not finding.get("confirmed"):
                await self.apply(finding, await self._validate(
                    self.val._query_matrix, finding, routed, exchange), "query-injection", 0.95, exchange)
        except Exception as _leg_error:  # boundary: the leg error is recorded; the finding stays unconfirmed
            return _leg_failed(_leg_error, exchange, self.args.run_context, finding)
        return None

    async def decide_lead(self, finding, exchange):
        """Give a lead of an outside tool or of the source to the engagement leg of its class;
        without one, to the registered checks of the class that only read (at most three)."""
        from harness.validators.effects import READ_ONLY_EFFECTS
        from harness.validators.routing import NO_LEG, engagement_leg
        vc = finding["vulnerability_class"]
        if engagement_leg(vc, (exchange.method or "GET").upper(), exchange, write_integrity_enabled=False) != NO_LEG:
            await self.confirm(finding, exchange)
            return
        registry = self.orch.validator_registry
        reading = [v for v in registry.for_finding(_as_finding(finding, vc), exchange,
                                                   run_context=self.args.run_context)
                   if getattr(v, "effects", None) and set(v.effects) <= READ_ONLY_EFFECTS]
        for validator in registry.bind_run_context(reading[:3], self.args.run_context):
            try:
                await self.apply(finding, await self._validate(validator, finding, vc, exchange),
                                 validator.name, 0.9, exchange)
            except Exception as _leg_error:  # boundary: the leg error is recorded; the finding stays unconfirmed
                _leg_failed(_leg_error, exchange, self.args.run_context, finding)
            if finding.get("confirmed"):
                return

    async def _registered(self, finding, exchange, leg, method):
        attr, routed, leg_label, floor = ENGAGEMENT_LEGS[leg]
        try:
            await self.apply(finding, await self._validate(getattr(self.val, attr), finding, routed, exchange),
                             leg_label, floor, exchange)
            # reflected browser_xss handles GET reflections; a write-shaped
            # exchange may instead be a STORED-XSS plant point -- try that leg too.
            if (leg == "browser_xss" and not finding.get("confirmed")
                    and method in ("POST", "PUT", "PATCH")):
                await self.apply(finding, await self._validate(self.val._sxss, finding, "xss", exchange),
                                 "stored-xss", 0.9, exchange)
        except Exception as _leg_error:  # boundary: the leg error is recorded; the finding stays unconfirmed
            if leg != "sqlmap":
                return _leg_failed(_leg_error, exchange, self.args.run_context, finding)
            _leg_failed(_leg_error, exchange, self.args.run_context, finding)
        if leg == "sqlmap" and not finding.get("confirmed"):
            # sqlmap absent, cut short or negative: the harness's own in-band
            # differentials test the same inputs over the run transport.
            try:
                await self.apply(finding, await self._validate(self.val._inband, finding, "sqli", exchange),
                                 "inband-injection", 0.95, exchange)
            except Exception as _leg_error:  # boundary: the leg error is recorded; the finding stays unconfirmed
                return _leg_failed(_leg_error, exchange, self.args.run_context, finding)
        return None

    # --- proactive, precondition-driven leg routing ---------------------------
    # Run a confirmation leg wherever the ENDPOINT'S SHAPE warrants it, not only
    # where an agent already produced a matching finding. Shape routing is the
    # module-level `shape_precondition_legs` (pure, unit-tested); the legs
    # themselves are the same deterministic validators `confirm` dispatches to,
    # so `confirm` is reused here and only what it CONFIRMS is kept.
    async def confirm_leg(self, vclass, exchange, path, runs=None):
        """Synthesise a low-confidence hypothesis of `vclass`, run it through the
        shared `confirm` dispatcher, and return it only if a leg CONFIRMED it.
        Runs on an isolated copy so a leg that populates a baseline response
        (cross-identity) can't mutate the exchange the agent probe later uses.
        `runs`, when given, gets each leg verdict `apply` saw and each failure
        `_leg_failed` recorded ({"leg", "status", "confirmed", "reason"})."""
        f = {"vulnerability_class": vclass, "confidence": 0.3, "severity": "high",
             "summary": f"{vclass} precondition on {path}", "evidence": "",
             "suggested_test": "", "basis": "derived", "proactive_leg": vclass,
             "_leg_runs": runs if runs is not None else []}
        try:
            await self.confirm(f, exchange.model_copy())
        finally:
            f.pop("_leg_runs", None)
        return f if f.get("confirmed") else None

    async def precondition(self, node, exchange):
        """Legs the node's shape warrants, run regardless of agent labels.
        Returns only CONFIRMED findings. Each dispatch is appended to `leg_log`
        ({"endpoint": "METHOD path", "vulnerability_class", "principal", "runs"}) so
        the coverage gap feed can read a clean sweep as an executed leg."""
        args = self.args
        path = node.get("path", "/")
        endpoint = f"{(node.get('method') or 'GET').upper()} {path}"
        confirmed = []
        for vclass, ex in self._shape_legs(node, exchange):
            if args.objective_class and vclass != args.objective_class:
                continue
            entry: dict = {"endpoint": endpoint, "vulnerability_class": vclass,
                           "principal": self.principal_for(ex), "runs": []}
            self.leg_log.append(entry)
            try:
                r = await self.confirm_leg(vclass, ex, path, runs=entry["runs"])
            except SafetyGateBlocked as e:
                entry["runs"].append({"leg": None, "status": "blocked", "confirmed": False,
                                      "reason": f"{type(e).__name__}: {e}"[:180]})
                raise
            if r:
                confirmed.append(r)
        return confirmed

    def warranted(self, node, exchange):
        args = self.args
        return any(
            not args.objective_class or vclass == args.objective_class
            for vclass, _ in self._shape_legs(node, exchange))

    def _shape_legs(self, node, exchange):
        """The legs the node's shape warrants; a serialized Java object is one only with
        validators.deserialization.execution_proof on."""
        args = self.args
        return list(shape_precondition_legs(node, exchange, args.roles, args.base_url,
                                            gate=run_gate(args.run_context))) + [
            (f.vulnerability_class, exchange) for f in java_object_finding(
                exchange, getattr(getattr(self, "val", None), "_deser", None))]
