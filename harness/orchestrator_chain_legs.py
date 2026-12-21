"""orchestrator_chain_legs.py -- Stage 2 of investigate_engagement: the header audit and the confirmation legs.

ARC-9 split of the old 2,600-line `investigate_engagement`: the body moved verbatim, cut at
top-level statements. The stage takes the outputs it reads as typed parameters and returns its own output
(orchestrator_chain_stages.py, refactor item 3)."""
from __future__ import annotations

import asyncio
from urllib.parse import urlsplit
import uuid

# FR-6: need the module too (the driver scope reads its ambient run) -- aliased because
# investigate_engagement and several methods have a `run_context` parameter that would shadow it.
from harness.orchestrator_chain_stages import (
    DiscoveryOut, EngagementArgs, EngagementValidators, LegsOut, carry,
)
from harness import run_context as _run_context_mod
from harness import confirmation_gate, evidence, global_throttle, scope_discovery, store
from harness.orchestrator_chain_support import (
    _ConfirmationCache,
    _access_control_shape_gap,
    _auth_sequence_shape_gap,
    _harvest_object_ids,
    _record_no_applicable_leg,
    _ssti_readback_urls,
)
from harness.orchestrator_helpers import log, shape_precondition_legs
from harness.orchestrator_review import universal_header_audit
# W-16: the single TargetTransport. Imported by name (not as the module) because
# investigate_engagement has a `run_context` parameter that would shadow the module;
# `transport_for(run_context, ...)` then reads as "use this run's transport, or a
# standalone one when it is None".
from harness.run_context import transport_for
from harness.safety_gate import run_gate
from harness.telemetry import record_error as _record_error
from harness.telemetry import record_swallowed_exception as _record_swallowed


def _run_id(run) -> str:
    """The run's id for its telemetry bucket ("" when the engagement has no run)."""
    return getattr(run, "run_id", "") or ""


def _leg_failed(error: Exception, exchange, run=None) -> None:
    """A confirmation leg raised: count and log it for `run`. The finding stays
    unconfirmed and no verdict changes."""
    _record_error("chain_leg", error, detail=exchange.url, run_id=_run_id(run))


# The engagement legs a declared label routes to (validators/routing.py), by factory
# name: (EngagementValidators field, class the finding is validated as, leg label
# stamped on confirmed_by_leg, confidence floor). auth_sequence is dispatched apart
# (it has a shape gap and validates the label itself).
ENGAGEMENT_LEGS: dict[str, tuple[str, str, str, float]] = {
    "dom_xss": ("_domxss", "dom_xss", "dom-xss", 0.95),
    "browser_xss": ("_bxss", "xss", "browser-xss", 0.95),
    "jwt_forge": ("_jwt", "jwt", "jwt-forge", 0.9),
    "ssrf": ("_ssrf", "ssrf", "ssrf", 0.95),
    "xxe": ("_xxe", "xxe", "xxe", 0.95),
    "sqlmap": ("_sqlmap", "sqli", "sqlmap", 0.95),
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
    """Every engagement leg, bound to `run_context`, from the one validator factory
    (refactor item 1)."""
    factory = engagement_factory(orch)
    run = run_context
    legs = EngagementValidators()

    def build(name, **overrides):
        return factory.build(name, run_context=run, **overrides)

    # WL-04: the declared-ownership source (D1 seam); None means a cross-identity
    # match is a `supported` lead, never a confirmation.
    legs._xval = build("cross_identity", ownership=ownership)
    # Single-principal IDOR read-differential, seeded with foreign ids observed in the
    # run and any target ids the operator declared. Alone it never confirms (RV-D2).
    legs._idor_read = build("idor_read", ownership=ownership, candidate_ids=(
        list(factory.section("idor_read").get("candidate_ids", []) or [])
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
    legs._race = build("race_condition")
    legs._sqlmap = build("sqlmap", quick_only=bool(stop_on_confirm and objective_class == "sqli"))
    return legs


class ChainLegsMixin:
    async def _engagement_stage_legs(self, args: EngagementArgs, disc: DiscoveryOut) -> LegsOut:
        """Header audit and the confirmation legs: the run's execution registry, the validators the
        worklist confirms with, and the `_probe`/`_confirm`/`_apply`/`_precondition` closures
        the later stages drive."""
        legs = LegsOut()
        legs.workflow_results = carry(disc, 'workflow_results')
        from harness import engagement_builder
        from harness import role_crawl
        disc._instr.phases.begin("header_audit")
        # Universal header audit: run CORS, CSP, verbose-error validators
        # against EVERY captured exchange from discovery + feature_crawl.
        # This catches header-level issues the LLM agents never labelled.
        legs._all_captured = list(getattr(disc.rc, "captured", None) or [])
        try:
            legs._all_captured.extend(disc.feature_caps)  # noqa: F821 -- set in the feature_crawl block above
        except NameError:
            pass
        if not (args.stop_on_confirm and args.objective_class):
            try:
                await universal_header_audit(self, disc.state, legs._all_captured, run_context=args.run_context)
            except Exception as e:  # boundary: error recorded in the result's errors
                log.warning("investigate_engagement: universal header audit failed: %s", e)
                disc._errors.append({"phase": "universal_header_audit", "error": f"{type(e).__name__}: {e}"})
                _record_swallowed("universal_header_audit", e, run_id=_run_id(args.run_context))

        async def _probe(exchange, hypothesis, specialty, sb):
            # ARCH-1: forward THIS engagement's run_context so the iterative
            # probe's sends spend the run's budget/transport, not a throwaway one.
            return await self.run_active_probe(exchange, hypothesis, specialty,
                                               step_budget=sb, run_context=args.run_context,
                                               deadline=disc._investigation_deadline)
        legs._probe = _probe

        # Cross-identity confirmation for the investigation path: register the
        # roles as replay identities and confirm access-control findings the
        # iterative agent reaches -- turning its unconfirmed guesses into
        # deterministically CONFIRMED findings (via the Autorize-style replay), so
        # a proven bug lands as `validated` and outranks the model's claims.
        from harness import identity_headers
        from harness.validators.base import ValidationResult
        from harness import missing_auth_probe
        from harness.models import Finding
        host = urlsplit(args.base_url).hostname or ""
        if args.run_context is not None:
            declarations = self.settings.engagement.declared_workflows or []
            if declarations:
                try:
                    executed = await engagement_builder.execute_declared_workflows(
                        declarations, args.run_context)
                    legs.workflow_results = [r.to_dict() for r in executed]
                except Exception as e:  # boundary: error recorded in the result's errors
                    disc._errors.append({"phase": "declared_workflows",
                                       "error": f"{type(e).__name__}: {e}"})
        for r in args.roles:
            if r.headers:
                # Register under a DISTINCT principal id (R10): two same-role users
                # with different credentials must not overwrite each other under a
                # shared `role` key. Role is still carried for privilege checks.
                identity_headers.set_identity(host, r.principal_id(), dict(r.headers), r.role,
                                              lease=args.identity_lease)
        legs.ownership = self._configure_ownership(args.base_url, engagement_owners=getattr(disc.state, "owners", None),
                                                 run_context=args.run_context, install=False)
        if args.run_context is not None:
            # R11-5: the engagement's protected routes, for the write checks.
            args.run_context.protected_paths = list(getattr(disc.state, "protected_paths", None) or [])
        if (legs.ownership is None and args.run_context is not None
                and self._experiments_config().enabled):
            # Ticket G: share ONE ledger between the experiment cycle and the
            # cross-identity validator, so an ownership fact an experiment
            # establishes is what that validator consults.
            legs.ownership = self._experiment_ownership(disc.state, args.run_context, args.base_url)
        # Refactor item 1: every leg comes from the one validator factory, from this
        # run's config and bound to this run (build_engagement_validators).
        val = legs.validators = build_engagement_validators(
            self, run_context=args.run_context, ownership=legs.ownership, roles=args.roles,
            all_captured=legs._all_captured, state=disc.state,
            stop_on_confirm=args.stop_on_confirm, objective_class=args.objective_class)
        from harness.validators.routing import (ACCESS_CONTROL, MISSING_AUTH, NO_LEG,
                                                WRITE_INTEGRITY, engagement_leg)

        # Memoisation cache: avoid re-running the same validator on the same
        # endpoint during one investigate_engagement() call (see _ConfirmationCache).
        from harness.validators.base import (
            ValidationResult as _VR, observed_result_of, proof_artifact_kwargs)
        # E4: `_exec_registry` (made before the header audit) is also read by the
        # model-review path (orchestrator_confirm._validate_findings) through
        # run_context, so a check that ran for the worklist is not run again for the
        # review or the drive.
        legs._cached_validate = _ConfirmationCache(
            args.run_context, lambda cls, exchange: _rb4_case(cls, exchange).case_id,
            registry=disc._exec_registry).confirm

        # RB-4/INV-2: this path (worklist_investigator's confirm_fn for agent
        # findings, and its precondition_fn for every shape-driven leg dispatch
        # through _confirm/_apply below) used to stamp `confirmed`/
        # `confirmed_by_leg` with NO persisted ProofRecord and NO evidence_ledger
        # VALIDATION_DECISION behind it -- the exact GT04/05/06 gap INV-2 traced
        # (docs/investigations/INV-2-proof-gap.md). One run-scoped id (not
        # per-call) so every case _apply builds this run shares a stable
        # run_id, matching how PASS1's RunContext-derived run_id is stable across
        # one analyze() call.
        _rb4_run_id = args.run_context.run_id if args.run_context is not None else uuid.uuid4().hex
        from harness.categories import canonicalize as _rb4_canon
        from harness import evidence_ledger

        def _rb4_principal_for(exchange) -> str:
            """Best-effort identity label for the case: the role whose headers
            match this exchange's request headers, else "" (anonymous/unlabelled).
            Only affects case-identity bookkeeping, never the confirmation verdict."""
            hdrs = dict(exchange.request_headers or {})
            if not hdrs:
                return "anonymous"
            for r in args.roles:
                if dict(r.headers or {}) == hdrs:
                    pid = getattr(r, "principal_id", None)
                    return str(pid()) if callable(pid) else (getattr(r, "role", None) or "")
            return ""

        def _rb4_case(vulnerability_class, exchange):
            """The case _apply binds a graph-loop confirmation to."""
            check_id = _rb4_canon(vulnerability_class or "") or (vulnerability_class or "")
            template_id = evidence._short(
                (exchange.method or "").upper(), exchange.url or "", exchange.request_body or "")
            return evidence.TestCaseRef.make(
                run_id=_rb4_run_id, request_template_id=template_id,
                check_id=check_id, principal_id=_rb4_principal_for(exchange))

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

        async def _bind_stored(finding, res, validator_name, exchange, **binding):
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
                                        run_id=_run_id(args.run_context), **binding)
            except Exception as e:  # boundary: bookkeeping never sinks the graph loop
                log.debug("r5: binding %s proof to stored findings failed on %s: %s",
                          validator_name, exchange.url, e)
        legs._bind_stored = _bind_stored

        async def _apply(finding, res, leg, floor, exchange):
            # I04: an unconfirmed check that leaves a human-verifiable candidate
            # puts its copy-ready steps in the finding's next step.
            _guide = getattr(res, "manual_verification", "") if res is not None else ""
            if _guide and not res.confirmed:
                _previous = (finding.get("suggested_test") or "").strip()
                finding["manual_verification"] = _guide
                finding["suggested_test"] = _guide + (
                    f"\n\nAgent suggestion: {_previous}"
                    if _previous and _guide not in _previous else "")
            if res is not None and evidence.status_confirms(res.status) and res.confirmed:
                # Step 4: the STRUCTURED leg name, set with the flag by the one
                # writer (batch H); the proof is bound below once persisted.
                confirmation_gate.confirm_finding(finding, None, leg=leg.replace("-", "_"))
                finding["confidence"] = max(float(finding.get("confidence", 0) or 0), float(res.confidence or floor))
                finding["evidence"] = ((finding.get("evidence") or "") + f" || {leg} CONFIRMED: "
                                       + (res.summary or "")).strip(" |")
                if getattr(res, "header_fingerprint", ""):
                    finding["header_fingerprint"] = res.header_fingerprint   # E2: issue grouping
                # RB-4/INV-2: route this GENUINE confirmation through the SAME
                # proof persistence + evidence_ledger emission PASS1's
                # _validate_findings uses (ConfirmMixin._persist_confirmation_proof)
                # -- reused, not reimplemented. Only reached when res.confirmed is
                # True (this whole block is inside that check), so a suppressed/
                # not-confirmed leg NEVER builds a case or persists a proof here --
                # no orphan proofs. Best-effort: any failure is logged and
                # swallowed, exactly like the coverage-driven leg's _coverage_proof
                # -- a proof/ledger hiccup must never sink the graph loop or alter
                # the confirmation this function already decided above.
                try:
                    case = _rb4_case(finding.get("vulnerability_class") or "", exchange)
                    validator_name = leg.replace("-", "_")
                    ok, proof_dict, reason = await self._persist_confirmation_proof(
                        case=case, validator_name=validator_name,
                        status=res.status, confirmed=res.confirmed,
                        observed_result=observed_result_of(res),
                        proof_artifacts=proof_artifact_kwargs(res),
                        finding_ref=case.case_id,
                        ledger_summary=(f"{validator_name}: {res.status} (confirmed)"
                                        + (f" -- {res.summary}" if res.summary else "")),
                        ledger_data={"validator": validator_name, "status": res.status,
                                     "confirmed": True, "confidence": res.confidence,
                                     "evidence": (res.evidence or "")[:1000]},
                        run_id=_run_id(args.run_context))
                    if ok:
                        confirmation_gate.confirm_finding(
                            finding, {**proof_dict, "case_id": case.case_id}, leg=validator_name)
                        # r5: bind the proof to the stored finding of its own
                        # class (and proven parameter) on this route, so the
                        # findings table carries the confirmation too.
                        await _bind_stored(finding, res, validator_name, exchange)
                        # The shape-driven legs' own probes (e.g.
                        # CrossIdentityValidator) don't thread case_ref through the
                        # shared TargetTransport, so a real reconstruct_persisted()
                        # read would otherwise see no EXECUTION event at all for
                        # this case (what_sent/what_came_back would stay empty even
                        # though `complete` is already True from VALIDATION_DECISION
                        # above). Stamp one summary EXECUTION event from data
                        # already in hand here -- instrumentation only, via the
                        # SAME evidence_ledger.emit API, never a second ledger.
                        evidence_ledger.emit(
                            evidence_ledger.EventType.EXECUTION, case.case_id,
                            f"{validator_name} probe against {exchange.url}"[:500],
                            data={"request": f"{(exchange.method or 'GET').upper()} {exchange.url}",
                                  "response": (res.evidence or res.summary or "")[:1000]},
                            provenance=evidence_ledger.Provenance.capture(
                                config=getattr(self, "config", {})),
                            case_ref=case.case_id, run_id=_run_id(args.run_context))
                    else:
                        log.debug("RB-4: engagement-path proof persistence failed for "
                                 "%s leg on %s: %s", validator_name, exchange.url, reason)
                except Exception as e:  # boundary: logged at debug
                    log.debug("RB-4: engagement-path proof bookkeeping failed for "
                             "%s leg on %s: %s", leg, exchange.url, e)

        def _as_finding(finding, default_class):
            return Finding(vulnerability_class=finding.get("vulnerability_class") or default_class,
                           confidence=float(finding.get("confidence", 0.5) or 0.5),
                           severity=finding.get("severity") or "medium",
                           summary=finding.get("summary") or default_class,
                           evidence=finding.get("evidence") or "",
                           suggested_test=finding.get("suggested_test") or "", basis="derived",
                           parameter_location=str(finding.get("parameter_location") or ""),
                           parameter_name=str(finding.get("parameter_name") or ""))
        legs._as_finding = _as_finding

        _protected: list = []   # RV-S: this target's declared routes, built on first use

        async def _confirm(finding, exchange):
            """Dispatch a finding to the deterministic confirmation leg for its class:
            access-control -> cross-identity replay; xss -> headless-browser execution.
            A confirmed finding is upgraded in place; anything else is left untouched."""
            vc = (finding.get("vulnerability_class") or "")
            low = vc.lower()
            _method = (exchange.method or "GET").upper()
            # Refactor item 5: the leg is decided by validators/routing.py -- the
            # shape rules first, then each leg class's `engagement_labels`.
            _leg = engagement_leg(vc, _method, exchange, write_integrity_enabled=(
                self.settings.validators.write_integrity.enabled is not False))
            if _leg == MISSING_AUTH:
                # Replay the captured read with every credential stripped. This is
                # not an IDOR/BFLA comparison and needs no second user. An anonymous
                # payload confirms only for a route declared protected (RV-G R15).
                # A model label or a privileged-looking path is a hypothesis, not
                # that declaration (RV-M M1); the operator's list of protected path
                # patterns is (RV-S: authz.protected_paths in config, plus the
                # engagement's protected_paths). A listed route must also return
                # the authenticated baseline's payload to the anonymous replay; an
                # unlisted route stays an unconfirmed `unauthenticated_access`
                # candidate.
                try:
                    from harness import protected_routes
                    parts = urlsplit(exchange.url)
                    path = parts.path or "/"
                    if parts.query:
                        path += "?" + parts.query
                    method = (exchange.method or "GET").upper()
                    if not _protected:
                        _protected.append(protected_routes.ProtectedRoutes.for_target(
                            self.config, args.base_url,
                            engagement_paths=getattr(disc.state, "protected_paths", None)))
                    declared = _protected[0].match(method, exchange.url)
                    baseline = exchange.request_headers
                    # The anonymous replay keeps only public headers, so a supplied
                    # identity's custom header (X-Tenant) never rides along on it;
                    # the same names count as the baseline's credentials, so an app
                    # that authenticates only through one can confirm (RV-S
                    # residuals 2 and 3).
                    supplied = {k.lower() for r in args.roles for k in (r.headers or {})}

                    def _credential(name):
                        return missing_auth_probe.credential_header(name, supplied)

                    if declared is not None and not any(_credential(k) for k in (baseline or {})):
                        # The probe identity of an anonymously reached node is
                        # anonymous, so the baseline borrows the highest-trust
                        # supplied identity's credential headers.
                        authed = [r for r in args.roles if any(_credential(k) for k in (r.headers or {}))]
                        if authed:
                            top = max(authed, key=lambda r: role_crawl._trust(r.role))
                            baseline = {**(baseline or {}), **{
                                k: v for k, v in top.headers.items() if _credential(k)}}
                    # ARC-7: the probe sends only through a run. This analysis's run
                    # (or the enclosing one) when there is one, else a standalone one
                    # that is closed here.
                    _probe_run = args.run_context or _run_context_mod.current_run_context()
                    _probe_owned = None
                    if _probe_run is None:
                        _probe_owned = _probe_run = _run_context_mod.standalone_context(
                            self.allowed_hosts, config=self.config, active_mode=True)
                    try:
                        outcome = await missing_auth_probe.probe(
                            args.base_url, (method, path),
                            allowed_hosts=self.allowed_hosts,
                            baseline_headers=baseline,
                            send_garbage_token=False,
                            expected_protected=declared is not None,
                            protected_baseline=True,
                            run_context=_probe_run,
                            identity_headers=supplied)
                    finally:
                        if _probe_owned is not None:
                            await _probe_owned.aclose()
                    if outcome.finding is not None:
                        proof = outcome.finding
                        why = (f" Route declared protected by {declared.describe()}."
                               if declared is not None else "")
                        await _apply(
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
                            # say how to declare it (I16), in the next step only, so
                            # the summary and evidence stay as they were.
                            _hint = _protected[0].declaration_hint(method, exchange.url)
                            _previous = (finding.get("suggested_test") or "").strip()
                            if _hint and _hint not in _previous:
                                finding["suggested_test"] = (
                                    f"{_hint}\n\n{_previous}" if _previous else _hint)
                except Exception as _leg_error:  # boundary: the leg error is recorded; the finding stays unconfirmed
                    return _leg_failed(_leg_error, exchange, args.run_context)
            elif _leg == WRITE_INTEGRITY:
                # Before access control: "cross_identity_write" and friends are
                # creates this leg reads back and deletes, not object reads.
                try:
                    await _apply(finding, await legs._cached_validate(val._wi, _as_finding(finding, "write_integrity"), exchange, routed_class="write_integrity"),
                           "write-integrity", 0.9, exchange)
                except Exception as _leg_error:  # boundary: the leg error is recorded; the finding stays unconfirmed
                    return _leg_failed(_leg_error, exchange, args.run_context)
            elif _leg == ACCESS_CONTROL:
                _gap = _access_control_shape_gap(exchange, val._xval)
                if _gap:
                    # No baseline GET to a POST route, no replay of a list read.
                    _record_no_applicable_leg(finding, "cross-identity", _gap)
                    return
                # populate the candidate baseline: the probe role's own response.
                # A write takes its own owner baseline inside the write leg.
                if (_method == "GET" and exchange.response_status is None
                        and scope_discovery.is_host_allowed(exchange.url, self.allowed_hosts)):
                    # W-16: baseline read through the single TargetTransport (this run's
                    # when present, else a standalone one). send_creds forwards the probe
                    # role's own credentials; max_redirects=0 == follow_redirects=False.
                    _tt, _owned = transport_for(args.run_context, allowed_hosts=self.allowed_hosts,
                                                config=self.config, active_mode=True)
                    try:
                        await global_throttle.acquire()
                        out = await _tt.send_creds("GET", exchange.url,
                                                   capability="access_control_baseline",
                                                   headers=exchange.request_headers, max_redirects=0)
                        if not out.ok:
                            return
                        exchange.response_status, exchange.response_body = out.status, (out.body or "")
                    except Exception as _leg_error:  # boundary: the leg error is recorded; the finding stays unconfirmed
                        return _leg_failed(_leg_error, exchange, args.run_context)
                    finally:
                        if _owned is not None:
                            await _owned.aclose()
                try:
                    await _apply(finding, await legs._cached_validate(val._xval, _as_finding(finding, "idor"), exchange, routed_class="idor"), "cross-identity", 0.9, exchange)
                    # Single-principal follow-up: if no second identity confirmed a
                    # cross-identity breach, run the object-id read differential
                    # (own vs foreign vs absent) as the captured principal. It never
                    # confirms (RV-D2), so `_apply` leaves the finding unconfirmed
                    # and keeps only any manual-verification guidance it carries.
                    if not finding.get("confirmed"):
                        await _apply(finding, await legs._cached_validate(val._idor_read, _as_finding(finding, "idor"), exchange, routed_class="idor"), "idor-read", 0.75, exchange)
                except Exception as _leg_error:  # boundary: the leg error is recorded; the finding stays unconfirmed
                    return _leg_failed(_leg_error, exchange, args.run_context)
            elif _leg == "auth_sequence":
                # Only an ACCOUNT enumeration is this leg's ("Broken Object/Resource
                # Enumeration" is not), and only on a captured credential write.
                _gap = _auth_sequence_shape_gap(exchange)
                if _gap:
                    _record_no_applicable_leg(finding, "auth-sequence", _gap)
                    return
                try:
                    await _apply(finding, await legs._cached_validate(val._auth, _as_finding(finding, low or "broken_authentication"), exchange, routed_class=low or "broken_authentication"),
                           "auth-sequence", 0.85, exchange)
                except Exception as _leg_error:  # boundary: the leg error is recorded; the finding stays unconfirmed
                    return _leg_failed(_leg_error, exchange, args.run_context)
            elif _leg != NO_LEG:
                attr, routed, leg_label, floor = ENGAGEMENT_LEGS[_leg]
                try:
                    await _apply(finding, await legs._cached_validate(
                        getattr(val, attr), _as_finding(finding, routed), exchange,
                        routed_class=routed), leg_label, floor, exchange)
                    # reflected browser_xss handles GET reflections; a write-shaped
                    # exchange may instead be a STORED-XSS plant point -- try that leg too.
                    if (_leg == "browser_xss" and not finding.get("confirmed")
                            and _method in ("POST", "PUT", "PATCH")):
                        await _apply(finding, await legs._cached_validate(val._sxss, _as_finding(finding, "xss"), exchange, routed_class="xss"), "stored-xss", 0.9, exchange)
                except Exception as _leg_error:  # boundary: the leg error is recorded; the finding stays unconfirmed
                    return _leg_failed(_leg_error, exchange, args.run_context)
            else:
                # r5: "Information Disclosure", "Exposed ... Data" on a non-admin
                # read: no engagement leg tests the class. Say so; never a negative.
                _record_no_applicable_leg(
                    finding, "", f"no engagement confirmation leg tests class {vc!r}")
        legs._confirm = _confirm

        # --- proactive, precondition-driven leg routing (HANDOVER_6 §4) ---------
        # Run a confirmation leg wherever the ENDPOINT'S SHAPE warrants it, not only
        # where an agent already produced a matching finding. Shape routing is the
        # module-level `shape_precondition_legs` (pure, unit-tested); the legs
        # themselves are the same deterministic validators `_confirm` dispatches to,
        # so we reuse `_confirm` here and keep only what it CONFIRMS.
        async def _confirm_leg(vclass, exchange, path):
            """Synthesise a low-confidence hypothesis of `vclass`, run it through the
            shared `_confirm` dispatcher, and return it only if a leg CONFIRMED it.
            Runs on an isolated copy so a leg that populates a baseline response
            (cross-identity) can't mutate the exchange the agent probe later uses."""
            f = {"vulnerability_class": vclass, "confidence": 0.3, "severity": "high",
                 "summary": f"{vclass} precondition on {path}", "evidence": "",
                 "suggested_test": "", "basis": "derived", "proactive_leg": vclass}
            await _confirm(f, exchange.model_copy())
            return f if f.get("confirmed") else None
        legs._confirm_leg = _confirm_leg

        async def _precondition(node, exchange):
            """Legs the node's shape warrants, run regardless of agent labels.
            Returns only CONFIRMED findings."""
            path = node.get("path", "/")
            confirmed = []
            for vclass, ex in shape_precondition_legs(node, exchange, args.roles, args.base_url,
                                                        gate=run_gate(args.run_context)):
                if args.objective_class and vclass != args.objective_class:
                    continue
                r = await _confirm_leg(vclass, ex, path)
                if r:
                    confirmed.append(r)
            return confirmed
        legs._precondition = _precondition

        # Lets the worklist spend its precondition budget only on nodes that
        # warrant a leg (pure: shape routing sends nothing).
        _precondition.warranted = lambda node, exchange: any(
            not args.objective_class or vclass == args.objective_class
            for vclass, _ in shape_precondition_legs(node, exchange, args.roles, args.base_url,
                                                     gate=run_gate(args.run_context)))
        return legs
