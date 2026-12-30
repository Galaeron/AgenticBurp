"""orchestrator_chain_coverage.py -- Stage 5 of investigate_engagement: the coverage drive.

One stage of `investigate_engagement`, cut at top-level statements. The stage takes the outputs it reads as typed parameters and returns its own output
(orchestrator_chain_stages.py).

The stage is a short driver. `_CoverageDrive` holds one drive's leg callables: it is
built from the typed stage outputs it reads (args, disc, legs, wl) and writes only the
coverage output (`cov`) and the shared objects inside the others (the state, the
queue, the error list), as the single function's closures did."""
from __future__ import annotations

import time

from harness.orchestrator_chain_stages import (
    CoverageOut, DiscoveryOut, EngagementArgs, LegsOut, WorklistOut,
)
from harness.coverage_model import derive_input_cases_from_template
from harness.models import HttpExchange
from harness.run_queue import QueueItem
from harness.orchestrator_chain_support import _CAPTURE_INPUT_LOCATIONS, _unbuilt
from harness.orchestrator_helpers import coverage_confirmation_finding, log
from harness.validators.injection_targets import REQUEST_LEVEL_INPUTS, case_target

# Checks whose time share is kept per identity: they compare identities.
_PER_IDENTITY_SHARE = frozenset({"cross_identity", "idor_read"})
# Registered validators with check-specific oracles, driven from the registry.
# Generic recon/crypto is not wired here: its aggregate verdict cannot establish
# each individual header, metadata, method or TLS check. security_headers,
# error_handling and content_exposure are passive: they judge the captured
# response. listing_exposure, filter_bypass, metrics_exposure, sensitive_file and
# well_known send GETs (exposure_leads). client_trust (BUSL-02), websocket
# (CLNT-10) and oauth (ATHZ-05) each answer one row; capability_for_check holds
# their gates and shapes.
_REGISTRY_LEGS = ("sqlmap", "csp", "cors", "header_injection", "http_request_smuggling",
                  "race_condition", "security_headers", "error_handling",
                  "content_exposure", "listing_exposure", "filter_bypass",
                  "metrics_exposure", "sensitive_file", "well_known",
                  "client_trust", "websocket", "oauth", "business_flow",
                  "saml_signature", "prototype_pollution", "jndi_injection",
                  "identity_drift", "query_injection", "authz_reads",
                  "graphql_authz", "uniqueness_race", "one_time_credential",
                  "optimistic_lock", "browser_messages", "client_injection",
                  "code_eval", "argument_option", "page_directives",
                  "type_confusion", "repeated_parameters", "browser_isolation", "oauth_flow", "reset_flow",
                  "session_puzzling", "parallel_sessions", "computable_ids", "lookalike_name", "captcha_bypass",
                  "passkey", "password_checks",
                  "mail_header", "mail_command", "export_formula", "format_string",
                  "upload_photo", "upload_two_kinds", "upload_active", "upload_tools", "remote_include",
                  "reach_metadata", "reach_services", "reach_protocols", "reach_filter",
                  "soap_action", "xml_value", "stream_event",
                  "browser_storage",
                  "upload_settings", "upload_archive", "upload_race",
                  "desync_http2", "desync_length", "request_capture", "padding_oracle", "weak_cipher", "pseudo_headers", "parser_disagreement")


def _pid(r):
    """A role's DURABLE PRINCIPAL id, matching the coverage identity, so two
    same-role accounts don't collapse/overwrite."""
    p = getattr(r, "principal_id", None)
    return str(p()) if callable(p) else (getattr(r, "role", None) or "anonymous")


def _vr(check, status, summary):
    from harness.validators.base import ValidationResult
    return ValidationResult(check.confirmation, status, check.vulnerability_class, summary=summary)


def _missing_principal_block(blocks, ep_key, identity, action):
    """Count one check blocked because `identity` holds no capture of `ep_key`; the
    pair is reported once, with how many checks it blocked."""
    block = blocks.setdefault((ep_key, identity), {
        "endpoint": ep_key, "identity": identity,
        "missing": "no request captured as this identity",
        "action": action + " (or add it to the role crawl seed)",
        "checks_affected": 0})
    block["checks_affected"] += 1


class ChainCoverageMixin:
    async def _engagement_stage_coverage(self, args: EngagementArgs, disc: DiscoveryOut, legs: LegsOut, wl: WorklistOut) -> CoverageOut:
        """The coverage drive: reconcile the finished engagement into the coverage matrix and
        run its legs, with the retry rollover and the request-bound phase end.

        Every applicable check of the identity x endpoint x check matrix is confirmed /
        detected (from real findings), not_detected (only from a REAL driven leg
        execution), or skipped WITH A REASON, so "what was NOT tested and why" is
        answerable. `investigated_keys` only phrases the skip reason for legs that were
        never recorded as executed; it never infers a not_detected."""
        cov = CoverageOut()
        cov.coverage_checkpoint = args.coverage_checkpoint
        await self._coverage_step_open(disc, wl, cov)
        cov.coverage: dict = {}
        # The driven tracker, kept so retry rounds' findings can be recorded into it
        # (coverage_tracker.refresh_after_retry_rounds).
        cov._coverage_trackers: list = []
        cov._prerequisite_blocks: dict = {}   # (endpoint, identity) -> grouped entry
        # What the final pass needs to go on with the drive -- its leg callable,
        # its mode and the share ledger. The replays the per-endpoint share held are
        # "held_replay" items on the run queue (one per cell); `_held_pass` is the one
        # the final pass is replaying now.
        cov._drive_hooks: dict = {}
        cov._held_pass: dict = {"cell": None, "entry": None, "stop_at": None}
        try:
            from harness import coverage_tracker
            coverage_kwargs = self._coverage_step_checkpoint(disc, cov)
            investigated_paths = {o.get("path") for o in wl.outcomes if o.get("path")}
            cov.investigated_keys = {k for k in disc.state.endpoints
                                     if k.split(" ", 1)[-1] in investigated_paths}
            if self.engagement_coverage_drive:
                # Build a confirmation->validator map and actively fire each
                # applicable leg-backed cell, recording the real leg status.
                drive = _CoverageDrive(self, args, disc, legs, wl, cov)
                await drive.run(coverage_kwargs)
                await self._coverage_step_gap_feed(args, disc, wl, cov)
            else:
                cov.coverage = coverage_tracker.build_coverage(disc.state, args.roles,
                                                               investigated_keys=cov.investigated_keys)
        except Exception as e:  # boundary: coverage is a report layer -- never sink the run
            log.warning("investigate_engagement: coverage build failed: %s", e)
            disc._errors.append({"phase": "coverage_build", "error": f"{type(e).__name__}: {e}"})
        return cov

    async def _coverage_step_open(self, disc: DiscoveryOut, wl: WorklistOut, cov: CoverageOut) -> None:
        """Begin the phase: release the coverage request reserve and set the drive's end."""
        disc._instr.phases.begin("coverage_drive")
        cov._requests_before_coverage = getattr(disc._run_budget, "used", None)
        if disc._coverage_hold:
            if wl._overlap is not None:   # the reserve is the drive's: the review stops here
                await wl._overlap.drain("coverage request reserve")
            disc._queue.release_requests("coverage")
        # engagement.coverage_drive_rollover (off by default): the drive also gets
        # the time the last sliced phase left unused (RunQueue.rollover); the drive's end
        # is the queue's stop time for the coverage phase, clamped to the investigation
        # deadline when it took a rollover. r11's chain rounds used 0.4 s of a 3 h slice
        # while the drive stopped at its own 5 h with 283 legs not attempted. The
        # per-endpoint check share stays a share of coverage_drive_seconds.
        cov._coverage_rollover = 0.0
        cov._coverage_deadline = None
        if self.coverage_drive_seconds > 0:
            if self.settings.engagement.coverage_drive_rollover:
                cov._coverage_rollover = disc._queue.rollover()
            cov._coverage_deadline = disc._queue.stop_phase_at(
                "coverage", time.monotonic() + self.coverage_drive_seconds + cov._coverage_rollover,
                clamp=bool(cov._coverage_rollover))
        disc._instr.phases.set_budget("coverage_drive", disc._budget_left(cov._coverage_deadline))

    async def _coverage_step_gap_feed(self, args: EngagementArgs, disc: DiscoveryOut, wl: WorklistOut,
                                      cov: CoverageOut) -> None:
        """Feed the drive's gap cells (coverage_tracker_gaps) back to the worklist: one
        bounded sweep over the endpoints they name, through the run's worklist sweep, so
        nothing is sent on a new path. Passive mode, a spent request budget, a passed
        deadline or a refusal keeps a gap reported, not fed; a gap is fed once per run.
        The coverage section's `gap_feedback` lists what was fed with its outcome and what
        was not, with the reason. A run with no gap is left as it was."""
        from harness import coverage_tracker
        from harness import coverage_tracker_gaps as gaps
        if not cov._coverage_trackers or not isinstance(cov.coverage, dict):
            return
        tracker = cov._coverage_trackers[-1]
        picked = gaps.select_gaps(
            tracker, active=bool(getattr(self.validator_registry, "active_enabled", False)),
            budget_left=getattr(disc._run_budget, "remaining", None), already_fed=tracker.gap_fed)
        fed, not_fed = picked["fed"], picked["not_fed"]
        if not (fed or not_fed or picked["already_fed"]):
            return
        deadline = disc._investigation_deadline
        if fed and deadline is not None and time.monotonic() >= deadline:
            not_fed, fed = not_fed + gaps.deferred(fed, gaps.NOT_FED_TIME), []
        if fed:
            tracker.gap_fed.update((g["identity"], g["endpoint"], g["check"]) for g in fed)
            sweep: dict = {}
            try:
                outs, found = await wl._investigate(disc.state, args.roles, deadline=deadline,
                                                    only=gaps.endpoints_of(fed), summary_out=sweep)
            except Exception as e:  # boundary: error recorded in the result's errors
                log.warning("investigate_engagement: coverage gap feed failed: %s", e)
                disc._errors.append({"phase": "coverage_gap_feed", "error": f"{type(e).__name__}: {e}"})
                outs, found = [], []
            for o in outs:
                o["gap_feed"] = True
            wl.outcomes.extend(outs)
            wl.all_findings.extend(found)
            # The sweep's shape legs report verdicts, not findings, for a clean run:
            # record them on the fed cells so a clean sweep reads as not_detected.
            recorded = gaps.record_fed_legs(tracker, fed, sweep.get("legs") or [])
            cov.coverage = coverage_tracker.refresh_after_retry_rounds(
                tracker, cov.coverage, disc.state, args.roles, investigated_keys=cov.investigated_keys,
                recorded=recorded)
            fed = gaps.fed_outcomes(tracker, fed, outs, sweep.get("skipped") or [])
            log.info("investigate_engagement: coverage gap feed -- %d gap(s) fed, %d still untested",
                     len(fed), sum(1 for g in fed if g["outcome"] == "still_untested"))
        cov.coverage["gap_feedback"] = gaps.report(gaps.GAP_FEED_CAP, fed, not_fed, picked["already_fed"])

    def _coverage_step_checkpoint(self, disc: DiscoveryOut, cov: CoverageOut) -> dict:
        """The drive's tracker/checkpoint keywords. A caller's checkpoint wins; otherwise
        the journal's, when an earlier attempt got far enough to write one. It is handed
        back every N legs of the drive."""
        coverage_kwargs: dict = {"tracker_out": cov._coverage_trackers}
        # engagement.coverage_drive_workers: passed only above 1, so the default
        # drive is called exactly as before.
        if getattr(self, "coverage_drive_workers", 1) != 1:
            coverage_kwargs["workers"] = self.coverage_drive_workers
        if disc._journal is not None:
            coverage_kwargs["on_checkpoint"] = lambda cp: disc._journal_put("coverage:checkpoint", cp)
            stored = (disc._journal_read(lambda: disc._journal.get("coverage:checkpoint"), None)
                      if disc._resuming and cov.coverage_checkpoint is None else None)
            if stored is not None:
                cov.coverage_checkpoint = stored
                disc._resumed_units["coverage_checkpoint"] = True
        return coverage_kwargs


class _CoverageDrive:
    """One coverage drive: the confirmation->validator map, the replay index of the
    captures, the per-endpoint time share, and the leg callables the tracker drives."""

    def __init__(self, orch, args: EngagementArgs, disc: DiscoveryOut, legs: LegsOut,
                 wl: WorklistOut, cov: CoverageOut):
        from harness import coverage_tracker, worklist_investigator
        self.orch, self.args, self.disc, self.legs, self.wl, self.cov = orch, args, disc, legs, wl, cov
        self.tracker = coverage_tracker
        self.worklist = worklist_investigator
        self.val_by_conf = self._legs_by_confirmation()
        self.role_headers = {_pid(r): dict(r.headers or {}) for r in args.roles}
        self.identity_role = {_pid(r): r.role for r in args.roles}
        self._index_replays()
        # Per-(endpoint, check) wall-time bound while the drive is time-bound:
        # one slow endpoint (a long-poll route captured 23 times in r9) must
        # not take the time every other endpoint's checks needed. Access-control
        # checks compare identities, so each identity gets its own share.
        share = float(getattr(orch, "coverage_endpoint_check_share", 0.0) or 0.0)
        self.check_cap = (orch.coverage_drive_seconds * share
                          if orch.coverage_drive_seconds > 0 and share > 0 else None)
        # The share is the run queue's fairness cap (RunQueue.share_cap_seconds).
        self.check_spent = disc._queue.open_shares(self.check_cap)
        self.check_capped: dict = {}
        # An identity-bound check whose identity holds no capture of the endpoint
        # replays ANOTHER identity's capture with only this identity's credentials
        # (none for anonymous): a capture carries no headers, and _seed_exchange
        # attaches the replaying identity's own. The send takes the same path, gate,
        # mutating rules and ceilings as an own-capture replay. A passive leg judges a
        # captured response, which would be the source's, so it is never substituted.
        self.substitution = bool(getattr(orch, "coverage_identity_substitution", False))
        self.substituted: dict = {}

    def _legs_by_confirmation(self) -> dict:
        """confirmation -> validator: the engagement's legs, a few cheap extra legs and
        the registered check-specific validators, minus the disabled ones."""
        from harness.orchestrator_chain_legs import engagement_factory
        orch, run, val = self.orch, self.args.run_context, self.legs.validators
        factory = engagement_factory(orch)
        by_conf = {
            "cross_identity": val._xval, "idor_read": val._idor_read, "jwt_forge": val._jwt, "browser_xss": val._bxss,
            "stored_xss": val._sxss, "ssrf": val._ssrf, "xxe": val._xxe,
            "command_injection": val._cmdi, "ssti": val._ssti, "path_traversal": val._path,
            "open_redirect": val._redir, "sequence": val._seq, "deserialization_oob": val._deser,
            "auth_sequence": val._auth, "rate_limit": val._rate, "reset_token": val._reset,
            "dom_xss": val._domxss, "toctou": val._toctou, "write_integrity": val._wi,
            # Its override POSTs can create; they are undone through the
            # same restore routes as write_integrity's creates.
            "verb_tamper": factory.build("verb_tamper", run_context=run,
                                         route_inventory=lambda: list(self.disc.state.endpoints)),
            "csrf": factory.build("csrf", run_context=run),
            "nosql": val._nosql, "inband_injection": val._inband,
            "access_bypass": val._abypass, "graphql": val._graphql,
            "file_upload": factory.build("file_upload", run_context=run),
        }
        for name in _REGISTRY_LEGS:
            registered = orch.validator_registry.validators.get(name)
            if registered is not None:
                by_conf[name] = orch.validator_registry.bind_run_context([registered], run)[0]
        if "graphql_authz" in by_conf:   # other identities' captured reads
            by_conf["graphql_authz"].captured = list(self.legs._all_captured or [])
        if "uniqueness_race" in by_conf:
            # write_integrity's restore rule: the engagement's observed routes too.
            by_conf["uniqueness_race"].route_inventory = lambda: list(self.disc.state.endpoints)
        # An explicit disabled setting also applies to locally assembled
        # legs. Never advertise an unavailable validator as executable.
        # cross_identity is the exception: its flag arms the registry's
        # tester-fed instance (off in the committed config), while this leg
        # is built above from the engagement's own identities whatever that
        # flag says. Honouring it here dropped IDOR/BOLA from every drive.
        vs = orch.settings.validators  # a per-validator `enabled` unset = on
        return {name: validator for name, validator in by_conf.items()
                if vs.enabled
                and (name == "cross_identity"
                     or getattr(getattr(vs, name, None), "enabled", None) is not False)}

    def _index_replays(self) -> None:
        """Whether each (endpoint, identity) has a request to replay, worked out ONCE
        here rather than per check. Only requests that were observed as that identity
        count. An identity with none is either credited to a peer (caller-independent
        check) or, for an identity-bound check, replays another identity's capture with
        its own credentials (substitution, `substituted_variants`)."""
        from harness.engagement import capture_identity_key, identity_variants, replayable_variants
        endpoints = self.disc.state.endpoints
        self.replayable = {
            (ep_key, identity): replayable_variants(ep, capture_identity_key(headers))
            for ep_key, ep in endpoints.items() if ep.capture_variants
            for identity, headers in self.role_headers.items()}
        # Captures merged into one replay (replay_dedupe), for the report.
        self.replay_merge: dict = {"captures": 0, "replays": 0, "endpoints": set()}
        for (ep_key, identity), kept in self.replayable.items():
            every = identity_variants(endpoints[ep_key],
                                      capture_identity_key(self.role_headers[identity]))
            self.replay_merge["captures"] += len(every)
            self.replay_merge["replays"] += len(kept)
            if len(kept) < len(every):
                self.replay_merge["endpoints"].add(ep_key)

    def capability_decision(self, check, exchange):
        resolve = getattr(self.orch.validator_registry, "capability_for_check", None)
        if resolve is None:
            # Explicit compatibility for legacy injected registries.
            return {"status": "ready", "reason_code": "legacy_adapter",
                    "reason": "legacy caller capability adapter",
                    "finding_class": check.leg_class or check.vulnerability_class,
                    "mechanism_id": "legacy:" + check.confirmation}
        return resolve(check, exchange, run_context=self.args.run_context,
                       validator=self.val_by_conf.get(check.confirmation, False))

    def known_capture_exchange(self, identity, node):
        # Readiness must never turn an unresolved route placeholder
        # into an allegedly observed id=1 (or repeat a single id for
        # several unrelated placeholders).
        base_url = self.args.base_url
        template = node.get("template") or {}
        slots = (node.get("path") or "").count("{id}")
        ids = template.get("path_ids") or []
        complete = len(ids) == slots and all(v is not None and str(v) not in ("", "{id}") for v in ids)
        legacy = slots == 1 and template.get("object_id") is not None and str(template["object_id"]) not in ("", "{id}")
        if slots and not complete and not legacy:
            return None, {"status": "needs_prerequisite", "reason_code": "missing_object_id",
                          "reason": "route placeholders have no complete observed object identifiers", "finding_class": None}
        if legacy:
            node = dict(node, template=dict(template, object_id=str(template["object_id"])))
        route = self.client_route_of(node)
        if route is not None:
            # A client-side route the run knows only from the page: load
            # the route's own page, its parameters blank.
            node = dict(node, template=node.get("template") or route.template())
            ex = self.worklist._seed_exchange(base_url, node, self.role_headers.get(identity, {}), "")
            return ex.model_copy(update={"url": route.seed_url(base_url)}), None
        return self.worklist._seed_exchange(
            base_url, node, self.role_headers.get(identity, {}), ""), None

    def client_route_of(self, node):
        """The client-side route (client_routes.py) a coverage endpoint with
        no captured request stands for, or None."""
        state = self.disc.state
        key = f"{node.get('method') or 'GET'} {node.get('path') or ''}"
        routes = getattr(state, "client_routes", None)
        if routes is None or key in state.endpoints:
            return None
        try:
            return routes.route_for_key(key)
        except Exception:  # boundary: no client-route mapping; the node keeps its own key
            return None

    async def run_captured_leg(self, identity, method, path, check, case_key=None, node=None,
                               remainder_only=False):
        validator = self.val_by_conf.get(check.confirmation)
        if validator is None:
            return None  # e.g. sqlmap/race_condition -- not driven here
        node = node or {"method": method, "path": path}
        # Replay the captured template for this endpoint if we have
        # one, so the coverage-driven leg sends the real shape too.
        ep_obj = self.disc.state.endpoints.get(f"{method} {path}")
        if "template" not in node and ep_obj is not None and getattr(ep_obj, "template", None):
            node["template"] = ep_obj.template
        ex, problem = self.known_capture_exchange(identity, node)
        capability = problem or self.capability_decision(check, ex)
        if capability["status"] != "ready":
            return self._refused(check, capability)
        leg_case, leg_finding, target = self._leg_finding(
            identity, method, path, check, ex, case_key, capability, remainder_only)
        # The catalog chose this leg for the check's class, so only
        # the result itself (an observation) can say it proved another.
        res = await self.legs._cached_validate(
            validator, leg_finding, ex,
            case_ref=leg_case.case_id if leg_case is not None else "",
            routed_class=capability["finding_class"], catalog_bound=True)
        source = (node.get("capture") or {}).get("substituted_from")
        if source and res is not None:
            res = self._said_substituted(res, source, identity)
        # Bind a case-bound structured proof to this driven leg
        # (concrete parameter case when the driver fanned out to one),
        # so a coverage-driven confirmation carries a stable case id to
        # the proof store -- not just a matrix cell.
        proof_id, case_id = await self.orch._coverage_proof(
            identity=identity, check=check, exchange=ex, result=res,
            case_key=case_key, run_context=self.args.run_context, case=leg_case)
        await self._ingest_confirmation(res, check, ex, method, identity, source, target,
                                        validator, proof_id, case_id)
        return res

    @staticmethod
    def _refused(check, capability):
        status = ("blocked" if capability["status"] == "policy_denied" else
                  "inconclusive" if capability["status"] == "needs_prerequisite" else "skipped")
        refused = _vr(check, status, f"{capability['reason_code']}: {capability['reason']}")
        # Nothing was sent; a missing prerequisite is this capture's.
        return _unbuilt(refused) if capability["status"] == "needs_prerequisite" else refused

    def _leg_finding(self, identity, method, path, check, ex, case_key, capability, remainder_only):
        """(case, finding the leg validates, the parameter target or None)."""
        try:
            leg_case = self.orch._coverage_case(identity=identity, check=check, exchange=ex,
                                                case_key=case_key, run_context=self.args.run_context)
        except (TypeError, ValueError):
            leg_case = None
        leg_finding = self.legs._as_finding({"vulnerability_class": capability["finding_class"]},
                                            capability["finding_class"])
        # Per-parameter dispatch: the driver hands a parameter case only
        # to a leg that can test that input alone; bind the leg to it.
        target = case_target(check.confirmation, case_key) if case_key is not None else None
        # The per-finding mutating ceiling counts per case: each
        # dispatch, per-parameter or request-level, is its own account,
        # keyed on its case, so one leg may spend the per-check ceiling
        # and never starves another input or captured variant. A leg the
        # ceiling cuts off reports itself incomplete, not clean.
        ceiling_key = (leg_case.case_id if leg_case is not None else
                       "|".join((identity, method, path, check.id, *(target or ()))))
        leg_finding = leg_finding.model_copy(update={"finding_id": ceiling_key})
        if target is not None:
            leg_finding = leg_finding.model_copy(update={
                "parameter_location": target[0], "parameter_name": target[1],
                "parameter_only": True})
        elif remainder_only and check.confirmation in REQUEST_LEVEL_INPUTS:
            # Every parameter case was tested alone: the request-level
            # attempt tests only the input no parameter case names.
            leg_finding = leg_finding.model_copy(update={
                "parameter_location": REQUEST_LEVEL_INPUTS[check.confirmation],
                "parameter_name": "", "parameter_only": True})
        return leg_case, leg_finding, target

    @staticmethod
    def _said_substituted(res, source, identity):
        """The cell, the proof and the finding all say whose capture this was; it is
        never this identity's own request."""
        import dataclasses as _dc
        said = (f"substituted_from:{source}: replayed from {source}'s capture "
                f"with {identity}'s credentials substituted")
        return _dc.replace(res, summary=f"{said}; {res.summary or ''}".rstrip("; "),
                           limitation=(f"{said}; {res.limitation}" if res.limitation else ""))

    async def _ingest_confirmation(self, res, check, ex, method, identity, source, target,
                                   validator, proof_id, case_id):
        """A coverage-driven CONFIRMATION enters the SAME finding pipeline as every other
        confirmed finding -- ingested into `state` (=> worklist, summary, report,
        persistence, chain linking), not merely recorded as a matrix cell."""
        cf = coverage_confirmation_finding(res, check, ex.url, identity)
        if cf is not None and source:
            cf.update(replayed_from_identity=source, credential_substitution=True)
        if cf is None:
            return
        if res.confirmed and case_id:
            cf["proof_id"] = proof_id
            cf["case_id"] = case_id
        self.disc.state.ingest_findings(ex.url, method, [cf])
        self.wl.all_findings.append(cf)
        # r10: the stored findings (findings API, report) must hear of
        # the proof too, as the graph loop's do (_bind_stored). Only a
        # confirmed, persisted proof binds; no request is sent here.
        if not (res.status == "confirmed" and res.confirmed and proof_id and case_id):
            return
        legs = self.legs
        leg_name = res.validator or check.confirmation

        def _speaks_for(vulnerability_class, _v=validator, _ex=ex):
            return _v.applies(legs._as_finding(
                {"vulnerability_class": vulnerability_class},
                vulnerability_class), _ex)
        proven = dict(cf)
        if target is not None:
            proven.update(parameter_location=target[0], parameter_name=target[1])
        await legs._bind_stored(
            proven, res, leg_name, ex, principal_bound=True,
            accepts_class=_speaks_for,
            proof_note=f"{leg_name} CONFIRMED: " + (res.summary or "")
            + (f" ({res.evidence})" if res.evidence else ""))

    def capture_peer(self, ep_key, identity, check):
        """For a check whose verdict does not depend on the caller,
        another identity that holds a replayable capture of the endpoint
        runs it for every identity; nothing is sent as this one. None for
        an identity-bound check: that cell stays missing_principal."""
        if not getattr(check, "caller_independent", False):
            return None
        return next((other for other in sorted(self.role_headers)
                     if other != identity and self.replayable.get((ep_key, other))),
                    None)

    @staticmethod
    def covered_elsewhere(peer):
        return {"status": "needs_prerequisite", "reason_code": "covered_by_identity",
                "covered_by": peer, "finding_class": None,
                "reason": f"{peer} holds the capture and runs this caller-independent check"}

    def substituted_variants(self, ep_key, identity, check):
        from harness.engagement import capture_identity_key, substituted_variant
        if (not self.substitution or getattr(check, "caller_independent", False)
                or check.confirmation in self.tracker._PASSIVE_LEG_CONFIRMATIONS
                or identity not in self.role_headers):
            return []
        if (ep_key, identity) not in self.substituted:
            target_key = capture_identity_key(self.role_headers[identity])
            found = []
            for source in sorted(self.role_headers):
                if source == identity:
                    continue
                found = [v for v in (substituted_variant(
                             v, target_key, source, self.role_headers[source])
                             for v in self.replayable.get((ep_key, source)) or [])
                         if v is not None]
                if found:
                    break
            self.substituted[(ep_key, identity)] = found
        return self.substituted[(ep_key, identity)]

    def _own_variants(self, ep_key, ep, identity):
        from harness.engagement import capture_identity_key, replayable_variants
        variants = self.replayable.get((ep_key, identity))
        if variants is None:
            variants = replayable_variants(ep, capture_identity_key(self.role_headers.get(identity, {})))
        return variants

    def captured_readiness(self, identity, method, path, check):
        if check.id == "WSTG-CRYP-01":
            return self.capability_decision(check, HttpExchange(url=self.args.base_url, method="GET"))
        preliminary = self.capability_decision(check, None)
        if preliminary["status"] in {"unsupported", "disabled", "policy_denied"}:
            return preliminary
        ep_key = f"{method} {path}"
        ep = self.disc.state.endpoints.get(ep_key)
        if ep is not None and ep.capture_variants:
            variants = self._own_variants(ep_key, ep, identity)
            if not variants:
                peer = self.capture_peer(ep_key, identity, check)
                if peer is not None:
                    return self.covered_elsewhere(peer)
                variants = self.substituted_variants(ep_key, identity, check)
            if not variants:
                role = self.identity_role.get(identity, identity)
                _missing_principal_block(self.cov._prerequisite_blocks, ep_key, identity,
                                         "capture this request signed in as " + role)
                return {"status": "needs_prerequisite", "reason_code": "missing_principal",
                        "reason": "capture the request as this identity", "finding_class": None}
            selected_roles = [r for r in self.args.roles if _pid(r) == identity]
            nodes = self.worklist.captured_nodes(
                dict(ep.to_dict(), capture_variants=variants), self.args.base_url, selected_roles,
                include_probes=True)
        else:
            nodes = [{"method": method, "path": path,
                      "template": getattr(ep, "template", {}) if ep else {}}]
        decisions = []
        for node in nodes:
            problem = self.worklist.capture_problem(node) if node.get("capture") else None
            if problem:
                decisions.append({"status": "needs_prerequisite", "reason_code": problem.split(":",1)[0],
                                  "reason": "supply a complete authorized capture", "finding_class": None})
                continue
            exchange, problem = self.known_capture_exchange(identity, node)
            decision = problem or self.capability_decision(check, exchange)
            if decision["status"] == "ready":
                return decision
            decisions.append(decision)
        return decisions[0] if decisions else preliminary

    def _replay_variants(self, ep_key, ep, identity, check):
        """The captures this identity replays for the cell, or the verdict that
        stands in for the cell when there is none."""
        variants = self._own_variants(ep_key, ep, identity)
        if not variants:
            peer = self.capture_peer(ep_key, identity, check)
            if peer is not None:
                # Nothing is sent as this identity; the tracker
                # credits the cell to the peer's verdict.
                return None, _vr(check, "inconclusive",
                                 f"covered_by_identity:{peer}: {peer} holds the "
                                 "capture and runs this caller-independent check")
            variants = self.substituted_variants(ep_key, identity, check)
        if not variants:
            # The cell's reason stays "missing_principal"; the pair is
            # reported once, with how many checks it blocked.
            role = self.identity_role.get(identity, identity)
            _missing_principal_block(
                self.cov._prerequisite_blocks, ep_key, identity,
                "capture this request with no credentials" if role == "anonymous" else
                f"capture this request while signed in as {role}")
            return None, _vr(check, "inconclusive",
                             "missing_principal: capture the request as this identity")
        return variants, None

    async def run_leg_core(self, identity, method, path, check, case_key=None, *,
                           remainder_only=False):
        ep_key = f"{method} {path}"
        ep = self.disc.state.endpoints.get(ep_key)
        if ep is None or not ep.capture_variants:
            return await self.run_captured_leg(identity, method, path, check, case_key,
                                               remainder_only=remainder_only)
        variants, stand_in = self._replay_variants(ep_key, ep, identity, check)
        if stand_in is not None:
            return stand_in
        share_key = (ep_key, check.id) + (
            (identity,) if check.confirmation in _PER_IDENTITY_SHARE else ())
        # A replay the share held is remembered, with the verdicts
        # of the replays that ran, so the final pass sends only it.
        cell_key = (identity, ep_key, check.id,
                    case_key.coord_id() if case_key is not None else None)
        held_entry = self.cov._held_pass["entry"] if self.cov._held_pass["cell"] == cell_key else None
        outcomes = list(held_entry["prior"]) if held_entry is not None else []
        held_back: list = []
        held_nodes: set = set()
        await self._replay_captures(identity, method, path, check, case_key, ep, ep_key, variants,
                                    share_key, held_entry, outcomes, held_back, held_nodes,
                                    remainder_only)
        # Remember the held replays for the final pass (or forget
        # them once it ran them all, or a capture of the cell confirmed).
        queue = self.disc._queue
        queue.discard("held_replay", repr(cell_key))
        if held_back and not any(r is not None and r.confirmed for r in outcomes):
            queue.push(QueueItem("coverage", "held_replay", repr(cell_key), share_key=share_key, payload={
                "cell": cell_key, "identity": identity, "method": method, "path": path,
                "check": check, "case_key": case_key, "remainder_only": remainder_only,
                "prior": list(outcomes), "nodes": held_nodes, "replays": len(held_back)}))
        # A replay the time share held back leaves the cell open, unless
        # another capture of it already confirmed (that proof was recorded).
        if not any(r is not None and r.confirmed for r in outcomes):
            outcomes += held_back
        return self._cell_verdict(check, outcomes)

    async def _replay_captures(self, identity, method, path, check, case_key, ep, ep_key, variants,
                               share_key, held_entry, outcomes, held_back, held_nodes,
                               remainder_only):
        """Replay each captured variant of the cell, within its time share; append each
        verdict to `outcomes`, and each replay the share held to `held_back`/`held_nodes`."""
        selected_roles = [r for r in self.args.roles if _pid(r) == identity]
        # A per-parameter dispatch of a query or body input replays only
        # the captures that carry that input; any other capture cannot
        # test it, and the leg would only decline it.
        named = ((case_key.parameter_location, case_key.parameter_name)
                 if case_target(check.confirmation, case_key) is not None
                 and case_key.parameter_location in _CAPTURE_INPUT_LOCATIONS else None)
        queue = self.disc._queue
        for node in self.worklist.captured_nodes(
                dict(ep.to_dict(), capture_variants=variants), self.args.base_url, selected_roles,
                include_probes=True):
            replay_key = self.worklist.node_key(node)
            if held_entry is not None and replay_key not in held_entry["nodes"]:
                continue   # its verdict is in `prior`; it is not sent again
            problem = self.worklist.capture_problem(node)
            if problem:
                outcomes.append(_unbuilt(_vr(
                    check, "inconclusive", problem + ": supply a complete authorized capture")))
            elif named is not None and named not in {
                    (c.parameter_location, c.parameter_name)
                    for c in derive_input_cases_from_template(node.get("template"))}:
                outcomes.append(_unbuilt(_vr(
                    check, "skipped", f"no capture of this identity carries {case_key.label()}, "
                                      "so this leg cannot test it on its own; nothing was sent")))
            elif (queue.share_exhausted(share_key)
                  or (held_entry is not None
                      and time.monotonic() >= self.cov._held_pass["stop_at"])):
                # A started replay always finishes; only the next one waits.
                held_nodes.add(replay_key)
                held_back.append(self._hold(share_key, ep_key, check, identity))
            else:
                started = time.monotonic()
                try:
                    outcomes.append(await self.run_captured_leg(
                        identity, method, path, check, case_key, node,
                        remainder_only=remainder_only))
                finally:
                    queue.charge_share(share_key, time.monotonic() - started)

    def _hold(self, share_key, ep_key, check, identity):
        """Record one replay the cell's time share held back; its stand-in verdict."""
        capped = self.check_capped.setdefault(share_key, {
            "endpoint": ep_key, "check": check.id,
            "identity": identity if len(share_key) > 2 else None,
            "seconds_spent": 0.0, "replays_not_run": 0})
        capped["seconds_spent"] = round(self.check_spent[share_key], 1)
        capped["replays_not_run"] += 1
        return _vr(check, "inconclusive",
                   "endpoint_check_time_share: this check used its "
                   f"{self.check_cap:.1f} s share of the coverage drive "
                   "on this endpoint; this capture was not replayed")

    def _cell_verdict(self, check, outcomes):
        """One verdict for the cell from its captures' verdicts."""
        # A passive leg judges each captured response on its own; one it
        # skips (a redirect, a body that was not kept) says nothing about
        # the cell, so it never hides another capture's verdict.
        if check.confirmation in self.tracker._PASSIVE_LEG_CONFIRMATIONS:
            outcomes = [r for r in outcomes if r is None or r.status != "skipped"] or outcomes
        # A capture no request could be built from for this leg (a route
        # placeholder with no observed id, no parameter to carry the
        # probe, not the input this case names) sent nothing and says
        # nothing about the cell. It never hides the verdict and sends of
        # a capture that ran (r10: about 180 cells reported such a refusal,
        # with no sends, although readiness had found another capture of
        # the cell ready). When no capture could be built, the first
        # refusal stands.
        outcomes = [r for r in outcomes
                    if r is None or not getattr(r, "replay_unbuilt", False)] or outcomes
        # Every proof instance was recorded above. A positive instance
        # does not turn another unanswered variant into a clean cell.
        incomplete = [r for r in outcomes if r is None or r.status not in
                      {"confirmed", "not_confirmed", "controlled_negative", "safe"}]
        if incomplete:
            return next((r for r in incomplete if r is not None), None)
        return next((r for r in outcomes if r.confirmed), outcomes[0] if outcomes else None)

    async def run_leg(self, identity, method, path, check):
        return await self.run_leg_core(identity, method, path, check, None)

    async def run(self, coverage_kwargs: dict) -> None:
        """Drive the matrix, then record the drive's hooks and what bounded it."""
        orch, cov, tracker = self.orch, self.cov, self.tracker
        cov._run_leg_core = self.run_leg_core
        common = dict(budget=orch.coverage_leg_budget, readiness=self.captured_readiness)
        tail = dict(driveable=set(self.val_by_conf.keys()), investigated_keys=cov.investigated_keys,
                    checkpoint=cov.coverage_checkpoint,
                    context_key=tracker.resume_context_key(orch.config),
                    deadline=cov._coverage_deadline, **coverage_kwargs)
        if orch.engagement_coverage_case_drive:
            # Finer, per-input driving -- fan each parameter leg over
            # the endpoint's concrete inputs so a confirmation binds to the
            # exact parameter case and un-run inputs stay visibly pending.
            cov.coverage = await tracker.build_coverage_cases_driven(
                self.disc.state, self.args.roles, self.run_leg_core, **common,
                per_cell_case_budget=orch.coverage_case_budget,
                parameter_field_cap=orch.coverage_parameter_field_cap, **tail)
        else:
            cov.coverage = await tracker.build_coverage_driven(
                self.disc.state, self.args.roles, self.run_leg, **common, **tail)
        cov._drive_hooks.update(run_leg=(self.run_leg_core if orch.engagement_coverage_case_drive
                                         else self.run_leg),
                                case_mode=bool(orch.engagement_coverage_case_drive),
                                spent=self.check_spent)
        self._report()

    def _report(self) -> None:
        disc, coverage = self.disc, self.cov.coverage
        if coverage.get("checkpoint"):
            disc._journal_put("coverage:checkpoint", coverage["checkpoint"])
            disc._journal_phase("coverage")
        if coverage.get("drive_stopped_by") == "time budget":
            disc._errors.append({"phase": "coverage_drive",
                                 "error": "coverage drive time budget reached: "
                                          f"{coverage.get('queued_not_attempted', 0)} queued "
                                          "leg(s) not attempted"})
        merge = self.replay_merge
        if merge["replays"] < merge["captures"]:
            coverage["replay_merge"] = {
                "captures": merge["captures"], "replays": merge["replays"],
                "endpoints": sorted(merge["endpoints"])}
        if self.check_capped:
            capped = sorted(self.check_capped.values(),
                            key=lambda c: (c["endpoint"], c["check"], c["identity"] or ""))
            coverage["endpoint_check_time_capped"] = capped
            disc._errors.append({"phase": "coverage_drive",
                                 "error": "per-endpoint check time share reached: "
                                          f"{sum(c['replays_not_run'] for c in capped)} captured "
                                          f"replay(s) not run on {len(capped)} endpoint check(s)"})
