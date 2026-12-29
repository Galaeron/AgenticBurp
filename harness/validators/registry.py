from __future__ import annotations
import logging
import re
from .base import Validator
from .cross_identity_validator import CrossIdentityValidator
from harness.safety_gate import (SafetyGateConfig, get_default_gate, record_active_enabled,
                                 reset_default_gate, run_gate)

log = logging.getLogger(__name__)


def lead_finding(lead):
    """The finding a validator judges for an explored lead: its class and
    parameter only, unconfirmed, with none of the lead's model text."""
    from harness.models import Finding
    return Finding(vulnerability_class=getattr(lead, "vulnerability_class", "") or "",
                   confidence=0.0, summary="explored lead", evidence="", suggested_test="",
                   basis="derived",
                   parameter_location=getattr(lead, "parameter_location", "") or "",
                   parameter_name=getattr(lead, "parameter_name", "") or "")


def _disabled_setting(registry, family: str) -> str:
    """The config key that names `family` off, or "" (not registered: not a guardrail)."""
    if not registry.enabled:
        return "validators.enabled"
    if family == "cross_identity" and _xid_held(registry):
        return "validators.cross_identity.auto_arm"
    return f"validators.{family}.enabled" if family in getattr(registry, "_disabled_capabilities", ()) else ""


def _xid_held(registry) -> bool:
    """cross_identity not registered and its auto-arm switched off."""
    return not getattr(registry, "_xid_auto_arm", True) and "cross_identity" not in registry.validators


def _readiness_guardrail(registry, decision: dict, check, run_context) -> dict | None:
    """The guardrail behind a disabled / policy_denied readiness decision (None if none)."""
    from harness import guardrails
    gate = getattr(run_context, "gate", None) or get_default_gate()
    found = guardrails.from_readiness(decision, check, gate_config=getattr(gate, "config", None),
                                      disabled_setting=_disabled_setting(registry, check.confirmation))
    return found.to_dict() if found else None


class ValidatorRegistry:
    def __init__(self, config):
        """`config`: typed settings, a LoadedConfig or a config dict; of a dict only
        the validators and server sections are parsed (factory.validators_of: a
        misspelt or wrong-typed key -- a quoted "false" for a flag -- raises
        ConfigError)."""
        from harness import config_model
        from harness.collaborator import ConfiguredCollaborator
        from .factory import validators_of
        # Validate approval at construction, before any validator can send.
        self.collaborator = ConfiguredCollaborator(config)
        validators = validators_of(config)
        self._disabled_capabilities = {
            name for name, section in config_model.validator_sections(validators).items()
            if section.enabled is False and name != "cross_identity"}
        self.enabled = validators.enabled
        self.active_enabled = validators.active_enabled
        record_active_enabled(self.active_enabled, source="config")
        # Seed the process-wide safety gate from the real config now,
        # before any validator's validate() call can lazily initialize
        # it with defaults. reset_default_gate() first so re-creating a
        # ValidatorRegistry (e.g. in tests, or a config reload) doesn't
        # keep stale gate settings from a previous instantiation.
        reset_default_gate()
        # Seed the gate with the engagement scope so every gated
        # send is centrally scope-locked, not only method-gated.
        _sqlmap_allowed = list(config_model.section_of(config, "server").allowed_hosts)
        get_default_gate(SafetyGateConfig.from_settings(validators, allowed_hosts=_sqlmap_allowed))
        # Every validator is built by the one factory, from this
        # config, sharing this registry's collaborator. Registration order is the
        # factory's SPECS order (for_finding returns matches in that order);
        # cross_identity (default off) is registered below.
        from .factory import SPECS, ValidatorFactory
        self.factory = ValidatorFactory(config, collaborator=self.collaborator,
                                        allowed_hosts=_sqlmap_allowed)
        self.validators: dict[str, Validator] = {}
        for name in SPECS:
            if name != "cross_identity" and self.factory.enabled(name):
                self.validators[name] = self.factory.build(name)

        # Cross-identity (Autorize-style) access-control validator. DEFAULT OFF
        # (opt-in): it sends live requests and needs tester-supplied identities.
        # Registering it only arms it; it still runs only when active_enabled is
        # set (active=True) AND identities are configured for the host.
        # Config + allowed_hosts are stashed so the tester can arm it at run time
        # (Burp "Cross-Identity" panel -> POST /settings) without a restart or a
        # config-file edit -- in-memory only, gone on restart, matching how the
        # identities it needs are supplied (identity_headers.py).
        self._xid_cfg = validators.cross_identity
        # A captured write arms cross_identity only with mutating replay on.
        self._allow_mutating_replay = validators.allow_mutating_replay
        self._allowed_hosts = _sqlmap_allowed
        self._xid_auto_arm = self._xid_cfg.auto_arm is not False
        # The ownership source every cross-identity validator this registry
        # builds consults before confirming (a
        # principals.OwnershipLedger). None -- the production default while no
        # declaration source is configured (operator API, engagement config,
        # fixture) -- means no cross-identity confirmation: a response match with
        # anonymous denied is then a `supported` lead. set_ownership() injects one.
        self.ownership = None
        if self._xid_cfg.enabled:
            self.validators["cross_identity"] = self._build_cross_identity()

    def _build_cross_identity(self) -> CrossIdentityValidator:
        return self.factory.build("cross_identity", ownership=self.ownership)

    def set_ownership(self, ledger) -> None:
        """Inject the declared-ownership source (the ownership seam). Applies to the
        registered and the auto-armed cross-identity validator alike; the cached
        auto-armed instance is rebuilt so a declaration made after arming counts."""
        self.ownership = ledger
        for validator in self.validators.values():
            if getattr(validator, "takes_ownership", False):
                validator.ownership = ledger
        self._auto_xid = None

    def set_active_enabled(self, enabled: bool, *, source: str = "settings",
                           run_context=None) -> None:
        """Runtime toggle for the active-validator gate (validators.active_enabled).
        In-memory only; never written back to config. Does NOT persist across a
        server restart -- deliberately, like the identities it authorizes. The change
        is logged (safety_gate.record_active_enabled) so the manifest of a run that
        was live at the time records it. The mutating-replay warning
        reads `run_context`'s gate when a run is armed through this call, else
        the gate seeded from this registry's config (the /settings toggle has no
        run: the next run's gate is built from that same config)."""
        self.active_enabled = bool(enabled)
        record_active_enabled(self.active_enabled, source=source)
        # Second-switch visibility: active_enabled ALONE does not exercise the
        # validators whose proof requires a mutating request -- those are gated by
        # the SEPARATE validators.allow_mutating_replay flag (frozen from startup
        # config) and skip silently without it. Arming active mode while that flag
        # is off is the "turned it on and nothing happened" trap: the run looks
        # complete while e.g. stored XSS, CSRF, file upload, the auth/sequence
        # flows and the command-injection/SSTI/XXE/deserialization OOB sends were
        # all blocked at the gate. Warn up front, when the gate is armed, rather
        # than leaving the operator to infer it from per-send BLOCKED logs.
        gate = run_gate(run_context)
        if enabled and not gate.config.allow_mutating_replay:
            log.warning(
                "active mode armed (validators.active_enabled=on) but "
                "validators.allow_mutating_replay is OFF -- every validator whose "
                "proof needs a mutating replay (e.g. stored_xss, csrf, file_upload, "
                "auth_sequence, sequence, verb_tamper, command_injection, ssti, xxe, "
                "deserialization_oob) will be BLOCKED by the safety gate and skip. "
                "The run can report 'nothing found' for those classes without having "
                "tested them. Set validators.allow_mutating_replay to exercise them; "
                "each blocked send is also logged individually by the gate.")

    def set_cross_identity_enabled(self, enabled: bool) -> None:
        """Arm/disarm the cross-identity validator at run time. Arming lazily
        constructs it from the stashed config; disarming removes it. Still gated
        by active_enabled at dispatch (set_active_enabled) and by tester-supplied
        identities per host -- this only decides whether it is registered at all."""
        if enabled:
            if "cross_identity" not in self.validators:
                self.validators["cross_identity"] = self._build_cross_identity()
        else:
            self.validators.pop("cross_identity", None)

    def cross_identity_enabled(self) -> bool:
        return "cross_identity" in self.validators

    def state(self) -> dict:
        """The live validator-gating state the UI reflects (GET /settings)."""
        return {
            "enabled": self.enabled,
            "active_enabled": self.active_enabled,
            "cross_identity_enabled": self.cross_identity_enabled(),
            "registered": sorted(self.validators.keys()),
        }

    def guardrail_preflight(self, gate_config=None) -> dict:
        """Every leg this configuration keeps from running, grouped by setting.
        Reads the configuration and the registry only; sends nothing."""
        from harness import guardrails
        gate_config = gate_config or get_default_gate().config
        disabled = {name: _disabled_setting(self, name)
                    for name in (getattr(self, "_disabled_capabilities", set()) | (
                        set(self.validators) if not self.enabled else set()) | (
                        {"cross_identity"} if self.active_enabled and _xid_held(self) else set()))}
        return guardrails.preflight(gate_config=gate_config, active_enabled=self.active_enabled,
                                    registered=dict(self.validators), disabled=disabled)

    def _auto_cross_identity(self):
        # Lazily build the auto-armed cross-identity validator once and
        # reuse it (bind_run_context copies it per-dispatch like the others).
        if getattr(self, "_auto_xid", None) is None:
            self._auto_xid = self._build_cross_identity()
        return self._auto_xid

    def _leg_settings(self, name: str):
        """The leg's typed validators.<name> section (config.yaml's for a registry
        built without a factory)."""
        from .factory import ValidatorFactory
        factory = getattr(self, "factory", None)
        return (factory if factory is not None else ValidatorFactory(None)).section(name)

    def capability_for_check(self, check, exchange, *, run_context=None, validator=None):
        """Exact procedure/readiness for catalog dispatch; performs no I/O.

        The generic gates are here; each leg's shape and permission gates are its
        class's declarations (validators/readiness.py), the class factory.SPECS
        names for the check's confirmation family. This deliberately does not make
        the broad auth taxonomy executable.
        """
        from .factory import SPECS, validator_class
        from .readiness import MANUAL, ReadinessQuery, Ready
        family = check.confirmation
        leg = validator_class(family) if family in SPECS else None
        # A shared-class row names the sub-check its leg runs (e.g.
        # username_enumeration for WSTG-IDNT-04), so the leg is handed that class.
        q = ReadinessQuery(check=check, exchange=exchange, run_context=run_context,
                           settings=self._leg_settings(family),
                           mechanism="legacy:" + family,
                           finding_class=getattr(check, "leg_class", "") or check.vulnerability_class)

        def decision(status, code, reason):
            out = {"status": status, "reason_code": code, "reason": reason,
                   "mechanism_id": q.mechanism if status != "unsupported" else None,
                   "mechanism_version": 1, "finding_class": q.finding_class if status == "ready" else None}
            if status in ("disabled", "policy_denied"):   # which setting held it back
                out["guardrail"] = _readiness_guardrail(self, out, check, run_context)
            return out
        refusal = leg.check_precondition(q) if leg is not None else None
        if refusal is not None:
            return decision(*refusal)
        if family == MANUAL:
            return decision("unsupported", "manual_required", "operator verification is required")
        if validator is None:
            validator = self.validators.get(family)
        if not self.enabled or not validator or family in getattr(self, "_disabled_capabilities", set()):
            return decision("disabled", "validator_unavailable", "validator unavailable or disabled: " + family)
        if getattr(validator, "active", False) and not self.active_enabled:
            return decision("disabled", "active_disabled", "active validation is disabled")
        if family == "cross_identity" and _xid_held(self):   # not registered, auto_arm off
            return decision("disabled", "validator_unavailable", "validators.cross_identity.auto_arm is off")
        if exchange is None:
            return decision("needs_prerequisite", "missing_capture", "an authorized capture is required")
        if run_context is not None and not run_context.scope.in_scope(exchange.url):
            return decision("policy_denied", "scope_rejected", "capture is outside the owning run scope")
        # Same rule as for_finding: an Engine.IO long-poll's query and body are
        # transport framing, so injection and CSRF legs against it test nothing.
        # The coverage drive dispatches by check, not by finding, so it needs the
        # rule here too (r9 spent about 2 h of its drive on these legs).
        from harness.volatile_params import is_polling_transport
        if (is_polling_transport(exchange.url or "")
                and (getattr(leg, "polling_excluded", False)
                     or getattr(validator, "polling_excluded", False))):
            return decision("unsupported", "protocol_inapplicable",
                            "a long-polling transport request carries framing, not application input")
        q.validator = validator
        verdict = leg.readiness(q) if leg is not None else None
        if isinstance(verdict, Ready):
            return decision("ready", "ready", verdict.reason)
        if verdict is not None:
            return decision(*verdict)
        return decision("ready", "ready", "exact procedure and known inputs are available")

    def for_finding(self, finding, exchange, agent=None, *, run_context=None):
        if not self.enabled:
            return []
        # Route by agent: the producing agent (AgentReport.agent) is set
        # programmatically by each specialist agent and matches
        # categories.CANONICAL_CATEGORIES, so it is reliable where the model's
        # free-text vulnerability_class is not. Route on BOTH signals -- a
        # validator applies if it matches the finding as labelled OR as if its
        # class were the agent's category -- so a correct hypothesis reaches its
        # validator even when the model mis-worded the label. Confirmation is
        # unchanged: the validator still has to prove it, so this lifts recall
        # without manufacturing confirmations. agent=None keeps the legacy
        # label-only behaviour for callers with no agent context.
        candidates = [finding]
        if agent:
            candidates.append(finding.model_copy(update={"vulnerability_class": agent}))

        def _applies(v) -> bool:
            return (not v.active or self.active_enabled) and any(
                v.applies(c, exchange) for c in candidates)

        matched = [v for v in self.validators.values() if _applies(v)]
        # An Engine.IO long-polling request's query and body are transport
        # framing: an injection or CSRF leg against it tests nothing and cost
        # thousands of requests per run. Websocket and passive legs still apply.
        from harness.volatile_params import is_polling_transport
        if is_polling_transport(getattr(exchange, "url", "") or ""):
            matched = [v for v in matched if not getattr(v, "polling_excluded", False)]
        # The checks on a finding share its write limit: the one named like its class goes first.
        own = re.sub(r"[\s-]+", "_", (finding.vulnerability_class or "").strip().lower())
        matched.sort(key=lambda v: getattr(v, "name", "").removesuffix("_validator") != own)
        # Within an active, scoped engagement, auto-arm cross-identity for
        # applicable object-scoped requests when registered identities exist for
        # the host -- no separate cross_identity.enabled opt-in required.
        # Applicability is automatic; authorization to SEND stays explicit: BOTH
        # active_enabled AND tester-supplied identities for the host are required
        # here, so with no active engagement or no identities, nothing fires.
        # Only auto-armed when it is not already explicitly registered (avoids a
        # duplicate and leaves the runtime toggle / config opt-in untouched).
        # validators.cross_identity.auto_arm false (default true) turns this off.
        if self.active_enabled and not _xid_held(self) and "cross_identity" not in self.validators:
            from harness import identity_headers
            from urllib.parse import urlsplit
            host = urlsplit(exchange.url).hostname or ""
            xid = self._auto_cross_identity()
            applies_xid = any(xid.applies(c, exchange) for c in candidates)
            if identity_headers.has_identities(host, lease=identity_headers.lease_of(run_context)):
                if applies_xid:
                    matched.append(xid)
            elif applies_xid:
                # Second crAPI failure mode: active mode is armed and this IS an
                # access-control (IDOR/BFLA) candidate, but no identities are
                # registered for the host, so the cross-user validator cannot
                # arm and the cross-user check is silently skipped -- a run can
                # report "nothing found" for access control without ever testing
                # it. Warn once per host (the mutating-replay switch is warned
                # separately in set_active_enabled / config_schema).
                self._warn_no_accounts(host)
        return matched

    def for_lead(self, lead, exchange, *, run_context=None) -> list[Validator]:
        """The coded validators for an explored lead (harness.leads.Lead), bound to
        `run_context`: the same routing as for_finding, on a finding built from
        the lead's class and parameter only. The lead's own verdict, oracle and
        model text never reach the validator; [] means the lead has no coded
        validator here (disabled, active-off, or none for the class)."""
        return self.bind_run_context(
            self.for_finding(lead_finding(lead), exchange, run_context=run_context), run_context)

    def _warn_no_accounts(self, host: str) -> None:
        seen = self.__dict__.setdefault("_no_account_hosts_warned", set())
        if host in seen:
            return
        seen.add(host)
        log.warning(
            "active mode is armed and an access-control (IDOR/BFLA) candidate was "
            "raised for %r, but NO identities are registered for that host -- the "
            "cross-user validator cannot run, so cross-user access-control checks "
            "are silently skipped. Register another identity's session via "
            "POST /identities/session-headers (Autorize-style) to exercise them.",
            host)

    def config_disabled(self, validator) -> str:
        """Why config turns `validator` off ("" when it may run).

        The engagement path builds some validators itself, outside this registry, so
        it asks here before it runs one. The rule is the one this registry applies when
        it builds them: `validators.enabled: false` turns every validator off, and
        `validators.<key>.enabled: false` turns that one off. The key is the
        validator's name, or its name without a `_validator` suffix
        (`race_condition_validator` is configured as `race_condition`).
        `cross_identity` is the exception that `_disabled_capabilities` already makes:
        its flag arms only the tester-fed instance this registry holds."""
        if not self.enabled:
            return "validators.enabled is false"
        name = getattr(validator, "name", "") or ""
        for key in (name, name.removesuffix("_validator")):
            if key and key in self._disabled_capabilities:
                return f"validators.{key}.enabled is false"
        return ""

    def bind_run_context(self, validators, run_context):
        """Return invocation-bound copies without changing for_finding's public seam."""
        # Registry instances are shared by an Orchestrator and may serve concurrent
        # invocations. Bind context on shallow per-dispatch copies, never by mutating
        # the registered singleton validator.
        import copy
        bound = []
        for validator in validators:
            if hasattr(validator, "run_context"):
                validator = copy.copy(validator)
                validator.run_context = run_context
            bound.append(validator)
        return bound

    def passive_validators(self) -> list[Validator]:
        """Return validators that can run without sending any network traffic
        (active=False). Used by the universal header audit to scan every
        captured exchange regardless of agent findings."""
        return [v for v in self.validators.values() if not v.active]

    def header_audit_validators(self) -> list[Validator]:
        """Return validators suitable for a universal header audit pass
        (those declaring header_audit: CORS, CSP, verbose_error). These are run against every captured
        exchange regardless of whether any agent flagged their class --
        closing the passive analysis gap where header-level issues are
        missed because the LLM never labelled them."""
        return [v for v in self.validators.values()
                if getattr(v, "header_audit", False) and (not v.active or self.active_enabled)]
