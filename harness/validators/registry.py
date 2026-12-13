from __future__ import annotations
import logging
from .base import Validator
from .cross_identity_validator import CrossIdentityValidator
from harness.safety_gate import get_default_gate, record_active_enabled, reset_default_gate

log = logging.getLogger(__name__)

# Validators that mutate an HTTP parameter or body (injection) or replay a
# state-changing request (CSRF): not run on an Engine.IO long-polling request
# (volatile_params.is_polling_transport). Matches planner.POLLING_EXCLUDED_CAPABILITIES.
POLLING_EXCLUDED_VALIDATORS = frozenset({
    "sqlmap", "nosql", "command_injection", "ssti", "xxe", "header_injection_validator",
    "path_traversal", "open_redirect", "stored_xss", "csrf",
})


class ValidatorRegistry:
    def __init__(self, config: dict):
        from harness.collaborator import ConfiguredCollaborator
        # Validate approval at construction, before any validator can send.
        self.collaborator = ConfiguredCollaborator(config)
        cfg = config.get("validators", {})
        self._disabled_capabilities = {name for name, value in cfg.items()
                                       if isinstance(value, dict) and value.get("enabled") is False
                                       and name != "cross_identity"}
        self.enabled = bool(cfg.get("enabled", True))
        self.active_enabled = bool(cfg.get("active_enabled", False))
        record_active_enabled(self.active_enabled, source="config")   # ARC-11
        # Seed the process-wide safety gate from the real config now,
        # before any validator's validate() call can lazily initialize
        # it with defaults. reset_default_gate() first so re-creating a
        # ValidatorRegistry (e.g. in tests, or a config reload) doesn't
        # keep stale gate settings from a previous instantiation.
        reset_default_gate()
        # Safety item #12: seed the gate with the engagement scope so every gated
        # send is centrally scope-locked, not only method-gated.
        _sqlmap_allowed = config.get("server", {}).get("allowed_hosts", [])
        get_default_gate({**cfg, "allowed_hosts": _sqlmap_allowed})
        # Refactor item 1: every validator is built by the one factory, from this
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
        self._xid_cfg = cfg.get("cross_identity", {})
        # B1-T2: a captured write arms cross_identity only with mutating replay on.
        from harness.config_schema import parse_validators_flags
        self._allow_mutating_replay = parse_validators_flags(cfg)["allow_mutating_replay"]
        self._allowed_hosts = config.get("server", {}).get("allowed_hosts", [])
        # WL-04 / owner decision D1: the ownership source every cross-identity
        # validator this registry builds consults before confirming (a
        # principals.OwnershipLedger). None -- the production default until D1
        # settles where declarations come from (operator API, engagement config,
        # fixture) -- means no cross-identity confirmation: a response match with
        # anonymous denied is then a `supported` lead. set_ownership() injects one.
        self.ownership = None
        if self._xid_cfg.get("enabled", False):
            self.validators["cross_identity"] = self._build_cross_identity()

    def _build_cross_identity(self) -> CrossIdentityValidator:
        return self.factory.build("cross_identity", ownership=self.ownership)

    def set_ownership(self, ledger) -> None:
        """Inject the declared-ownership source (WL-04 / D1 seam). Applies to the
        registered and the auto-armed cross-identity validator alike; the cached
        auto-armed instance is rebuilt so a declaration made after arming counts."""
        self.ownership = ledger
        for name in ("cross_identity", "idor_read", "write_integrity"):
            validator = self.validators.get(name)
            if validator is not None:
                validator.ownership = ledger
        self._auto_xid = None

    def set_active_enabled(self, enabled: bool, *, source: str = "settings") -> None:
        """Runtime toggle for the active-validator gate (validators.active_enabled).
        In-memory only; never written back to config. Does NOT persist across a
        server restart -- deliberately, like the identities it authorizes. ARC-11:
        the change is logged (safety_gate.record_active_enabled) so the manifest of
        a run that was live at the time records it."""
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
        if enabled and not get_default_gate().config.allow_mutating_replay:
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

    def _auto_cross_identity(self):
        # W-12: lazily build the auto-armed cross-identity validator once and
        # reuse it (bind_run_context copies it per-dispatch like the others).
        if getattr(self, "_auto_xid", None) is None:
            self._auto_xid = self._build_cross_identity()
        return self._auto_xid

    def capability_for_check(self, check, exchange, *, run_context=None, validator=None):
        """Exact procedure/readiness for catalog dispatch; performs no I/O.

        Unrelated legacy adapters keep their existing class. This deliberately
        does not make the broad auth taxonomy executable.
        """
        from urllib.parse import urlsplit
        family = check.confirmation
        # WG-2 (3): a shared-class row names the sub-check its leg runs (e.g.
        # username_enumeration for WSTG-IDNT-04), so the leg is handed that class.
        finding_class = getattr(check, "leg_class", "") or check.vulnerability_class
        mechanism = "legacy:" + family
        def decision(status, code, reason):
            return {"status": status, "reason_code": code, "reason": reason,
                    "mechanism_id": mechanism if status != "unsupported" else None,
                    "mechanism_version": 1, "finding_class": finding_class if status == "ready" else None}
        unavailable = {
            "WSTG-CONF-06": "method enumeration is not a security verdict",
            "WSTG-CONF-07": "HTTP absence does not prove HTTPS HSTS policy",
            "WSTG-INFO-02": "fingerprinting is reconnaissance, without this check adapter",
            "WSTG-INFO-05": "comments alone do not establish sensitive disclosure",
            "WSTG-ATHN-04": "generic authentication bypass has no exact bound procedure",
            "WSTG-SESS-01": "generic session management has no exact bound procedure",
        }
        if check.id == "WSTG-CRYP-01":
            if exchange is not None and urlsplit(exchange.url).scheme == "http":
                return decision("unsupported", "protocol_inapplicable", "no TLS surface on this HTTP target")
            return decision("unsupported", "check_adapter_missing", "no TLS configuration adapter is bound")
        if (check.id == "WSTG-CONF-07" and exchange is not None
                and urlsplit(exchange.url).scheme == "http"):
            # RFC 6797 8.1: a browser ignores Strict-Transport-Security over plain HTTP.
            return decision("unsupported", "protocol_inapplicable",
                            "HSTS applies to HTTPS responses; this target is plain HTTP")
        if check.id in unavailable:
            return decision("unsupported", "check_adapter_missing", unavailable[check.id])
        if family == "manual":
            return decision("unsupported", "manual_required", "operator verification is required")
        if validator is None:
            validator = self.validators.get(family)
        if not self.enabled or not validator or family in getattr(self, "_disabled_capabilities", set()):
            return decision("disabled", "validator_unavailable", "validator unavailable or disabled: " + family)
        if getattr(validator, "active", False) and not self.active_enabled:
            return decision("disabled", "active_disabled", "active validation is disabled")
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
                and {family, getattr(validator, "name", "")} & POLLING_EXCLUDED_VALIDATORS):
            return decision("unsupported", "protocol_inapplicable",
                            "a long-polling transport request carries framing, not application input")
        if check.id == "WSTG-SESS-07":
            # R11-8 (b): decodes the session JWTs the run already holds; sends nothing,
            # so it needs no mutating-replay permission, and no JWT means no case.
            from .auth_sequence_validator import _session_jwts
            if not _session_jwts(exchange, run_context):
                return decision("needs_prerequisite", "missing_credentials",
                                "no session JWT in the capture or the run's identities")
            return decision("ready", "ready", "decode-only token expiry check") | {
                "mechanism_id": "auth.token_expiry"}
        if check.id == "AV-PWCHANGE-01":
            from .password_change_validator import change_shape
            if change_shape(exchange) is None:
                return decision("unsupported", "unsupported_boundary",
                                "needs a captured change-password request")
            gate = getattr(run_context, "gate", None)
            if gate is None or not gate.config.allow_mutating_replay or \
                    gate.mutating_headroom(None, "password_change_session")[2] < 2:
                return decision("policy_denied", "mutating_policy_denied",
                                "the change and its restore need allow_mutating_replay and "
                                "mutating_ceiling_by_check.password_change_session >= 2")
            return decision("ready", "ready", "password change with restore") | {
                "mechanism_id": "auth.password_change_session"}
        method = (exchange.method or "GET").upper()
        path = urlsplit(exchange.url).path.lower()
        if check.id in {"WSTG-ATHN-07", "WSTG-SESS-03", "WSTG-IDNT-04", "WSTG-ATHN-11", "WSTG-SESS-06"}:
            from .auth_sequence_validator import _parse_body, _find_key, _PASS_KEYS, _USER_KEYS
            from .auth_sequence_validator import _query_identifier
            fields, _kind = _parse_body(exchange)
            password, user = _find_key(fields, _PASS_KEYS), _find_key(fields, _USER_KEYS)
            if (check.id == "WSTG-IDNT-04" and method == "GET"
                    and _query_identifier(exchange) is not None):
                # R11-8 (c): a GET lookup that takes the account identifier in its
                # query (a recovery lookup). r11 never dispatched one: only a
                # captured credential write passed this gate.
                return decision("ready", "ready", "identifier lookup") | {
                    "mechanism_id": "auth.account_lookup"}
            if method not in {"POST", "PUT"}:
                return decision("unsupported", "unsupported_method", "auth procedure needs a captured credential write")
            if check.id == "WSTG-ATHN-07":
                if not any(word in path for word in ("regist", "signup", "sign-up")):
                    return decision("unsupported", "unsupported_boundary", "weak-password procedure requires registration")
                finding_class, mechanism = "weak_password_policy", "auth.weak_password_policy"
            elif check.id == "WSTG-ATHN-11":
                # WG-2 row: the MFA leg replays a step-1 login, never a registration.
                if (any(word in path for word in ("regist", "signup", "sign-up"))
                        or not any(word in path for word in ("login", "signin", "sign-in", "session", "auth"))):
                    return decision("unsupported", "unsupported_boundary", "MFA procedure requires an observed login")
                mechanism = "auth.mfa_bypass"
            elif check.id == "WSTG-IDNT-04":
                # WG-2 row: the enumeration leg swaps the captured username (the
                # password is optional), so a capture without one must not spend budget.
                mechanism = "auth.username_enumeration"
                if not user or not str(fields.get(user) or "").strip():
                    return decision("needs_prerequisite", "missing_credentials",
                                    "a captured username/email field is required")
            elif check.id == "WSTG-SESS-06":
                # WG-3: the logout leg mints its own throwaway login from the
                # captured one, so it needs that login, as session fixation does.
                if not any(word in path for word in ("login", "signin", "sign-in", "session")):
                    return decision("unsupported", "unsupported_boundary", "logout invalidation requires an observed login")
                mechanism = "auth.logout_invalidation"
            else:
                if not any(word in path for word in ("login", "signin", "sign-in", "session")):
                    return decision("unsupported", "unsupported_boundary", "session fixation requires an observed login")
                finding_class, mechanism = "session_fixation", "auth.session_fixation"
            if check.id != "WSTG-IDNT-04" and (not password or not user):
                return decision("needs_prerequisite", "missing_credentials", "captured username/password fields are required")
        if family == "nosql":
            from .nosql_validator import _login_boundary, operator_targets, path_id_segments
            if _login_boundary(exchange):
                mechanism = "nosql.login_operator"
            elif operator_targets(exchange) or path_id_segments(exchange):
                # r7: the finding's own request, one parameter at a time.
                mechanism = "nosql.operator_differential"
            else:
                return decision("needs_prerequisite", "missing_parameter",
                                "a captured query or body parameter is required")
        if family == "csp":
            content_type = next((str(v).lower() for k,v in exchange.response_headers.items()
                                 if k.lower() == "content-type"), "")
            if not content_type:
                return decision("needs_prerequisite", "missing_response_media_type", "observed response media type is required")
            if "html" not in content_type:
                return decision("unsupported", "non_html_response", "this CSP procedure requires an HTML response")
        if family in {"listing_exposure", "filter_bypass", "metrics_exposure",
                      "sensitive_file"} and method != "GET":
            return decision("unsupported", "unsupported_method", "this procedure replays a captured GET")
        if family in {"listing_exposure", "filter_bypass"}:
            from .exposure_leads import parse_listing
            if not parse_listing(exchange):
                return decision("unsupported", "not_a_listing",
                                "the captured response is not a directory listing")
        if family == "metrics_exposure":
            from .exposure_leads import is_metrics_exposition
            if not is_metrics_exposition(exchange.response_status, exchange.response_headers,
                                         exchange.response_body or ""):
                return decision("unsupported", "not_metrics",
                                "the captured response is not a metrics exposition")
        if family == "sensitive_file":
            from .exposure_leads import direct_file_sensitivity
            if direct_file_sensitivity(exchange) is None:
                return decision("unsupported", "not_a_sensitive_file",
                                "the captured response is not a sensitive file")
        if family == "jwt_forge":
            from .jwt_forge_validator import _extract_jwt, _decode
            if method != "GET":
                return decision("unsupported", "unsupported_method", "JWT forge replay is GET-only")
            token = _extract_jwt(exchange.request_headers)
            if not token:
                return decision("needs_prerequisite", "missing_jwt", "an observed JWT is required")
            if not _decode(token[1]):
                return decision("needs_prerequisite", "undecodable_jwt", "a complete decodable observed JWT is required")
        if family == "cross_identity" and run_context is not None and not any(
                s.headers and s.principal_id != "anonymous" and s.health != "expired"
                for s in run_context.sessions.identities()):
            return decision("needs_prerequisite", "missing_principal", "a registered non-expired authenticated principal is required")
        if family == "cross_identity" and run_context is not None and not any(
                s.principal_id == "anonymous" and s.health != "expired"
                for s in run_context.sessions.identities()):
            return decision("needs_prerequisite", "missing_anonymous_control", "an explicit anonymous control session is required")
        if family == "cross_identity" and method not in {"GET", "PUT", "PATCH", "DELETE"}:
            return decision("unsupported", "unsupported_method", "cross-identity supports GET and reversible object writes")
        if family == "cross_identity" and method in {"PUT", "PATCH", "DELETE"}:
            if run_context is None or not run_context.gate.config.allow_mutating_replay:
                return decision("policy_denied", "mutating_policy_denied", "write authorization requires explicit mutating replay permission")
            if method == "DELETE" and str(self._xid_cfg.get("delete_restore_method", "")).upper() != "PUT":
                return decision("needs_prerequisite", "missing_restore_contract", "DELETE requires an explicit PUT recreation contract")
        if family == "write_integrity":
            from .write_integrity_validator import (BUSINESS_RULE_TAMPER, FORGED_AUTHORSHIP,
                                                    UNAUTHORIZED_UPDATE, kind_for,
                                                    _is_create, _json_object)
            kind = kind_for(finding_class, exchange)
            if method not in {"POST", "PUT", "PATCH"} or kind is None:
                return decision("unsupported", "unsupported_method", "write checks need a captured JSON create or update")
            if _json_object(exchange.request_body) is None:
                return decision("needs_prerequisite", "missing_json_body", "a captured JSON object body is required")
            if not _is_create(exchange) and kind not in (BUSINESS_RULE_TAMPER, FORGED_AUTHORSHIP,
                                                         UNAUTHORIZED_UPDATE):
                return decision("unsupported", "unsupported_method", "this write check needs a POST create to a collection")
            if run_context is None or not run_context.gate.config.allow_mutating_replay:
                return decision("policy_denied", "mutating_policy_denied", "write checks require explicit mutating replay permission")
            mechanism = "write_integrity." + kind
        if family == "client_trust":
            # WG-2 item 5: the tamper is a write and a granted plan/membership may
            # have no undo, so the drive needs explicit mutating permission too.
            from .client_trust_validator import has_trust_shape
            if method not in {"POST", "PUT", "PATCH"}:
                return decision("unsupported", "unsupported_method",
                                "client-trust tampers a captured POST/PUT/PATCH write")
            if not has_trust_shape(exchange):
                return decision("unsupported", "no_trust_field",
                                "the captured body has no server-owned field to tamper")
            if run_context is None or not run_context.gate.config.allow_mutating_replay:
                return decision("policy_denied", "mutating_policy_denied",
                                "client-trust tampers require explicit mutating replay permission")
            mechanism = "client_trust.tamper"
        if family == "business_flow":
            from .business_flow_validator import kind_for
            if method not in {"POST", "PUT", "PATCH"}:
                return decision("unsupported", "unsupported_method",
                                "a business flow replays a captured POST/PUT/PATCH write")
            if kind_for(finding_class, exchange) is None:
                return decision("unsupported", "no_flow_shape",
                                "the capture has no checkout, coupon or 2FA-disable shape for this check")
            gate = run_context.gate.config if run_context is not None else None
            if gate is None or not gate.allow_mutating_replay:
                return decision("policy_denied", "mutating_policy_denied",
                                "business flows require explicit mutating replay permission")
            if "business_flow" not in (gate.mutating_ceiling_by_check or {}):
                return decision("policy_denied", "mutating_ceiling_missing",
                                "business flows need an explicit mutating_ceiling_by_check.business_flow")
            mechanism = "business_flow." + kind_for(finding_class, exchange)
        if family == "websocket":
            # Cross-site hijacking rides the cookie a browser attaches on its own;
            # a long-poll capture is not a WebSocket handshake.
            from .websocket_validator import ambient_cookie
            if is_polling_transport(exchange.url or ""):
                return decision("unsupported", "polling_transport",
                                "the capture is a long-polling request, not a WebSocket handshake")
            if not ambient_cookie(exchange):
                return decision("unsupported", "no_ambient_credential",
                                "cross-site WebSocket hijacking needs a cookie-bearing handshake")
            mechanism = "websocket.cross_origin_handshake"
        if family == "oauth":
            from .oauth_validator import has_oauth_shape
            if not has_oauth_shape(exchange):
                return decision("unsupported", "not_an_oauth_request",
                                "no OAuth authorization or token parameters in the captured URL")
            mechanism = "oauth.flow_checks"
        if check.id == "WSTG-ATHZ-04":
            from .idor_read_validator import _locate_id
            if not _locate_id(exchange):
                return decision("needs_prerequisite", "missing_object_id", "an observed object identifier is required")
        if ((family == "auth_sequence" or (family == "nosql" and method not in {"GET", "HEAD"}))
                and run_context is not None and not run_context.gate.config.allow_mutating_replay):
            return decision("policy_denied", "mutating_policy_denied", "this procedure needs explicit mutating replay permission")
        return decision("ready", "ready", "exact procedure and known inputs are available")

    def for_finding(self, finding, exchange, agent=None):
        if not self.enabled:
            return []
        # Phase 2.2 route-by-agent: the producing agent (AgentReport.agent) is set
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
            matched = [v for v in matched
                       if getattr(v, "name", "") not in POLLING_EXCLUDED_VALIDATORS]
        # W-12: within an active, scoped engagement, auto-arm cross-identity for
        # applicable object-scoped requests when registered identities exist for
        # the host -- no separate cross_identity.enabled opt-in required.
        # Applicability is automatic; authorization to SEND stays explicit: BOTH
        # active_enabled AND tester-supplied identities for the host are required
        # here, so with no active engagement or no identities, nothing fires.
        # Only auto-armed when it is not already explicitly registered (avoids a
        # duplicate and leaves the runtime toggle / config opt-in untouched).
        if self.active_enabled and "cross_identity" not in self.validators:
            from harness import identity_headers
            from urllib.parse import urlsplit
            host = urlsplit(exchange.url).hostname or ""
            xid = self._auto_cross_identity()
            applies_xid = any(xid.applies(c, exchange) for c in candidates)
            if identity_headers.has_identities(host):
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
        (CORS, CSP, verbose_error). These are run against every captured
        exchange regardless of whether any agent flagged their class --
        closing the passive analysis gap where header-level issues are
        missed because the LLM never labelled them."""
        names = {"cors", "csp", "verbose_error"}
        return [v for n, v in self.validators.items()
                if n in names and (not v.active or self.active_enabled)]
