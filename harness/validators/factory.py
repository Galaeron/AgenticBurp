"""The one place a validator is built (refactor item 1).

Every production site -- the registry, the engagement legs, the coverage drive, a
leg that runs another leg as a sub-step, the leg self-test -- gets its validator
here, from the run's config and the run it will send under. Before this, several
sites built validators by hand and drifted: the engagement path built the
deserialization OOB leg with no collaborator (so its beacon used the shared
default listener, not the configured one), and eight of its legs with neither
the run nor their configured timeouts.

`ValidatorFactory(config, collaborator=..., allowed_hosts=...)` reads
`validators.<name>` for each leg's settings; `build(name, run_context=run,
**overrides)` builds one and binds it to `run`. `build_validator` is the
one-call form for a site that holds only a config.
"""
from __future__ import annotations

import importlib
from typing import Any, Callable

# name -> ("module:Class", kwargs(section, factory)). Insertion order is the
# registry's registration order, which for_finding's result order follows.
_Spec = tuple[str, Callable[[dict, "ValidatorFactory"], dict]]


def _t(sec: dict, default: float) -> float:
    return float(sec.get("timeout", default))


def _scoped(default_timeout: float) -> Callable[[dict, "ValidatorFactory"], dict]:
    return lambda s, f: {"allowed_hosts": f.allowed_hosts, "timeout": _t(s, default_timeout)}


def _oob(s: dict, f: "ValidatorFactory") -> dict:
    return {"allowed_hosts": f.allowed_hosts, "timeout": _t(s, 10.0),
            "collaborator": f.collaborator,
            "oob_callbacks_enabled": bool(f.validators_cfg.get("oob_callbacks_enabled", True))}


def _browser(s: dict, f: "ValidatorFactory") -> dict:
    return {"timeout": _t(s, 15.0), "allowed_hosts": f.allowed_hosts,
            "wait_ms": int(s.get("wait_ms", 1200)), "max_visits": int(s.get("max_visits", 8)),
            "cdp_endpoint": s.get("cdp_endpoint") or None}


SPECS: dict[str, _Spec] = {
    "sqlmap": (".sqlmap:SqlmapValidator", lambda s, f: {
        "binary": s.get("binary", "sqlmap"),
        "timeout_seconds": int(s.get("timeout_seconds", 90)),
        "level": int(s.get("level", 1)), "risk": int(s.get("risk", 1)),
        "create_endpoint_max_requests": int(s.get("create_endpoint_max_requests", 200)),
        "container_image": s.get("container_image"), "allowed_hosts": f.allowed_hosts}),
    "cors": (".cors_validator:CorsValidator", lambda s, f: {
        "timeout": _t(s, 10.0), "max_redirects": int(s.get("max_redirects", 5)),
        "allowed_hosts": f.allowed_hosts}),
    "recon": (".recon_validator:ReconValidator", lambda s, f: {
        "timeout": _t(s, 15.0), "max_redirects": int(s.get("max_redirects", 10)),
        "max_depth": int(s.get("max_depth", 5)), "allowed_hosts": f.allowed_hosts}),
    "http_request_smuggling": (".http_request_smuggling_validator:HttpRequestSmugglingValidator",
                               lambda s, f: {"timeout": _t(s, 30.0),
                                             "max_redirects": int(s.get("max_redirects", 0)),
                                             "allowed_hosts": f.allowed_hosts}),
    "web_cache_poisoning": (".web_cache_poisoning_validator:WebCachePoisoningValidator",
                            lambda s, f: {"timeout": _t(s, 15.0),
                                          "max_redirects": int(s.get("max_redirects", 5)),
                                          "allowed_hosts": f.allowed_hosts}),
    "oauth": (".oauth_validator:OAuthValidator", lambda s, f: {
        "timeout": _t(s, 10.0), "max_redirects": int(s.get("max_redirects", 0))}),
    "subdomain_takeover": (".subdomain_takeover_validator:SubdomainTakeoverValidator",
                           lambda s, f: {"timeout": _t(s, 15.0),
                                         "max_redirects": int(s.get("max_redirects", 3))}),
    "crypto": (".crypto_validator:CryptoValidator", lambda s, f: {
        "timeout": _t(s, 10.0), "allowed_hosts": f.allowed_hosts}),
    "csp": (".csp_validator:CspValidator", lambda s, f: {
        "timeout": _t(s, 10.0), "max_redirects": int(s.get("max_redirects", 5)),
        "allowed_hosts": f.allowed_hosts}),
    "header_injection": (".header_injection_validator:HeaderInjectionValidator", lambda s, f: {
        "timeout": _t(s, 10.0), "allowed_hosts": f.allowed_hosts}),
    "api_security": (".api_security_validator:ApiSecurityValidator",
                     lambda s, f: {"timeout": _t(s, 10.0)}),
    "websocket": (".websocket_validator:WebsocketValidator", lambda s, f: {
        "timeout": _t(s, 10.0), "allowed_hosts": f.allowed_hosts}),
    "race_condition": (".race_condition_validator:RaceConditionValidator", lambda s, f: {
        "timeout": _t(s, 15.0), "burst_size": int(s.get("burst_size", 12)),
        "target_email": s.get("target_email"), "mailbox_url": s.get("mailbox_url"),
        "email_race_rounds": int(s.get("email_race_rounds", 6))}),
    "deserialization": (".deserialization_validator:DeserializationValidator", lambda s, f: {}),
    "jwt_forge": (".jwt_forge_validator:JwtForgeValidator", _scoped(10.0)),
    "ssrf": (".ssrf_validator:SsrfValidator", _oob),
    "xxe": (".xxe_validator:XxeValidator", _oob),
    "command_injection": (".command_injection_validator:CommandInjectionValidator", _oob),
    "ssti": (".ssti_validator:SstiValidator", _scoped(10.0)),
    "idor_read": (".idor_read_validator:IdorReadValidator", _scoped(10.0)),
    "path_traversal": (".path_traversal_validator:PathTraversalValidator", _scoped(10.0)),
    "open_redirect": (".open_redirect_validator:OpenRedirectValidator", _scoped(10.0)),
    "sequence": (".sequence_validator:SequenceValidator", _scoped(10.0)),
    "deserialization_oob": (".deserialization_oob_validator:DeserializationOobValidator",
                            lambda s, f: {"allowed_hosts": f.allowed_hosts, "timeout": _t(s, 10.0),
                                          "collaborator": f.collaborator}),
    "auth_sequence": (".auth_sequence_validator:AuthSequenceValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "timeout": _t(s, 10.0),
        "confirm_lookup": bool(s.get("confirm_lookup", True))}),
    "challenge_echo": (".challenge_echo_validator:ChallengeEchoValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "timeout": _t(s, 10.0),
        "confirm": bool(s.get("confirm", True)),
        "active_submit": bool(s.get("active_submit", False)),
        "max_submissions": int(s.get("max_submissions", 4))}),
    "password_change_session": (".password_change_validator:PasswordChangeSessionValidator",
                                _scoped(10.0)),
    "stored_xss": (".stored_xss_validator:StoredXssValidator", _scoped(10.0)),
    "verb_tamper": (".verb_tamper_validator:VerbTamperValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "timeout": _t(s, 10.0),
        "try_mutating_methods": bool(s.get("try_mutating_methods", False)),
        "restore_routes": f.section("write_integrity").get("restore_routes") or ()}),
    "csrf": (".csrf_validator:CsrfValidator", _scoped(10.0)),
    "nosql": (".nosql_validator:NosqlValidator", _scoped(10.0)),
    "file_upload": (".file_upload_validator:FileUploadValidator", _scoped(15.0)),
    "client_trust": (".client_trust_validator:ClientTrustValidator", _scoped(10.0)),
    "rate_limit": (".rate_limit_validator:RateLimitValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "timeout": _t(s, 10.0),
        "min_attempts": int(s.get("min_attempts", 12)),
        "confirm_reset_answer": bool(s.get("confirm_reset_answer", True))}),
    "reset_token": (".reset_token_validator:ResetTokenValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "timeout": _t(s, 10.0),
        "samples": int(s.get("samples", 5))}),
    "toctou": (".toctou_validator:ToctouValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "timeout": _t(s, 10.0),
        "burst_size": int(s.get("burst_size", 12))}),
    "write_integrity": (".write_integrity_validator:WriteIntegrityValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "restore_routes": s.get("restore_routes") or (),
        "allow_writes": f.allow_mutating_replay}),
    "business_flow": (".business_flow_validator:BusinessFlowValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "read_backs": s.get("read_backs") or (),
        "coupons": s.get("coupons") or {}, "mfa_status_reads": s.get("mfa_status_reads") or (),
        "settlement_race": s.get("settlement_race") is True,
        "race_copies": int(s.get("race_copies", 2) or 2),
        "max_variants": int(s.get("max_variants", 2) or 2),
        "allow_writes": f.allow_mutating_replay}),
    "dom_xss": (".dom_xss_validator:DomXssValidator", _browser),
    "verbose_error": (".verbose_error_validator:VerboseErrorValidator", lambda s, f: {}),
    "security_headers": (".security_headers_validator:SecurityHeadersValidator", lambda s, f: {}),
    "error_handling": (".error_handling_validator:ErrorHandlingValidator", lambda s, f: {}),
    "content_exposure": (".content_exposure_validator:ContentExposureValidator", lambda s, f: {}),
    "listing_exposure": (".exposure_leads:ListingExposureValidator", _scoped(10.0)),
    "filter_bypass": (".exposure_leads:FilterBypassValidator", _scoped(10.0)),
    "metrics_exposure": (".exposure_leads:MetricsExposureValidator", _scoped(10.0)),
    "sensitive_file": (".exposure_leads:SensitiveFileValidator", _scoped(10.0)),
    "well_known": (".exposure_leads:WellKnownValidator", _scoped(10.0)),
    "browser_xss": (".browser_xss_validator:BrowserXssValidator", _browser),
    "cross_identity": (".cross_identity_validator:CrossIdentityValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "timeout": _t(s, 10.0),
        "max_identities": int(s.get("max_identities", 3)),
        "delete_restore_method": str(s.get("delete_restore_method", "")),
        "allow_writes": f.allow_mutating_replay}),
}

# `collaborator=CONFIGURED` (the default): a ConfiguredCollaborator from the config,
# built on first use. `collaborator=None`: the process-wide shared listener, which
# the leg resolves at its first probe (collaborator.resolve).
CONFIGURED = object()

# Legs that are registered only on an explicit opt-in (validators.<name>.enabled: true).
_DEFAULT_OFF = frozenset({"cross_identity"})


def validator_class(name: str):
    """The class SPECS names for `name` (imported on first use)."""
    module, _, cls = SPECS[name][0].partition(":")
    return getattr(importlib.import_module(module, __package__), cls)


class ValidatorFactory:
    """Builds validators from one config, for one scope and one collaborator."""

    def __init__(self, config: dict | None, *, collaborator=CONFIGURED, allowed_hosts=None):
        self.config = config or {}
        self.validators_cfg = self.config.get("validators", {}) or {}
        if allowed_hosts is None:
            allowed_hosts = (self.config.get("server", {}) or {}).get("allowed_hosts", []) or []
        self.allowed_hosts = allowed_hosts
        self._collaborator = collaborator

    @property
    def collaborator(self):
        """The configured OOB listener (lazy: built on first OOB leg, bound on first probe)."""
        if self._collaborator is CONFIGURED:
            from harness.collaborator import ConfiguredCollaborator
            self._collaborator = ConfiguredCollaborator(self.config)
        return self._collaborator

    @property
    def allow_mutating_replay(self) -> bool:
        from harness.config_schema import parse_validators_flags
        return parse_validators_flags(self.validators_cfg)["allow_mutating_replay"]

    def section(self, name: str) -> dict:
        return self.validators_cfg.get(name, {}) or {}

    def enabled(self, name: str) -> bool:
        return bool(self.section(name).get("enabled", name not in _DEFAULT_OFF))

    def build(self, name: str, *, run_context=None, **overrides: Any):
        """Build validator `name` from its config section; `overrides` replace or add
        constructor arguments (a site's run-specific inputs, e.g. candidate ids).
        `run_context` binds the run it sends under (None: bound later per dispatch
        by ValidatorRegistry.bind_run_context)."""
        _, kwargs = SPECS[name]
        args = kwargs(self.section(name), self)
        args.update(overrides)
        validator = validator_class(name)(**args)
        if run_context is not None:
            validator.run_context = run_context
        return validator


def build_validator(name: str, *, config: dict | None = None, run_context=None,
                    allowed_hosts=None, collaborator=CONFIGURED, **overrides: Any):
    """One-call form: a site with a config (or a run, whose config is used) builds
    one leg. `allowed_hosts` defaults to the config's server.allowed_hosts."""
    if config is None and run_context is not None:
        config = getattr(run_context, "config", None)
    factory = ValidatorFactory(config, collaborator=collaborator, allowed_hosts=allowed_hosts)
    return factory.build(name, run_context=run_context, **overrides)
