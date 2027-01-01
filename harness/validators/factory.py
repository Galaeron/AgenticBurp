"""The one place a validator is built.

Every production site -- the registry, the engagement legs, the coverage drive, a
leg that runs another leg as a sub-step, the leg self-test -- gets its validator
here, from the run's config and the run it will send under, so each leg gets the
configured collaborator (an OOB leg's beacon uses the configured listener, not a
shared default), its configured timeout, and the run it sends under.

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
# `section` is the typed validators.<name> section (config_model.validator_section):
# a section config.yaml ships is read by attribute (its keys are typed and always
# present); a section it does not ship holds enabled/timeout plus the operator's
# own keys, read with setting() and the leg's default.
_Spec = tuple[str, Callable[[Any, "ValidatorFactory"], dict]]


def setting(sec: Any, key: str, default: Any) -> Any:
    """`sec.<key>` of a typed validator section, or `default` when it is unset
    (None). A key the section's class does not declare is an operator key of an
    open section (one config.yaml does not ship); on a section config.yaml ships
    (strict) such a read is a programming error and raises AttributeError."""
    if key in type(sec).model_fields:
        value = getattr(sec, key)
    elif type(sec).model_config.get("extra") == "allow":
        value = (sec.model_extra or {}).get(key)
    else:
        raise AttributeError(f"{type(sec).__name__} declares no key {key!r}")
    return default if value is None else value


def _t(sec: Any, default: float) -> float:
    return float(setting(sec, "timeout", default))


def _scoped(default_timeout: float) -> Callable[[Any, "ValidatorFactory"], dict]:
    return lambda s, f: {"allowed_hosts": f.allowed_hosts, "timeout": _t(s, default_timeout)}


def _oob(s: Any, f: "ValidatorFactory") -> dict:
    flag = f.validators.oob_callbacks_enabled
    return {"allowed_hosts": f.allowed_hosts, "timeout": _t(s, 10.0),
            "collaborator": f.collaborator,
            "oob_callbacks_enabled": True if flag is None else flag}


def _value_probe(s: Any, f: "ValidatorFactory") -> dict:
    """code_eval, argument_option and page_directives (value_probe.py)."""
    return {**_oob(s, f), "timeout": _t(s, 5.0),
            "max_requests_per_input": int(setting(s, "max_requests_per_input", 12)),
            "max_inputs": int(setting(s, "max_inputs", 20))}


def _weak_cipher(s: Any, f: "ValidatorFactory") -> dict:
    return {**_padding_oracle(s, f), "max_requests_per_input": int(setting(s, "max_requests_per_input", 6))}


def _pseudo_headers(s: Any, f: "ValidatorFactory") -> dict:
    return {"allowed_hosts": f.allowed_hosts, "timeout": _t(s, 5.0), "max_requests": int(setting(s, "max_requests", 60)),
            "seconds_between_requests": max(0.0, float(setting(s, "seconds_between_requests", 0.2)))}


def _padding_oracle(s: Any, f: "ValidatorFactory") -> dict:
    return {**_value_probe(s, f), "max_requests_per_input": int(setting(s, "max_requests_per_input", 18)),
            "seconds_between_requests": max(0.0, float(setting(s, "seconds_between_requests", 0.2)))}


def _jwt_forge(s: Any, f: "ValidatorFactory") -> dict:
    kwargs = _scoped(10.0)(s, f)
    if setting(s, "key_sources", False) is True:
        module, oob = importlib.import_module("harness.validators.jwt_key_sources"), _oob(s, f)
        kwargs["key_sources"] = module.KeySources(
            oob["collaborator"], oob_callbacks_enabled=oob["oob_callbacks_enabled"])
    return kwargs


def _browser(s: Any, f: "ValidatorFactory") -> dict:
    return {"timeout": _t(s, 15.0), "allowed_hosts": f.allowed_hosts,
            "wait_ms": int(setting(s, "wait_ms", 1200)), "max_visits": int(setting(s, "max_visits", 8)),
            "cdp_endpoint": setting(s, "cdp_endpoint", None) or None,
            "proof_controls": f.validators.structured_proof_controls}


def _timing(f: "ValidatorFactory") -> Any:
    """validators.timing_proof (off by default): sql, nosql and command injection may prove
    by delay when nothing else did (timing_case.py)."""
    from .timing_case import TimingSettings
    return TimingSettings.of(f.section("timing_proof"))


def _execution(name: str, f: "ValidatorFactory") -> Any:
    """validators.<name>.execution_proof (ssti, deserialization; off by default): the stage that asks
    the target to call our listener (execution_proof.py), or None."""
    if f.section(name).execution_proof is not True:
        return None
    stage = importlib.import_module("harness.validators.execution_proof")
    return stage.ExecutionProof(stage.ProofSettings.of(f.section("execution_proof")), f.collaborator,
                                oob_callbacks_enabled=f.validators.oob_callbacks_enabled is not False)


def _parity(f: "ValidatorFactory") -> bool:
    """validators.encoding_parity.enabled (off by default): sequence, write_integrity and
    client_trust retry a refused write in another body encoding (encoding_parity.py)."""
    return f.section("encoding_parity").enabled is True


def _merged(name: str) -> Callable[[Any, "ValidatorFactory"], dict]:
    """The leg's whole section as its `config` argument, merged over the leg's own
    defaults by its module's settings()."""
    def kwargs(s: Any, f: "ValidatorFactory") -> dict:
        merge = importlib.import_module(
            ".authz_id_variants" if name == "authz_reads" else f".{name}_validator", __package__).settings
        cfg = merge({name: {k: v for k, v in s.model_dump().items() if v is not None}})
        return {"allowed_hosts": f.allowed_hosts, "timeout": float(cfg.get("timeout") or 10.0),
                "config": cfg}
    return kwargs


def _redirects(default: int) -> Callable[[Any], int]:
    return lambda s: int(setting(s, "max_redirects", default))


# leg -> its switch in validators.session_identity.
SESSION_IDENTITY = {"session_puzzling": "puzzling", "parallel_sessions": "parallel_sessions", "computable_ids": "computable_ids",
                    "lookalike_name": "lookalike_names", "captcha_bypass": "captcha", "passkey": "passkeys"}


# leg -> its switch in validators.upload_depth.
UPLOAD_DEPTH = {"upload_photo": "photo_location", "upload_two_kinds": "two_kinds", "upload_active": "active_content",
                "upload_tools": "file_tools", "remote_include": "remote_include",
                "upload_settings": "server_settings", "upload_archive": "archive_paths", "upload_race": "upload_race"}
# leg -> its switches in validators.http_request_smuggling; one of them is enough.
DESYNC = {"desync_http2": ("http2_downgrade",), "desync_length": ("ignored_length", "early_answer"),
          "request_capture": ("request_capture",)}
# leg -> its switch in validators.message_checks.
MESSAGE_CHECKS = {"soap_action": "soap_action", "xml_value": "xml_value", "stream_event": "stream_event"}
# leg -> its switch in validators.ssrf.
SSRF_REACH = {"reach_metadata": "cloud_metadata", "reach_services": "internal_services",
              "reach_protocols": "other_protocols", "reach_filter": "filter_ways"}
# leg -> its switch in validators.ai_applications.
AI_APPLICATIONS = {"assistant_instructions": "instructions_leak", "assistant_tools": "tools", "mcp_server": "mcp_servers"}
# leg -> (its section, its switch), for the legs that share a section.
_SHARED_SECTIONS = {**{leg: ("session_identity", switch) for leg, switch in SESSION_IDENTITY.items()},
                    **{leg: ("upload_depth", switch) for leg, switch in UPLOAD_DEPTH.items()},
                    **{leg: ("ssrf", switch) for leg, switch in SSRF_REACH.items()},
                    **{leg: ("ai_applications", switch) for leg, switch in AI_APPLICATIONS.items()},
                    **{leg: ("message_checks", switch) for leg, switch in MESSAGE_CHECKS.items()}}


def _session_identity(_section, factory) -> dict:
    settings = importlib.import_module("harness.validators.run_visitor").Settings.of(factory.section("session_identity"))
    return {"allowed_hosts": factory.allowed_hosts, "settings": settings}


def _desync(_section, factory) -> dict:
    settings = importlib.import_module("harness.validators.desync_leg").DesyncSettings.of(factory.section("http_request_smuggling"))
    return {"allowed_hosts": factory.allowed_hosts, "settings": settings}


def _upload_depth(_section, factory) -> dict:
    settings = importlib.import_module("harness.validators.upload_leg").UploadSettings.of(factory.section("upload_depth"))
    return {"allowed_hosts": factory.allowed_hosts, "settings": settings}


def _upload_tools(section, factory) -> dict:
    oob = _oob(section, factory)
    return {**_upload_depth(section, factory), "collaborator": oob["collaborator"], "oob_callbacks_enabled": oob["oob_callbacks_enabled"]}


def _message_check(section, factory) -> dict:
    limits = factory.section("message_checks")
    return {"allowed_hosts": factory.allowed_hosts, "timeout": _t(limits, 5.0),
            "max_requests_per_input": int(setting(limits, "max_requests_per_input", 12)), "max_inputs": int(setting(limits, "max_inputs", 20))}


def _ssrf_reach(section, factory) -> dict:
    limits = factory.section("ssrf")
    return {**_oob(section, factory), "timeout": _t(limits, 5.0),
            "max_requests_per_input": int(setting(limits, "max_requests_per_input", 40)), "max_inputs": int(setting(limits, "max_inputs", 20))}


def _password_checks(section, factory) -> dict:
    settings = importlib.import_module("harness.validators.password_checks_validator").PasswordSettings.of(section)
    return {"allowed_hosts": factory.allowed_hosts, "settings": settings}


def _service_limits(s) -> Any:
    from .infrastructure_questions import Advisories, Options
    from .service_exposure_validator import Limits
    own = s.infrastructure
    return Limits(ports=tuple(dict.fromkeys(s.ports)), pause_seconds=s.pause_seconds, wait_seconds=s.wait_seconds,
                  max_hosts=s.max_hosts, max_requests=s.max_requests, ai_services=s.ai_services,
                  infrastructure=Options(own.enabled, own.max_requests, Advisories.read(own.advisory_file if own.enabled else "")))


def talk_limits(factory: "ValidatorFactory") -> Any:
    """The numbers of validators.ai_applications, shared by all checks that ask an assistant."""
    from .assistant_talk import Limits
    s = factory.section("ai_applications")
    return Limits(s.max_questions, s.max_question_chars, s.max_fields, s.pause_seconds, s.answer_seconds)


def _ai_application(_section, factory) -> dict:
    return {"allowed_hosts": factory.allowed_hosts, "limits": talk_limits(factory)}


def _assistant_tools(section, factory) -> dict:
    oob = _oob(section, factory)
    return {**_ai_application(section, factory), "collaborator": oob["collaborator"], "oob_callbacks_enabled": oob["oob_callbacks_enabled"]}


def _platform_packs(switches) -> list:
    """The packs whose own switch is on, in the order of their names."""
    from harness.platform_packs import load
    on = {"aspnet": switches.aspnet, "django": switches.django, "drupal": switches.drupal,
          "fastapi": switches.fastapi, "flask": switches.flask, "github_enterprise": switches.github_enterprise,
          "gitlab": switches.gitlab, "go": switches.go, "grafana": switches.grafana, "jenkins": switches.jenkins,
          "joomla": switches.joomla, "magento": switches.magento, "moodle": switches.moodle,
          "nestjs": switches.nestjs, "nextjs": switches.nextjs, "php": switches.php,
          "prestashop": switches.prestashop, "prometheus": switches.prometheus, "rails": switches.rails,
          "spring_actuator": switches.spring_actuator, "spring_boot": switches.spring_boot, "vault": switches.vault,
          "wordpress": switches.wordpress}
    return [pack for name, pack in load().items() if on.get(name) is True]


def _platform_limits(per_pack, per_run):
    from .platform_packs_validator import Limits
    return Limits(max(0, min(int(per_pack), 160)), max(0, min(int(per_run), 240)))


SPECS: dict[str, _Spec] = {
    "sqlmap": (".sqlmap:SqlmapValidator", lambda s, f: {
        "binary": s.binary, "timeout_seconds": s.timeout_seconds,
        "level": s.level, "risk": s.risk,
        "create_endpoint_max_requests": s.create_endpoint_max_requests,
        "container_image": s.container_image, "allowed_hosts": f.allowed_hosts}),
    "cors": (".cors_validator:CorsValidator", lambda s, f: {
        "timeout": _t(s, 10.0), "max_redirects": _redirects(5)(s),
        "allowed_hosts": f.allowed_hosts}),
    "recon": (".recon_validator:ReconValidator", lambda s, f: {
        "timeout": _t(s, 15.0), "max_redirects": _redirects(10)(s),
        "max_depth": int(setting(s, "max_depth", 5)), "allowed_hosts": f.allowed_hosts}),
    "http_request_smuggling": (".http_request_smuggling_validator:HttpRequestSmugglingValidator",
                               lambda s, f: {"timeout": _t(s, 30.0), "raw_wire": s.raw_wire,
                                             "max_redirects": _redirects(0)(s),
                                             "allowed_hosts": f.allowed_hosts}),
    # P23, two servers that cut a request differently; each has its switch in validators.http_request_smuggling. Default off.
    "desync_http2": (".desync_http2_validator:DesyncHttp2Validator", _desync),
    "desync_length": (".desync_length_validator:DesyncLengthValidator", _desync),
    "request_capture": (".request_capture_validator:RequestCaptureValidator", _desync),
    "web_cache_poisoning": (".web_cache_poisoning_validator:WebCachePoisoningValidator",
                            lambda s, f: {"timeout": _t(s, 15.0),
                                          "max_redirects": _redirects(5)(s),
                                          "allowed_hosts": f.allowed_hosts,
                                          "deception_proof": f.section("web_cache_deception").enabled is True}),
    "oauth": (".oauth_validator:OAuthValidator", lambda s, f: {
        "timeout": _t(s, 10.0), "max_redirects": _redirects(0)(s)}),
    # Finished flows with accounts the run owns; switched on by validators.oauth.complete_flows. Default off.
    "oauth_flow": (".oauth_flow_validator:OAuthFlowValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts,
        "settings": importlib.import_module("harness.validators.oauth_finish").Settings.of(f.section("oauth"))}),
    # The whole reset flow with accounts and a mailbox of the run (mail_sink). Default off.
    "reset_flow": (".reset_flow_validator:ResetFlowValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts,
        "settings": importlib.import_module("harness.validators.reset_flow").Settings.of(s)}),
    # Default and guessable passwords, only for the accounts the engagement terms list. Default off.
    "password_checks": (".password_checks_validator:PasswordChecksValidator", _password_checks),
    # Whose session, whose name, which identifier; each has its switch in validators.session_identity. Default off.
    "session_puzzling": (".session_puzzling_validator:SessionPuzzlingValidator", _session_identity),
    "parallel_sessions": (".parallel_sessions_validator:ParallelSessionsValidator", _session_identity),
    "computable_ids": (".computable_ids_validator:ComputableIdsValidator", _session_identity),
    "lookalike_name": (".lookalike_name_validator:LookalikeNameValidator", _session_identity),
    "captcha_bypass": (".captcha_bypass_validator:CaptchaBypassValidator", _session_identity),
    "passkey": (".passkey_validator:PasskeyValidator", _session_identity),
    # P14: a line break into a mail header, a command to a mail server, a formula in an export, a format string. Default off.
    "mail_header": (".mail_header_validator:MailHeaderValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "own_forms": setting(s, "own_forms", None) or ()}),
    "mail_command": (".mail_command_validator:MailCommandValidator", _value_probe),
    "export_formula": (".export_formula_validator:ExportFormulaValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "restore_routes": f.validators.write_integrity.restore_routes or ()}),
    "format_string": (".format_string_validator:FormatStringValidator", _value_probe),
    "padding_oracle": (".padding_oracle_validator:PaddingOracleValidator", _padding_oracle),
    "weak_cipher": (".weak_cipher_validator:WeakCipherValidator", _weak_cipher),
    "pseudo_headers": (".pseudo_headers_validator:PseudoHeadersValidator", _pseudo_headers),
    # P27, what an uploaded file really does; each has its switch in validators.upload_depth. Default off.
    "upload_photo": (".upload_photo_validator:UploadPhotoValidator", _upload_depth),
    "upload_two_kinds": (".upload_two_kinds_validator:UploadTwoKindsValidator", _upload_depth),
    "upload_active": (".upload_active_validator:UploadActiveValidator", _upload_depth),
    "upload_tools": (".upload_tools_validator:UploadToolsValidator", _upload_tools),
    "remote_include": (".remote_include_validator:RemoteIncludeValidator", _oob),
    "upload_settings": (".upload_settings_validator:UploadSettingsValidator", _upload_depth),
    "upload_archive": (".upload_archive_validator:UploadArchiveValidator", _upload_depth),
    "upload_race": (".upload_race_validator:UploadRaceValidator", _upload_depth),
    "subdomain_takeover": (".subdomain_takeover_validator:SubdomainTakeoverValidator",
                           lambda s, f: {"timeout": _t(s, 15.0),
                                         "max_redirects": _redirects(3)(s)}),
    "crypto": (".crypto_validator:CryptoValidator", lambda s, f: {
        "timeout": _t(s, 10.0), "allowed_hosts": f.allowed_hosts,
        "cookie_prefixes": f.section("session_identity").cookie_prefixes is True}),
    "csp": (".csp_validator:CspValidator", lambda s, f: {
        "timeout": _t(s, 10.0), "max_redirects": _redirects(5)(s),
        "allowed_hosts": f.allowed_hosts}),
    "header_injection": (".header_injection_validator:HeaderInjectionValidator", lambda s, f: {
        "timeout": _t(s, 10.0), "allowed_hosts": f.allowed_hosts}),
    "api_security": (".api_security_validator:ApiSecurityValidator",
                     lambda s, f: {"timeout": _t(s, 10.0)}),
    "websocket": (".websocket_validator:WebsocketValidator", lambda s, f: {
        "timeout": _t(s, 10.0), "allowed_hosts": f.allowed_hosts,
        "proof_controls": f.validators.structured_proof_controls}),
    "race_condition": (".race_condition_validator:RaceConditionValidator", lambda s, f: {
        "timeout": _t(s, 15.0), "burst_size": int(setting(s, "burst_size", 12)),
        "target_email": setting(s, "target_email", None), "mailbox_url": setting(s, "mailbox_url", None),
        "email_race_rounds": int(setting(s, "email_race_rounds", 6))}),
    "deserialization": (".deserialization_validator:DeserializationValidator", lambda s, f: {
        "execution_proof": s.execution_proof is True}),
    "jwt_forge": (".jwt_forge_validator:JwtForgeValidator", _jwt_forge),
    "ssrf": (".ssrf_validator:SsrfValidator", _oob),
    # P24, what an SSRF reaches; each has its switch in validators.ssrf. Default off. After ssrf, whose call they need.
    "reach_metadata": (".reach_metadata_validator:ReachMetadataValidator", _ssrf_reach),
    "reach_services": (".reach_services_validator:ReachServicesValidator", _ssrf_reach),
    "reach_protocols": (".reach_protocols_validator:ReachProtocolsValidator", _ssrf_reach),
    "reach_filter": (".reach_filter_validator:ReachFilterValidator", _ssrf_reach),
    # P25, checks of messages; each has its switch in validators.message_checks. Default off.
    "soap_action": (".soap_action_validator:SoapActionValidator", lambda s, f: {"allowed_hosts": f.allowed_hosts}),
    "xml_value": (".xml_value_validator:XmlValueValidator", _message_check),
    "stream_event": (".stream_event_validator:StreamEventValidator", _message_check),
    "xxe": (".xxe_validator:XxeValidator", _oob),
    "command_injection": (".command_injection_validator:CommandInjectionValidator",
                          lambda s, f: {**_oob(s, f), "timing": _timing(f)}),
    "ssti": (".ssti_validator:SstiValidator", lambda s, f: {
        **_scoped(10.0)(s, f), "execution_proof": _execution("ssti", f)}),
    "idor_read": (".idor_read_validator:IdorReadValidator", _scoped(10.0)),
    # Header identity trust, hidden owner filters and expansion parameters on a run
    # identity's own GET reads, judged by who owns what comes back. Default off.
    "authz_reads": (".authz_reads_validator:AuthzReadsValidator", _merged("authz_reads")),
    # Cross-identity replay, id swap and aliased operations on captured GraphQL queries.
    # Default off; a POSTed query also needs query_as_read or allow_mutating_replay.
    "graphql_authz": (".graphql_authz_validator:GraphQLAuthzValidator", _merged("graphql_authz")),
    "path_traversal": (".path_traversal_validator:PathTraversalValidator", _scoped(10.0)),
    "open_redirect": (".open_redirect_validator:OpenRedirectValidator", _scoped(10.0)),
    "sequence": (".sequence_validator:SequenceValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "timeout": _t(s, 10.0), "encoding_parity": _parity(f)}),
    "deserialization_oob": (".deserialization_oob_validator:DeserializationOobValidator",
                            lambda s, f: {"allowed_hosts": f.allowed_hosts, "timeout": _t(s, 10.0),
                                          "collaborator": f.collaborator,
                                          "execution_proof": _execution("deserialization", f)}),
    # JNDI lookup injection (Log4Shell class): needs a listener the target reaches.
    "jndi_injection": (".jndi_injection_validator:JndiInjectionValidator", lambda s, f: {
        **_oob(s, f), "max_headers": int(setting(s, "max_headers", 4)),
        "max_params": int(setting(s, "max_params", 4)), "modes": setting(s, "modes", ["dns"])}),
    "auth_sequence": (".auth_sequence_validator:AuthSequenceValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "timeout": _t(s, 10.0),
        "confirm_lookup": s.confirm_lookup}),
    "challenge_echo": (".challenge_echo_validator:ChallengeEchoValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "timeout": _t(s, 10.0),
        "confirm": s.confirm, "active_submit": s.active_submit,
        "max_submissions": s.max_submissions}),
    "password_change_session": (".password_change_validator:PasswordChangeSessionValidator",
                                _scoped(10.0)),
    # The captured SAML ACS post's assertion, unsigned or altered. Writes (POSTs).
    "saml_signature": (".saml_signature_validator:SamlSignatureValidator", lambda s, f: {
        **_scoped(10.0)(s, f), "wrapping": setting(s, "wrapping", False) is True}),
    "stored_xss": (".stored_xss_validator:StoredXssValidator", _scoped(10.0)),
    "verb_tamper": (".verb_tamper_validator:VerbTamperValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "timeout": _t(s, 10.0),
        "try_mutating_methods": s.try_mutating_methods,
        "restore_routes": f.validators.write_integrity.restore_routes or ()}),
    "csrf": (".csrf_validator:CsrfValidator", lambda s, f: {
        **_scoped(10.0)(s, f), "other_session_token": setting(s, "other_session_token", False) is True}),
    "nosql": (".nosql_validator:NosqlValidator", lambda s, f: {**_scoped(10.0)(s, f), "timing": _timing(f)}),
    # Query-language injection: a balanced true/false matrix judged on record
    # identities. Default off.
    "query_injection": (".query_injection_validator:QueryInjectionValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "timeout": _t(s, 10.0),
        "max_sends_per_input": int(setting(s, "max_sends_per_input", 24)),
        "max_inputs": int(setting(s, "max_inputs", 3)),
        "more_languages": setting(s, "more_languages", False) is True}),
    # In-band SQL / LDAP / XPath differentials over the run transport (no sqlmap).
    "inband_injection": (".inband_injection_validator:InbandInjectionValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "timeout": _t(s, 10.0),
        "max_sends": int(setting(s, "max_sends", 140)), "timing": _timing(f)}),
    # A value that ends up as code, as an option of a program or as a page directive. Default off.
    "code_eval": (".code_eval_validator:CodeEvalValidator", _value_probe),
    "argument_option": (".argument_option_validator:ArgumentOptionValidator", _value_probe),
    "page_directives": (".page_directives_validator:PageDirectivesValidator", _value_probe),
    # A denied GET through another path spelling, a rewrite header or a claimed
    # loopback address.
    "access_bypass": (".access_bypass_validator:AccessBypassValidator", lambda s, f: {
        **_scoped(10.0)(s, f), "older_api_versions": setting(s, "older_api_versions", False) is True,
        "duplicate_parameters": setting(s, "duplicate_parameters", False) is True}),
    # GraphQL introspection and credential fields; a POST-only server needs
    # allow_mutating_replay. `suggestions` (off): field names from "Did you mean" errors.
    "graphql": (".graphql_validator:GraphqlValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "timeout": _t(s, 10.0),
        "suggestions": s.suggestions, "max_suggestion_sends": s.max_suggestion_sends}),
    "file_upload": (".file_upload_validator:FileUploadValidator", _scoped(15.0)),
    "client_trust": (".client_trust_validator:ClientTrustValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "timeout": _t(s, 10.0), "encoding_parity": _parity(f)}),
    "rate_limit": (".rate_limit_validator:RateLimitValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "timeout": _t(s, 10.0),
        "min_attempts": s.min_attempts, "confirm_reset_answer": s.confirm_reset_answer}),
    "reset_token": (".reset_token_validator:ResetTokenValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "timeout": _t(s, 10.0),
        "samples": s.samples}),
    "toctou": (".toctou_validator:ToctouValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "timeout": _t(s, 10.0),
        "burst_size": s.burst_size}),
    "write_integrity": (".write_integrity_validator:WriteIntegrityValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "restore_routes": s.restore_routes or (),
        "allow_writes": f.allow_mutating_replay, "encoding_parity": _parity(f)}),
    # Server-side prototype pollution: one formatting-only property, set back in the
    # same attempt. A write; needs mutating_ceiling_by_check.prototype_pollution >= 5.
    "prototype_pollution": (".prototype_pollution_validator:PrototypePollutionValidator",
                            _scoped(10.0)),
    "business_flow": (".business_flow_validator:BusinessFlowValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "read_backs": s.read_backs or (),
        "coupons": s.coupons or {}, "mfa_status_reads": s.mfa_status_reads or (),
        "settlement_race": s.settlement_race,
        "race_copies": s.race_copies or 2, "max_variants": s.max_variants or 2,
        "allow_writes": f.allow_mutating_replay}),
    # The next five are default off. Address variants at login and registration, on
    # run-owned identities; registrations need the domain in mail_domains.
    "identity_drift": (".identity_drift_validator:IdentityDriftValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "mail_domains": s.mail_domains or (),
        "max_variants": s.max_variants or 4}),
    # A unique create sent N times at once with one fresh value; every object is
    # deleted and verified gone.
    "uniqueness_race": (".uniqueness_race_validator:UniquenessRaceValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts,
        "restore_routes": f.validators.write_integrity.restore_routes or (),
        "allow_writes": f.allow_mutating_replay, "mail_domains": s.mail_domains or (),
        "burst_size": s.burst_size or 5}),
    # TOTP code reuse and rotated refresh-token reuse on a run-owned identity's login.
    "one_time_credential": (".one_time_credential_validator:OneTimeCredentialValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "burst_size": s.burst_size or 4,
        "totp_step": s.totp_step or 30, "totp_margin": float(s.totp_margin_seconds),
        "read_path": s.read_path or ""}),
    # Runs from the engagement's legs stage (run_declared_misuse), never on a captured
    # exchange; the entry names the leg.
    "workflow_misuse": (".workflow_misuse_validator:WorkflowMisuseValidator",
                        lambda s, f: {"allowed_hosts": f.allowed_hosts}),
    # Runs once from the engagement's legs stage (public_backend_run), as a visitor without
    # a login, on hosted databases and file stores the run's texts name. Default off.
    "public_backends": (".public_backend_validator:PublicBackendValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "shared_projects": s.shared_projects or ()}),
    # Known platforms; runs once from the engagement's legs stage (platform_pack_run). Default off.
    "platform_packs": (".platform_packs_validator:PlatformPacksValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "packs": _platform_packs(s.packs),
        "limits": _platform_limits(s.max_requests_per_pack, s.max_requests)}),
    # Open ports and unprotected services; leaked keys at their issuers. Each runs once, from the
    # engagement's legs stage (engagement_extras). Default off.
    "service_exposure": (".service_exposure_validator:ServiceExposureValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "limits": _service_limits(s)}),
    "leaked_key": (".leaked_key_validator:LeakedKeyValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "max_keys": s.max_keys, "pause_seconds": s.pause_seconds}),
    # Settings of a cloud account, read with a login of the client's; once, from the same stage. Default off.
    "setting_audit": (".setting_audit_validator:SettingAuditValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts}),
    # A captured write carrying a version token, re-sent with a stale version, then restored.
    "optimistic_lock": (".optimistic_lock_validator:OptimisticLockValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "token_required_paths": s.token_required_paths or ()}),
    # An instruction inside quoted text, asked for with a harmless marker. POSTs.
    "prompt_canary": (".prompt_canary_validator:PromptCanaryValidator", lambda s, f: {
        **_scoped(10.0)(s, f), "documents": s.documents is True, "limits": talk_limits(f)}),
    # Applications with a language model. Each runs once, from the engagement's legs stage
    # (ai_applications_run). Default off.
    "assistant_instructions": (".assistant_instructions_validator:AssistantInstructionsValidator", _ai_application),
    "assistant_tools": (".assistant_tools_validator:AssistantToolsValidator", _assistant_tools),
    "mcp_server": (".mcp_server_validator:McpServerValidator", _ai_application),
    # Messages, request paths and redirects inside the page; the browser is browser_xss's.
    "browser_messages": (".browser_messages_validator:BrowserMessagesValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "max_pages": min(s.max_pages, 20),
        "page_seconds": min(float(s.page_timeout), 15.0), "wait_ms": s.wait_ms,
        "cdp_endpoint": f.option("browser_xss", "cdp_endpoint", None) or None}),
    # Templates, prototypes, clobbered names and markup inside the page; the same browser.
    "client_injection": (".client_injection_validator:ClientInjectionValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "max_pages": min(s.max_pages, 100),
        "page_seconds": min(float(s.page_timeout), 15.0), "wait_ms": s.wait_ms,
        "cdp_endpoint": f.option("browser_xss", "cdp_endpoint", None) or None}),
    # What a page of another website can read, trigger or tell; the same browser.
    "browser_isolation": (".browser_isolation_validator:BrowserIsolationValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "stated_cookies": s.stated_cookies, "max_pages": min(s.max_pages, 100),
        "page_seconds": min(float(s.page_timeout), 15.0), "wait_ms": s.wait_ms,
        "cdp_endpoint": f.option("browser_xss", "cdp_endpoint", None) or None}),
    # What a page keeps in the browser, and whether its script policy holds; a browser of its own kind.
    "browser_storage": (".browser_storage_validator:BrowserStorageValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "max_pages": min(s.max_pages, 100),
        "parts": frozenset(cls for cls, on in {
            "stored_credential": s.stored_credentials, "credential_kept_after_logout": s.logout,
            "cached_account_page": s.cached_pages, "script_policy_gap": s.script_policy,
            "service_worker_script": s.service_worker, "login_form": s.login_form}.items() if on is True),
        "page_seconds": min(float(s.page_timeout), 15.0), "wait_ms": s.wait_ms,
        "cdp_endpoint": f.option("browser_xss", "cdp_endpoint", None) or None}),
    # A JSON value of another type, and a name sent twice: reads, a captured POST search, and (types)
    # the login of an identity the run owns. Both default off.
    "type_confusion": (".type_confusion_validator:TypeConfusionValidator",
                       lambda s, f: {"allowed_hosts": f.allowed_hosts}),
    "repeated_parameters": (".repeated_parameters_validator:RepeatedParametersValidator",
                            lambda s, f: {"allowed_hosts": f.allowed_hosts}),
    "parser_disagreement": (".parser_disagreement_validator:ParserDisagreementValidator",
                            lambda s, f: {"allowed_hosts": f.allowed_hosts, "timeout": _t(s, 10.0)}),
    "dom_xss": (".dom_xss_validator:DomXssValidator", _browser),
    "verbose_error": (".verbose_error_validator:VerboseErrorValidator", lambda s, f: {}),
    "security_headers": (".security_headers_validator:SecurityHeadersValidator", lambda s, f: {}),
    "error_handling": (".error_handling_validator:ErrorHandlingValidator", lambda s, f: {}),
    "content_exposure": (".content_exposure_validator:ContentExposureValidator", lambda s, f: {}),
    "listing_exposure": (".exposure_leads:ListingExposureValidator", _scoped(10.0)),
    "filter_bypass": (".exposure_leads:FilterBypassValidator", lambda s, f: {
        **_scoped(10.0)(s, f), "retry_blocked_siblings": setting(s, "retry_blocked_siblings", False) is True}),
    "metrics_exposure": (".exposure_leads:MetricsExposureValidator", _scoped(10.0)),
    "sensitive_file": (".exposure_leads:SensitiveFileValidator", _scoped(10.0)),
    "well_known": (".exposure_leads:WellKnownValidator", _scoped(10.0)),
    "browser_xss": (".browser_xss_validator:BrowserXssValidator", _browser),
    "cross_identity": (".cross_identity_validator:CrossIdentityValidator", lambda s, f: {
        "allowed_hosts": f.allowed_hosts, "timeout": _t(s, 10.0),
        "max_identities": s.max_identities,
        "delete_restore_method": s.delete_restore_method or "",
        "allow_writes": f.allow_mutating_replay}),
}

def validators_of(config: Any) -> Any:
    """The typed validators section of `config` (typed settings, a LoadedConfig or
    a config dict; None = config.yaml's). Of a dict only that section is parsed,
    for unknown keys and types (a quoted "false" for a flag raises ConfigError),
    not for the config file's cross-field rules: a registry's active_enabled is
    toggled at run time, so it may be off while allow_mutating_replay is on."""
    from harness import config_model
    if config is None or isinstance(config, dict):
        return config_model.section_types_only("validators", (config or {}).get("validators"))
    return config_model.settings_from(config).validators


# `collaborator=CONFIGURED` (the default): a ConfiguredCollaborator from the config,
# built on first use. `collaborator=None`: the process-wide shared listener, which
# the leg resolves at its first probe (collaborator.resolve).
CONFIGURED = object()

# Legs that are registered only on an explicit opt-in (validators.<name>.enabled: true).
_DEFAULT_OFF = frozenset({
    "cross_identity", "authz_reads", "graphql_authz", "query_injection", "identity_drift",
    "uniqueness_race", "one_time_credential", "workflow_misuse", "optimistic_lock",
    "service_exposure", "leaked_key", "assistant_instructions", "assistant_tools", "mcp_server", "setting_audit",
    "prompt_canary", "public_backends", "platform_packs", "browser_messages",
    "client_injection",
    "code_eval", "argument_option", "page_directives",
    "type_confusion", "repeated_parameters", "browser_isolation", "oauth_flow", "reset_flow", "password_checks",
    "mail_header", "mail_command", "export_formula", "format_string", "padding_oracle", "weak_cipher", "pseudo_headers", "parser_disagreement", "browser_storage", *SESSION_IDENTITY, *UPLOAD_DEPTH})


def validator_class(name: str):
    """The class SPECS names for `name` (imported on first use)."""
    module, _, cls = SPECS[name][0].partition(":")
    return getattr(importlib.import_module(module, __package__), cls)


class ValidatorFactory:
    """Builds validators from one config, for one scope and one collaborator.
    `config` is typed settings, a LoadedConfig or a config dict (None = config.yaml's
    values); of a dict only the validators and server sections are parsed, so a
    run's config snapshot with derived keys is accepted (see validators_of)."""

    def __init__(self, config: Any, *, collaborator=CONFIGURED, allowed_hosts=None):
        from harness import config_model
        self.config = config
        self.validators = validators_of(config)
        if allowed_hosts is None:
            allowed_hosts = list(config_model.section_of(config, "server").allowed_hosts)
        self.allowed_hosts = allowed_hosts
        self._collaborator = collaborator

    @property
    def collaborator(self):
        """The configured OOB listener (lazy: built on first OOB leg, bound on first probe)."""
        if self._collaborator is CONFIGURED:
            from harness.collaborator import ConfiguredCollaborator
            self._collaborator = ConfiguredCollaborator(self.config or {})
        return self._collaborator

    @property
    def allow_mutating_replay(self) -> bool:
        return self.validators.allow_mutating_replay

    def section(self, name: str) -> Any:
        """The typed validators.<name> section (config_model.validator_section)."""
        from harness import config_model
        return config_model.validator_section(self.validators, name)

    def option(self, name: str, key: str, default: Any) -> Any:
        """validators.<name>.<key>, or `default` when unset (see setting)."""
        return setting(self.section(name), key, default)

    def enabled(self, name: str) -> bool:
        if name in _SHARED_SECTIONS:    # each is a switch of one section
            section, switch = _SHARED_SECTIONS[name]
            return getattr(self.section(section), switch, None) is True \
                and self.section(name).enabled is not False
        if name in DESYNC:
            shared = self.section("http_request_smuggling")
            return any(getattr(shared, switch, None) is True for switch in DESYNC[name]) \
                and self.section(name).enabled is not False
        if name == "oauth_flow":        # a part of the oauth section, not one of its own
            return self.section("oauth").complete_flows is True and self.section(name).enabled is not False
        flag = self.section(name).enabled
        return name not in _DEFAULT_OFF if flag is None else flag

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
        self._arm(name, validator)
        return validator

    def _arm(self, name: str, validator) -> None:
        """The access-control legs' opt-in variants: duplicated or retyped query ids
        (validators.authz_reads.id_variants) and the role-header replay
        (validators.cross_identity.role_header_variant)."""
        if name in ("cross_identity", "idor_read"):
            from .authz_id_variants import variants_settings
            section = self.section("authz_reads").model_dump()
            validator.authz_variants = variants_settings(
                {"authz_reads": {k: v for k, v in section.items() if v is not None}})
        if name == "cross_identity":
            validator.role_header_variant = setting(
                self.section(name), "role_header_variant", False) is True


def build_validator(name: str, *, config: Any = None, run_context=None,
                    allowed_hosts=None, collaborator=CONFIGURED, **overrides: Any):
    """One-call form: a site with a config (or a run, whose config is used) builds
    one leg. `allowed_hosts` defaults to the config's server.allowed_hosts."""
    if config is None and run_context is not None:
        config = getattr(run_context, "config", None)
    factory = ValidatorFactory(config, collaborator=collaborator, allowed_hosts=allowed_hosts)
    return factory.build(name, run_context=run_context, **overrides)
