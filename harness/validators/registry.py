from __future__ import annotations
import logging
from .base import Validator
from .sqlmap import SqlmapValidator
from .cors_validator import CorsValidator
from .recon_validator import ReconValidator
from .http_request_smuggling_validator import HttpRequestSmugglingValidator
from .web_cache_poisoning_validator import WebCachePoisoningValidator
from .oauth_validator import OAuthValidator
from .subdomain_takeover_validator import SubdomainTakeoverValidator
from .crypto_validator import CryptoValidator
from .csp_validator import CspValidator
from .header_injection_validator import HeaderInjectionValidator
from .api_security_validator import ApiSecurityValidator
from .websocket_validator import WebsocketValidator
from .race_condition_validator import RaceConditionValidator
from .deserialization_validator import DeserializationValidator
from .deserialization_oob_validator import DeserializationOobValidator
from .jndi_injection_validator import JndiInjectionValidator
from .browser_xss_validator import BrowserXssValidator
from .cross_identity_validator import CrossIdentityValidator
from .jwt_forge_validator import JwtForgeValidator
from .ssrf_validator import SsrfValidator
from .xxe_validator import XxeValidator
from .command_injection_validator import CommandInjectionValidator
from .ssti_validator import SstiValidator
from .path_traversal_validator import PathTraversalValidator
from .open_redirect_validator import OpenRedirectValidator
from .sequence_validator import SequenceValidator
from .auth_sequence_validator import AuthSequenceValidator
from .challenge_echo_validator import ChallengeEchoValidator
from .password_change_validator import PasswordChangeSessionValidator
from .saml_signature_validator import SamlSignatureValidator
from .stored_xss_validator import StoredXssValidator
from .verb_tamper_validator import VerbTamperValidator
from .csrf_validator import CsrfValidator
from .nosql_validator import NosqlValidator
from .inband_injection_validator import InbandInjectionValidator
from .access_bypass_validator import AccessBypassValidator
from .graphql_validator import GraphqlValidator
from .file_upload_validator import FileUploadValidator
from .client_trust_validator import ClientTrustValidator
from .rate_limit_validator import RateLimitValidator
from .reset_token_validator import ResetTokenValidator
from .dom_xss_validator import DomXssValidator
from .toctou_validator import ToctouValidator
from .verbose_error_validator import VerboseErrorValidator
from .security_headers_validator import SecurityHeadersValidator
from .error_handling_validator import ErrorHandlingValidator
from .content_exposure_validator import ContentExposureValidator
from .write_integrity_validator import WriteIntegrityValidator
from .prototype_pollution_validator import PrototypePollutionValidator
from .authz_reads_validator import AuthzReadsValidator
from .authz_id_variants import settings as authz_settings, variants_settings
from .query_injection_validator import QueryInjectionValidator
from harness.safety_gate import get_default_gate, record_active_enabled, reset_default_gate

log = logging.getLogger(__name__)

# Validators that mutate an HTTP parameter or body (injection) or replay a
# state-changing request (CSRF): not run on an Engine.IO long-polling request
# (volatile_params.is_polling_transport). Matches planner.POLLING_EXCLUDED_CAPABILITIES.
POLLING_EXCLUDED_VALIDATORS = frozenset({
    "sqlmap", "nosql", "command_injection", "ssti", "xxe", "header_injection_validator",
    "path_traversal", "open_redirect", "stored_xss", "csrf", "query_injection", "inband_injection",
})


def _disabled_setting(registry, family: str) -> str:
    """The config key that names `family` off, or "" (not registered: not a guardrail)."""
    if not registry.enabled:
        return "validators.enabled"
    if family == "cross_identity" and _xid_held(registry):
        return "validators.cross_identity.auto_arm"
    return f"validators.{family}.enabled" if family in getattr(registry, "_disabled_capabilities", ()) else ""


def _xid_held(registry) -> bool:
    """O1: cross_identity not registered and its W-12 auto-arm switched off."""
    return not getattr(registry, "_xid_auto_arm", True) and "cross_identity" not in registry.validators


def _readiness_guardrail(registry, decision: dict, check, run_context) -> dict | None:
    """G1: the guardrail behind a disabled / policy_denied readiness decision (None if none)."""
    from harness import guardrails
    gate = getattr(run_context, "gate", None) or get_default_gate()
    found = guardrails.from_readiness(decision, check, gate_config=getattr(gate, "config", None),
                                      disabled_setting=_disabled_setting(registry, check.confirmation))
    return found.to_dict() if found else None


class ValidatorRegistry:
    def __init__(self, config: dict):
        from harness.collaborator import ConfiguredCollaborator
        # Validate approval at construction, before any validator can send.
        self.collaborator = ConfiguredCollaborator(config)
        cfg = config.get("validators", {})
        from harness.config_schema import parse_validators_flags as _flags
        _proof_controls = _flags(cfg)["structured_proof_controls"]  # R13-1, default off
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
        sqlmap_cfg = cfg.get("sqlmap", {})
        self.validators: dict[str, Validator] = {}
        if sqlmap_cfg.get("enabled", True):
            self.validators["sqlmap"] = SqlmapValidator(
                binary=sqlmap_cfg.get("binary", "sqlmap"),
                timeout_seconds=int(sqlmap_cfg.get("timeout_seconds", 90)),
                level=int(sqlmap_cfg.get("level", 1)),
                risk=int(sqlmap_cfg.get("risk", 1)),
                create_endpoint_max_requests=int(sqlmap_cfg.get("create_endpoint_max_requests", 200)),
                container_image=sqlmap_cfg.get("container_image"),
                allowed_hosts=_sqlmap_allowed,
            )
        
        # CORS validator
        cors_cfg = cfg.get("cors", {})
        if cors_cfg.get("enabled", True):
            self.validators["cors"] = CorsValidator(
                timeout=float(cors_cfg.get("timeout", 10.0)),
                max_redirects=int(cors_cfg.get("max_redirects", 5)),
                allowed_hosts=config.get("server", {}).get("allowed_hosts", []),
            )
        
        # Recon validator
        recon_cfg = cfg.get("recon", {})
        if recon_cfg.get("enabled", True):
            self.validators["recon"] = ReconValidator(
                timeout=float(recon_cfg.get("timeout", 15.0)),
                max_redirects=int(recon_cfg.get("max_redirects", 10)),
                max_depth=int(recon_cfg.get("max_depth", 5)),
                allowed_hosts=_sqlmap_allowed,
            )

        # HTTP Request Smuggling validator
        hrs_cfg = cfg.get("http_request_smuggling", {})
        if hrs_cfg.get("enabled", True):
            self.validators["http_request_smuggling"] = HttpRequestSmugglingValidator(
                timeout=float(hrs_cfg.get("timeout", 30.0)),
                max_redirects=int(hrs_cfg.get("max_redirects", 0)),
                allowed_hosts=_sqlmap_allowed,
            )

        # Web Cache Poisoning validator
        cache_cfg = cfg.get("web_cache_poisoning", {})
        if cache_cfg.get("enabled", True):
            self.validators["web_cache_poisoning"] = WebCachePoisoningValidator(
                timeout=float(cache_cfg.get("timeout", 15.0)),
                max_redirects=int(cache_cfg.get("max_redirects", 5)),
                allowed_hosts=_sqlmap_allowed,
            )

        # OAuth / OIDC validator
        oauth_cfg = cfg.get("oauth", {})
        if oauth_cfg.get("enabled", True):
            self.validators["oauth"] = OAuthValidator(
                timeout=float(oauth_cfg.get("timeout", 10.0)),
                max_redirects=int(oauth_cfg.get("max_redirects", 0)),
            )

        # Subdomain Takeover validator
        takeover_cfg = cfg.get("subdomain_takeover", {})
        if takeover_cfg.get("enabled", True):
            self.validators["subdomain_takeover"] = SubdomainTakeoverValidator(
                timeout=float(takeover_cfg.get("timeout", 15.0)),
                max_redirects=int(takeover_cfg.get("max_redirects", 3)),
            )

        # Crypto / TLS validator
        crypto_cfg = cfg.get("crypto", {})
        if crypto_cfg.get("enabled", True):
            self.validators["crypto"] = CryptoValidator(
                timeout=float(crypto_cfg.get("timeout", 10.0)),
                allowed_hosts=_sqlmap_allowed,
            )

        # CSP / Clickjacking validator
        csp_cfg = cfg.get("csp", {})
        if csp_cfg.get("enabled", True):
            self.validators["csp"] = CspValidator(
                timeout=float(csp_cfg.get("timeout", 10.0)),
                max_redirects=int(csp_cfg.get("max_redirects", 5)),
                allowed_hosts=_sqlmap_allowed,
            )

        # Header Injection validator
        header_inj_cfg = cfg.get("header_injection", {})
        if header_inj_cfg.get("enabled", True):
            self.validators["header_injection"] = HeaderInjectionValidator(
                timeout=float(header_inj_cfg.get("timeout", 10.0)),
                allowed_hosts=_sqlmap_allowed,
            )

        # API Security validator
        api_sec_cfg = cfg.get("api_security", {})
        if api_sec_cfg.get("enabled", True):
            self.validators["api_security"] = ApiSecurityValidator(
                timeout=float(api_sec_cfg.get("timeout", 10.0)),
            )

        # WebSocket validator
        websocket_cfg = cfg.get("websocket", {})
        if websocket_cfg.get("enabled", True):
            self.validators["websocket"] = WebsocketValidator(
                timeout=float(websocket_cfg.get("timeout", 10.0)),
                allowed_hosts=_sqlmap_allowed,
                proof_controls=_proof_controls,
            )

        # Race Condition validator
        race_cfg = cfg.get("race_condition", {})
        if race_cfg.get("enabled", True):
            self.validators["race_condition"] = RaceConditionValidator(
                timeout=float(race_cfg.get("timeout", 15.0)),
                burst_size=int(race_cfg.get("burst_size", 12)),
                target_email=race_cfg.get("target_email"),
                mailbox_url=race_cfg.get("mailbox_url"),
                email_race_rounds=int(race_cfg.get("email_race_rounds", 6)),
            )

        # Insecure Deserialization validator (passive local inspection, not active)
        deser_cfg = cfg.get("deserialization", {})
        if deser_cfg.get("enabled", True):
            self.validators["deserialization"] = DeserializationValidator()

        _allowed = config.get("server", {}).get("allowed_hosts", [])
        # JWT-forgery leg -- pure Python, forge alg:none/reused-sig and replay to
        # prove the signature isn't verified. Active (sends replays), GET-only.
        jwt_cfg = cfg.get("jwt_forge", {})
        if jwt_cfg.get("enabled", True):
            self.validators["jwt_forge"] = JwtForgeValidator(
                allowed_hosts=_allowed, timeout=float(jwt_cfg.get("timeout", 10.0)))
        # SSRF leg -- OOB via the in-process collaborator (redirect a URL param to
        # a callback and watch for the hit). Active.
        ssrf_cfg = cfg.get("ssrf", {})
        if ssrf_cfg.get("enabled", True):
            self.validators["ssrf"] = SsrfValidator(
                allowed_hosts=_allowed, timeout=float(ssrf_cfg.get("timeout", 10.0)), collaborator=self.collaborator, oob_callbacks_enabled=bool(cfg.get("oob_callbacks_enabled", True)))
        # XXE leg -- OOB via the collaborator (external entity -> callback). Active.
        xxe_cfg = cfg.get("xxe", {})
        if xxe_cfg.get("enabled", True):
            self.validators["xxe"] = XxeValidator(
                allowed_hosts=_allowed, timeout=float(xxe_cfg.get("timeout", 10.0)), collaborator=self.collaborator, oob_callbacks_enabled=bool(cfg.get("oob_callbacks_enabled", True)))
        # Command-injection leg -- OOB via the collaborator (shell payload -> callback).
        # Active; a non-GET replay also needs allow_mutating_replay.
        cmdi_cfg = cfg.get("command_injection", {})
        if cmdi_cfg.get("enabled", True):
            self.validators["command_injection"] = CommandInjectionValidator(
                allowed_hosts=_allowed, timeout=float(cmdi_cfg.get("timeout", 10.0)), collaborator=self.collaborator, oob_callbacks_enabled=bool(cfg.get("oob_callbacks_enabled", True)))
        # SSTI leg -- in-band arithmetic differential (proves template evaluation). Active.
        ssti_cfg = cfg.get("ssti", {})
        if ssti_cfg.get("enabled", True):
            self.validators["ssti"] = SstiValidator(
                allowed_hosts=_allowed, timeout=float(ssti_cfg.get("timeout", 10.0)))
        # IDOR read leg -- single-principal object-id read differential (own vs
        # foreign vs absent). Read-only (GET); never a mutating/destructive replay.
        idor_cfg = cfg.get("idor_read", {})
        if idor_cfg.get("enabled", True):
            from .idor_read_validator import IdorReadValidator
            self.validators["idor_read"] = IdorReadValidator(
                allowed_hosts=_allowed, timeout=float(idor_cfg.get("timeout", 10.0)))
            # authz-reads check 3: duplicated / retyped query ids (off by default).
            self.validators["idor_read"].authz_variants = variants_settings(cfg)
        # authz-reads-20261201: header identity trust, hidden owner filters and
        # expansion parameters on a run identity's own GET reads, judged by who owns
        # what comes back. Off by default (validators.authz_reads.enabled); active.
        ar_cfg = authz_settings(cfg)
        if ar_cfg.get("enabled") is True:
            self.validators["authz_reads"] = AuthzReadsValidator(
                allowed_hosts=_allowed, timeout=float(ar_cfg.get("timeout", 10.0)),
                config=ar_cfg)
        # graphql-authz-20261201 (WSTG-APIT-99): cross-identity replay, id swap and alias
        # batch on captured GraphQL queries. Off by default (validators.graphql_authz.
        # enabled); a POSTed query also needs query_as_read or allow_mutating_replay.
        from .graphql_authz_validator import settings as graphql_settings
        gq_cfg = graphql_settings(cfg)
        if gq_cfg.get("enabled") is True:
            from .graphql_authz_validator import GraphQLAuthzValidator
            self.validators["graphql_authz"] = GraphQLAuthzValidator(
                allowed_hosts=_allowed, timeout=float(gq_cfg.get("timeout", 10.0)),
                config=gq_cfg)
        # Path-traversal leg -- reads a canonical system file via a traversal payload. Active.
        pt_cfg = cfg.get("path_traversal", {})
        if pt_cfg.get("enabled", True):
            self.validators["path_traversal"] = PathTraversalValidator(
                allowed_hosts=_allowed, timeout=float(pt_cfg.get("timeout", 10.0)))
        # Open-redirect leg -- points a redirect param off-origin and checks Location. Active.
        or_cfg = cfg.get("open_redirect", {})
        if or_cfg.get("enabled", True):
            self.validators["open_redirect"] = OpenRedirectValidator(
                allowed_hosts=_allowed, timeout=float(or_cfg.get("timeout", 10.0)))
        # Stateful sequence leg -- write-then-re-read differential (mass-assignment /
        # privilege escalation the single-shot echo check misses). Active; the write
        # is mutating, so it also needs allow_mutating_replay.
        seq_cfg = cfg.get("sequence", {})
        # validators.encoding_parity.enabled (off by default): sequence, write_integrity and
        # client_trust retry a refused write in another body encoding (encoding_parity.py).
        from .encoding_parity import enabled as _parity_enabled
        _encoding_parity = _parity_enabled(cfg)
        if seq_cfg.get("enabled", True):
            self.validators["sequence"] = SequenceValidator(
                allowed_hosts=_allowed, timeout=float(seq_cfg.get("timeout", 10.0)),
                encoding_parity=_encoding_parity)
        # Active deserialization leg -- Python-pickle OOB beacon (benign loopback
        # fetch proving code execution). Active; executes code, so self-gated on
        # allow_mutating_replay. Distinct from the passive format-fingerprint
        # "deserialization" validator, which stays registered above.
        deser_oob_cfg = cfg.get("deserialization_oob", {})
        if deser_oob_cfg.get("enabled", True):
            self.validators["deserialization_oob"] = DeserializationOobValidator(
                allowed_hosts=_allowed, timeout=float(deser_oob_cfg.get("timeout", 10.0)), collaborator=self.collaborator)
        # JNDI lookup injection (Log4Shell class, CWE-917): a DNS-only lookup (plus the
        # opt-in detection-only `ldap` mode) of a per-attempt collaborator token in logged
        # headers and parameters, with an inert held control. Active; needs a listener
        # the target reaches.
        jndi_cfg = cfg.get("jndi_injection", {})
        if jndi_cfg.get("enabled", True):
            self.validators["jndi_injection"] = JndiInjectionValidator(
                allowed_hosts=_allowed, timeout=float(jndi_cfg.get("timeout", 10.0)),
                collaborator=self.collaborator,
                oob_callbacks_enabled=bool(cfg.get("oob_callbacks_enabled", True)),
                max_headers=int(jndi_cfg.get("max_headers", 4)),
                max_params=int(jndi_cfg.get("max_params", 4)),
                modes=jndi_cfg.get("modes", ["dns"]))
        # Auth-mechanism legs -- session fixation / weak-password / username enum
        # multi-request flows. Active; POST sends need allow_mutating_replay.
        auth_cfg = cfg.get("auth_sequence", {})
        if auth_cfg.get("enabled", True):
            self.validators["auth_sequence"] = AuthSequenceValidator(
                allowed_hosts=_allowed, timeout=float(auth_cfg.get("timeout", 10.0)),
                confirm_lookup=bool(auth_cfg.get("confirm_lookup", True)))
        # R11-8 (c): a challenge response that carries its own answer. Passive over
        # captured pairs; the active submit and confirmation are both opt-in.
        ce_cfg = cfg.get("challenge_echo", {})
        if ce_cfg.get("enabled", True):
            self.validators["challenge_echo"] = ChallengeEchoValidator(
                allowed_hosts=_allowed, timeout=float(ce_cfg.get("timeout", 10.0)),
                confirm=bool(ce_cfg.get("confirm", True)),
                active_submit=bool(ce_cfg.get("active_submit", False)),
                max_submissions=int(ce_cfg.get("max_submissions", 4)))
        # R11-8 (b): a run-owned identity's token across its own password change.
        # A write: allow_mutating_replay and mutating_ceiling_by_check >= 2.
        pc_cfg = cfg.get("password_change_session", {})
        if pc_cfg.get("enabled", True):
            self.validators["password_change_session"] = PasswordChangeSessionValidator(
                allowed_hosts=_allowed, timeout=float(pc_cfg.get("timeout", 10.0)))
        # SAML signature acceptance (WSTG-ATHN-12, CWE-347): the captured ACS post's
        # assertion unsigned / altered, judged by an authenticated read against the
        # original (must log in) and a broken one (must not). ACS posts are POSTs:
        # allow_mutating_replay and mutating_ceiling_by_check.saml_signature >= 4.
        saml_cfg = cfg.get("saml_signature", {})
        if saml_cfg.get("enabled", True):
            self.validators["saml_signature"] = SamlSignatureValidator(
                allowed_hosts=_allowed, timeout=float(saml_cfg.get("timeout", 10.0)))
        # Stored/second-order XSS leg -- plant via a write, confirm on an
        # independent HTML render. Active; mutating plant needs allow_mutating_replay.
        sxss_cfg = cfg.get("stored_xss", {})
        if sxss_cfg.get("enabled", True):
            self.validators["stored_xss"] = StoredXssValidator(
                allowed_hosts=_allowed, timeout=float(sxss_cfg.get("timeout", 10.0)))

        # Verb-tamper leg -- safe subset: read-only method alternates + override
        # headers. Active; does NOT send blind mutating methods (PUT/DELETE).
        vt_cfg = cfg.get("verb_tamper", {})
        if vt_cfg.get("enabled", True):
            # An override POST the server ignores can create an object; the
            # operator's declared restore routes say where it can be deleted.
            self.validators["verb_tamper"] = VerbTamperValidator(
                allowed_hosts=_allowed, timeout=float(vt_cfg.get("timeout", 10.0)),
                try_mutating_methods=bool(vt_cfg.get("try_mutating_methods", False)),
                restore_routes=(cfg.get("write_integrity", {}) or {}).get("restore_routes") or ())
        # CSRF leg -- deterministic property check: replays a state-changing
        # request without the CSRF token and checks SameSite. Active; mutating
        # replay gated by allow_mutating_replay.
        csrf_cfg = cfg.get("csrf", {})
        if csrf_cfg.get("enabled", True):
            self.validators["csrf"] = CsrfValidator(
                allowed_hosts=_allowed, timeout=float(csrf_cfg.get("timeout", 10.0)))
        # NoSQL login-operator differential -- fresh anti-CSRF token per attempt,
        # negative regex control, and independent administrator-page readback.
        nosql_cfg = cfg.get("nosql", {})
        if nosql_cfg.get("enabled", True):
            self.validators["nosql"] = NosqlValidator(
                allowed_hosts=_allowed, timeout=float(nosql_cfg.get("timeout", 10.0)))
        # Query-language injection (JSONPath, XPath, OData, LDAP, Lucene, Cypher): a
        # balanced true/false matrix per scalar input, judged on record identities,
        # with a syntax-inert twin as the held control. Active; GET/HEAD query inputs,
        # a POST search body only under allow_mutating_replay.
        qli_cfg = cfg.get("query_injection", {})
        if qli_cfg.get("enabled", True):
            self.validators["query_injection"] = QueryInjectionValidator(
                allowed_hosts=_allowed, timeout=float(qli_cfg.get("timeout", 10.0)),
                max_sends_per_input=int(qli_cfg.get("max_sends_per_input", 24)),
                max_inputs=int(qli_cfg.get("max_inputs", 3)))
        # In-band SQL / LDAP / XPath injection -- syntax-error and boolean differentials
        # over the run transport, so SQL injection has a leg without sqlmap.
        inband_cfg = cfg.get("inband_injection", {})
        if inband_cfg.get("enabled", True):
            self.validators["inband_injection"] = InbandInjectionValidator(
                allowed_hosts=_allowed, timeout=float(inband_cfg.get("timeout", 10.0)),
                max_sends=int(inband_cfg.get("max_sends", 140)))
        # A denied GET through another path spelling, a rewrite header or a claimed
        # loopback address. GET only.
        ab_cfg = cfg.get("access_bypass", {})
        if ab_cfg.get("enabled", True):
            self.validators["access_bypass"] = AccessBypassValidator(
                allowed_hosts=_allowed, timeout=float(ab_cfg.get("timeout", 10.0)))
        # GraphQL introspection and credential fields. Read-only queries; a POST-only
        # server needs allow_mutating_replay.
        gq_cfg = cfg.get("graphql", {})
        if gq_cfg.get("enabled", True):
            self.validators["graphql"] = GraphqlValidator(
                allowed_hosts=_allowed, timeout=float(gq_cfg.get("timeout", 10.0)))
        # File-upload extension bypass -- uploads a benign .html file and checks
        # if it is stored and retrievable. Active; the upload is mutating.
        fu_cfg = cfg.get("file_upload", {})
        if fu_cfg.get("enabled", True):
            self.validators["file_upload"] = FileUploadValidator(
                allowed_hosts=_allowed, timeout=float(fu_cfg.get("timeout", 15.0)))
        # Excessive trust in client-side controls -- tampers a server-owned value
        # field (price/amount/total) and confirms the server reflects it back on an
        # independent read. Active; the tamper write is gated by allow_mutating_replay.
        ct_cfg = cfg.get("client_trust", {})
        if ct_cfg.get("enabled", True):
            self.validators["client_trust"] = ClientTrustValidator(
                allowed_hosts=_allowed, timeout=float(ct_cfg.get("timeout", 10.0)),
                encoding_parity=_encoding_parity)
        # Rate-limit / lockout absence -- replays the captured auth request N times
        # (safe subset: unchanged, valid creds) via authorize_burst and confirms no
        # 429/lockout after min_attempts. Active; gated by max_burst_size + mutating.
        rl_cfg = cfg.get("rate_limit", {})
        if rl_cfg.get("enabled", True):
            self.validators["rate_limit"] = RateLimitValidator(
                allowed_hosts=_allowed, timeout=float(rl_cfg.get("timeout", 10.0)),
                min_attempts=int(rl_cfg.get("min_attempts", 12)),
                confirm_reset_answer=bool(rl_cfg.get("confirm_reset_answer", True)))
        # Predictable reset-token -- samples reset tokens and confirms only the
        # unambiguous predictability cases (sequential/timestamp/below-floor/
        # derived). Active; the reset trigger is a mutating POST (allow_mutating_replay).
        rt_cfg = cfg.get("reset_token", {})
        if rt_cfg.get("enabled", True):
            self.validators["reset_token"] = ResetTokenValidator(
                allowed_hosts=_allowed, timeout=float(rt_cfg.get("timeout", 10.0)),
                samples=int(rt_cfg.get("samples", 5)))
        # TOCTOU privilege-escalation race -- concurrent burst of an authority write
        # + baseline/verify re-reads. Active; burst gated by max_burst_size + mutating.
        toctou_cfg = cfg.get("toctou", {})
        if toctou_cfg.get("enabled", True):
            self.validators["toctou"] = ToctouValidator(
                allowed_hosts=_allowed, timeout=float(toctou_cfg.get("timeout", 10.0)),
                burst_size=int(toctou_cfg.get("burst_size", 12)))
        # Write integrity -- creates, reads back and deletes (or updates and
        # restores) to confirm cross-identity, forged-authorship, business-rule,
        # create-time mass-assignment and create-validation write flaws. Active;
        # every write needs allow_mutating_replay, a per-case write ceiling
        # (mutating_ceiling_by_check.write_integrity) and a known restore route.
        wi_cfg = cfg.get("write_integrity", {})
        if wi_cfg.get("enabled", True):
            from harness.config_schema import parse_validators_flags
            self.validators["write_integrity"] = WriteIntegrityValidator(
                allowed_hosts=_allowed, restore_routes=wi_cfg.get("restore_routes") or (),
                allow_writes=parse_validators_flags(cfg)["allow_mutating_replay"],
                encoding_parity=_encoding_parity)
        # Server-side prototype pollution (CWE-1321): one formatting-only probe
        # property, set back in the same attempt, through __proto__ then
        # constructor.prototype. A write: allow_mutating_replay and
        # mutating_ceiling_by_check.prototype_pollution >= 5 (control, then a probe
        # and a revert per shape).
        pp_cfg = cfg.get("prototype_pollution", {})
        if pp_cfg.get("enabled", True):
            self.validators["prototype_pollution"] = PrototypePollutionValidator(
                allowed_hosts=_allowed, timeout=float(pp_cfg.get("timeout", 10.0)))
        # R11-7 business flows -- checkout tamper, coupon misuse, 2FA disable without
        # step-up, replayed from the run's own captured flow on run-owned identities.
        # Sends nothing unless allow_mutating_replay, active_enabled and an explicit
        # mutating_ceiling_by_check.business_flow entry are all set.
        bf_cfg = cfg.get("business_flow", {}) or {}
        if bf_cfg.get("enabled", True):
            from harness.config_schema import parse_validators_flags
            from .business_flow_validator import BusinessFlowValidator
            self.validators["business_flow"] = BusinessFlowValidator(
                allowed_hosts=_allowed, read_backs=bf_cfg.get("read_backs") or (),
                coupons=bf_cfg.get("coupons") or {},
                mfa_status_reads=bf_cfg.get("mfa_status_reads") or (),
                settlement_race=bf_cfg.get("settlement_race") is True,
                race_copies=int(bf_cfg.get("race_copies", 2) or 2),
                max_variants=int(bf_cfg.get("max_variants", 2) or 2),
                allow_writes=parse_validators_flags(cfg)["allow_mutating_replay"])
        # Email / account identity drift (WSTG-IDNT-02, CWE-289) on run-owned identities:
        # login lookups with address variants, then registration collisions. Off by
        # default; registrations also need allow_mutating_replay, an explicit
        # mutating_ceiling_by_check.identity_drift >= 2 and the domain in mail_domains.
        idd_cfg = cfg.get("identity_drift", {}) or {}
        if idd_cfg.get("enabled", False) is True:
            from .identity_drift_validator import IdentityDriftValidator, MAX_VARIANTS_DEFAULT
            self.validators["identity_drift"] = IdentityDriftValidator(
                allowed_hosts=_allowed, mail_domains=idd_cfg.get("mail_domains") or (),
                max_variants=int(idd_cfg.get("max_variants", MAX_VARIANTS_DEFAULT)
                                 or MAX_VARIANTS_DEFAULT))
        # race-unique-otc-20261201 (R2): a unique create sent N times at once with one
        # fresh value, behind a sequential-duplicate control, every object deleted and
        # verified gone (write_integrity's restore rules). Off by default; writes.
        ur_cfg = cfg.get("uniqueness_race", {}) or {}
        if ur_cfg.get("enabled", False) is True:
            from harness.config_schema import parse_validators_flags
            from .uniqueness_race_validator import BURST_DEFAULT as _UR_BURST, UniquenessRaceValidator
            self.validators["uniqueness_race"] = UniquenessRaceValidator(
                allowed_hosts=_allowed,
                restore_routes=(cfg.get("write_integrity", {}) or {}).get("restore_routes") or (),
                allow_writes=parse_validators_flags(cfg)["allow_mutating_replay"],
                mail_domains=ur_cfg.get("mail_domains") or (),
                burst_size=int(ur_cfg.get("burst_size", _UR_BURST) or _UR_BURST))
        # race-unique-otc-20261201 (R3): TOTP code reuse and rotated refresh-token reuse on a
        # run-owned identity's declared login. Off by default; logins are POSTs.
        otc_cfg = cfg.get("one_time_credential", {}) or {}
        if otc_cfg.get("enabled", False) is True:
            from .one_time_credential_validator import BURST_DEFAULT as _OTC_BURST, OneTimeCredentialValidator
            self.validators["one_time_credential"] = OneTimeCredentialValidator(
                allowed_hosts=_allowed, burst_size=int(otc_cfg.get("burst_size", _OTC_BURST) or _OTC_BURST),
                totp_step=int(otc_cfg.get("totp_step", 30) or 30),
                totp_margin=float(otc_cfg.get("totp_margin_seconds", 5.0)),
                read_path=str(otc_cfg.get("read_path") or ""))
        # workflow-misuse-20261201 (AV-BUSL-WORKFLOW-01, CWE-841): skip, repeat and
        # switch-principal variants of declared workflows that carry a misuse block. Off by
        # default. It runs from the engagement's legs stage (run_declared_misuse), never on
        # a captured exchange; this entry only names the leg (applies() is always False).
        wm_cfg = cfg.get("workflow_misuse", {}) or {}
        if wm_cfg.get("enabled", False) is True:
            from .workflow_misuse_validator import WorkflowMisuseValidator
            self.validators["workflow_misuse"] = WorkflowMisuseValidator(allowed_hosts=_allowed)

        # optimistic-lock-20261201 (AV-BUSL-LOCK-01, CWE-362): a captured PUT/PATCH that
        # carries a version token (If-Match, or a version field) is re-sent with a stale
        # version behind a positive control, then restored. Off by default; also needs
        # active_enabled, allow_mutating_replay and mutating_ceiling_by_check.optimistic_lock >= 3.
        ol_cfg = cfg.get("optimistic_lock", {}) or {}
        if ol_cfg.get("enabled", False) is True:
            from .optimistic_lock_validator import OptimisticLockValidator
            self.validators["optimistic_lock"] = OptimisticLockValidator(
                allowed_hosts=_allowed,
                token_required_paths=ol_cfg.get("token_required_paths") or ())

        # DOM-based XSS leg -- drives a real browser with the payload in the URL
        # FRAGMENT (never sent to the server), so execution proves a client-side
        # source->sink taint. Same browser seam as browser_xss; active.
        dom_cfg = cfg.get("dom_xss", {})
        if dom_cfg.get("enabled", True):
            self.validators["dom_xss"] = DomXssValidator(
                timeout=float(dom_cfg.get("timeout", 15.0)),
                allowed_hosts=config.get("server", {}).get("allowed_hosts", []),
                wait_ms=int(dom_cfg.get("wait_ms", 1200)),
                max_visits=int(dom_cfg.get("max_visits", 8)),
                cdp_endpoint=dom_cfg.get("cdp_endpoint") or None,
                proof_controls=_proof_controls)

        # Verbose error / stack trace / debug info validator (passive -- no network).
        verbose_cfg = cfg.get("verbose_error", {})
        if verbose_cfg.get("enabled", True):
            self.validators["verbose_error"] = VerboseErrorValidator()

        # WSTG-CONF-14 coverage adapter (passive -- judges captured response headers).
        if cfg.get("security_headers", {}).get("enabled", True):
            self.validators["security_headers"] = SecurityHeadersValidator()

        # WSTG-ERRH-01 coverage adapter (passive -- judges captured error responses).
        if cfg.get("error_handling", {}).get("enabled", True):
            self.validators["error_handling"] = ErrorHandlingValidator()

        # AV-EXPOSURE-01 coverage adapter (passive -- judges captured 2xx bodies).
        if cfg.get("content_exposure", {}).get("enabled", True):
            self.validators["content_exposure"] = ContentExposureValidator()

        # r9 exposure leads (AV-EXPOSURE-02/03/04, AV-FILTER-01, AV-WELLKNOWN-01): GET-only
        # legs that fetch what a listing or metrics capture points at, and the origin's
        # .well-known files. Active: they run only under validators.active_enabled.
        from .exposure_leads import (FilterBypassValidator, ListingExposureValidator,
                                     MetricsExposureValidator, SensitiveFileValidator,
                                     WellKnownValidator)
        le_cfg = cfg.get("listing_exposure", {})
        if le_cfg.get("enabled", True):
            self.validators["listing_exposure"] = ListingExposureValidator(
                allowed_hosts=_allowed, timeout=float(le_cfg.get("timeout", 10.0)))
        fb_cfg = cfg.get("filter_bypass", {})
        if fb_cfg.get("enabled", True):
            self.validators["filter_bypass"] = FilterBypassValidator(
                allowed_hosts=_allowed, timeout=float(fb_cfg.get("timeout", 10.0)))
        me_cfg = cfg.get("metrics_exposure", {})
        if me_cfg.get("enabled", True):
            self.validators["metrics_exposure"] = MetricsExposureValidator(
                allowed_hosts=_allowed, timeout=float(me_cfg.get("timeout", 10.0)))
        sf_cfg = cfg.get("sensitive_file", {})
        if sf_cfg.get("enabled", True):
            self.validators["sensitive_file"] = SensitiveFileValidator(
                allowed_hosts=_allowed, timeout=float(sf_cfg.get("timeout", 10.0)))
        wk_cfg = cfg.get("well_known", {})
        if wk_cfg.get("enabled", True):
            self.validators["well_known"] = WellKnownValidator(
                allowed_hosts=_allowed, timeout=float(wk_cfg.get("timeout", 10.0)))

        # Browser-driven XSS validator (A2) -- active: loads candidate URLs in a
        # real headless browser and confirms only on observed script execution.
        # Enabled here just registers it; it still only RUNS when
        # validators.active_enabled is set (active=True) AND a browser engine is
        # installed (else it skips). Scope comes from server.allowed_hosts.
        bxss_cfg = cfg.get("browser_xss", {})
        if bxss_cfg.get("enabled", True):
            self.validators["browser_xss"] = BrowserXssValidator(
                timeout=float(bxss_cfg.get("timeout", 15.0)),
                allowed_hosts=config.get("server", {}).get("allowed_hosts", []),
                wait_ms=int(bxss_cfg.get("wait_ms", 1200)),
                max_visits=int(bxss_cfg.get("max_visits", 8)),
                cdp_endpoint=bxss_cfg.get("cdp_endpoint") or None,
                proof_controls=_proof_controls,
            )

        # Cross-identity (Autorize-style) access-control validator. DEFAULT OFF
        # (opt-in): it sends live requests and needs tester-supplied identities.
        # Registering it only arms it; it still runs only when active_enabled is
        # set (active=True) AND identities are configured for the host.
        # Config + allowed_hosts are stashed so the tester can arm it at run time
        # (Burp "Cross-Identity" panel -> POST /settings) without a restart or a
        # config-file edit -- in-memory only, gone on restart, matching how the
        # identities it needs are supplied (identity_headers.py).
        self._xid_cfg = cfg.get("cross_identity", {})
        self._xid_auto_arm = self._xid_cfg.get("auto_arm", True) is not False   # O1: W-12
        self._authz_variants = variants_settings(cfg)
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
        validator = CrossIdentityValidator(
            allowed_hosts=self._allowed_hosts,
            timeout=float(self._xid_cfg.get("timeout", 10.0)),
            max_identities=int(self._xid_cfg.get("max_identities", 3)),
            ownership=self.ownership,
            delete_restore_method=str(self._xid_cfg.get("delete_restore_method", "")),
            allow_writes=getattr(self, "_allow_mutating_replay", False),
        )
        # authz-reads check 3: duplicated / retyped query ids on a refused GET.
        validator.authz_variants = getattr(self, "_authz_variants", None)
        # Owner answer 17: the role-header BFLA variant (off by default).
        validator.role_header_variant = self._xid_cfg.get("role_header_variant", False) is True
        return validator

    def set_ownership(self, ledger) -> None:
        """Inject the declared-ownership source (WL-04 / D1 seam). Applies to the
        registered and the auto-armed cross-identity validator alike; the cached
        auto-armed instance is rebuilt so a declaration made after arming counts."""
        self.ownership = ledger
        for name in ("cross_identity", "idor_read", "write_integrity", "query_injection",
                     "authz_reads", "graphql_authz"):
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

    def guardrail_preflight(self, gate_config=None) -> dict:
        """G1: every leg this configuration keeps from running, grouped by setting.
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
            out = {"status": status, "reason_code": code, "reason": reason,
                   "mechanism_id": mechanism if status != "unsupported" else None,
                   "mechanism_version": 1, "finding_class": finding_class if status == "ready" else None}
            if status in ("disabled", "policy_denied"):   # G1: which setting held it back
                out["guardrail"] = _readiness_guardrail(self, out, check, run_context)
            return out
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
        if family == "cross_identity" and _xid_held(self):   # O1: not registered, auto_arm off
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
        if family == "jndi_injection":
            # A readiness reason, never a negative: no I/O (the listener is not bound).
            from .jndi_injection_validator import readiness_reason
            why = readiness_reason(
                oob_enabled=getattr(validator, "oob_callbacks_enabled", True),
                settings=getattr(self.collaborator, "settings", None), target_url=exchange.url,
                modes=getattr(validator, "modes", ("dns",)))
            if why:
                return decision("needs_prerequisite", "missing_callback_listener", why)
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
        if family == "identity_drift":
            from .identity_drift_validator import readiness as identity_drift_readiness
            status, code, reason = identity_drift_readiness(
                exchange, run_context, getattr(validator, "mail_domains", ()))
            return decision(status, code, reason) | (
                {"mechanism_id": "identity_drift.registration_collision"} if status == "ready" else {})
        if family == "uniqueness_race":
            from .uniqueness_race_validator import candidate_shape as unique_shape
            why = unique_shape(exchange)
            if why:
                return decision("unsupported", "unsupported_boundary", why)
            gate = getattr(run_context, "gate", None)
            if gate is None or not gate.config.allow_mutating_replay or \
                    "uniqueness_race" not in (gate.config.mutating_ceiling_by_check or {}):
                return decision("policy_denied", "mutating_policy_denied",
                                "the creates and deletes need allow_mutating_replay and an explicit "
                                "mutating_ceiling_by_check.uniqueness_race")
            mechanism = "uniqueness_race.concurrent_create"
        if family == "one_time_credential":
            from .one_time_credential_validator import kind_for as otc_kind, readiness as otc_readiness
            status, code, reason = otc_readiness(otc_kind(finding_class) or "", exchange, run_context)
            return decision(status, code, reason) | (
                {"mechanism_id": f"one_time_credential.{otc_kind(finding_class)}"} if status == "ready" else {})
        if check.id == "WSTG-ATHN-12":
            from .saml_signature_validator import saml_readiness
            status, code, reason = saml_readiness(exchange, run_context)
            return decision(status, code, reason) | (
                {"mechanism_id": "saml.signature_acceptance"} if status == "ready" else {})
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
        if family == "authz_reads":
            from .authz_reads_validator import candidate_shape as authz_reads_shape
            why = authz_reads_shape(exchange)
            if why:
                return decision("unsupported", "unsupported_boundary", why)
            mechanism = "authz_reads." + {"AV-ATHZ-FILTER-01": "owner_filters",
                                          "AV-ATHZ-EXPAND-01": "expansion"}.get(check.id, "header_identity")
        if family == "query_injection":
            from .query_injection_validator import method_reason, query_targets
            why = method_reason(exchange)
            if why:
                return decision("unsupported", "unsupported_boundary", why)
            if not query_targets(exchange):
                return decision("needs_prerequisite", "missing_parameter",
                                "a captured scalar query parameter (or POST search field) is required")
            if (method not in {"GET", "HEAD"} and run_context is not None
                    and not run_context.gate.config.allow_mutating_replay):
                return decision("policy_denied", "mutating_policy_denied",
                                "a POST search body needs explicit mutating replay permission")
            mechanism = "query_injection.balanced_matrix"
        if family == "graphql_authz":
            from .graphql_authz_validator import candidate_shape as graphql_shape
            why = graphql_shape(exchange, getattr(self.validators.get("graphql_authz"), "settings", {}).get("checks"))
            if why:
                return decision("unsupported", "unsupported_boundary", why)
            if method == "POST" and run_context is not None:
                from .graphql_authz_validator import NAME as _gq
                from harness.safety_gate import ActionRiskTier
                gate = run_context.gate
                tier = gate.classify("POST", body=exchange.request_body, url=exchange.url,
                                     validator_name=_gq)
                if tier != ActionRiskTier.SAFE and not gate.config.allow_mutating_replay:
                    return decision("policy_denied", "mutating_policy_denied",
                                    "a POSTed GraphQL query needs validators.graphql_authz."
                                    "query_as_read or allow_mutating_replay")
            mechanism = "graphql_authz.object_authorization"
        if family == "inband_injection":
            from .injection_targets import param_targets
            from .nosql_validator import path_id_segments
            mechanism = "inband_injection." + InbandInjectionValidator.language_of(check)
            if not param_targets(exchange) and not path_id_segments(exchange):
                return decision("needs_prerequisite", "missing_parameter",
                                "a captured query or body parameter is required")
        if family == "access_bypass":
            if method != "GET" or path in ("", "/"):
                return decision("unsupported", "unsupported_method",
                                "only a denied GET of a path other than / is replayed")
            mechanism = "access_bypass.request_spelling"
        if family == "graphql":
            from .graphql_validator import is_graphql_request
            if not is_graphql_request(exchange):
                return decision("unsupported", "not_graphql", "the capture is not a GraphQL request")
            mechanism = "graphql.introspection"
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
        if family == "prototype_pollution":
            from .prototype_pollution_validator import WRITES_NEEDED, candidate_shape
            why = candidate_shape(exchange)
            if why:
                return decision("unsupported", "unsupported_boundary", why)
            gate = getattr(run_context, "gate", None)
            if gate is None or not gate.config.allow_mutating_replay or \
                    gate.mutating_headroom(None, "prototype_pollution")[2] < WRITES_NEEDED:
                return decision("policy_denied", "mutating_policy_denied",
                                f"the control and a probe and revert per shape need "
                                f"allow_mutating_replay and mutating_ceiling_by_check."
                                f"prototype_pollution >= {WRITES_NEEDED}")
            mechanism = "prototype_pollution.json_spaces"
        if family == "optimistic_lock":
            from .optimistic_lock_validator import WRITES_CORE, version_shape
            shape, why = version_shape(exchange)
            if not shape:
                # No version token on the capture: the check does not apply (not a negative).
                return decision("unsupported", "protocol_inapplicable", why)
            gate = run_context.gate.config if run_context is not None else None
            if gate is None or not gate.allow_mutating_replay or \
                    "optimistic_lock" not in (gate.mutating_ceiling_by_check or {}) or \
                    run_context.gate.mutating_headroom(None, "optimistic_lock")[2] < WRITES_CORE:
                return decision("policy_denied", "mutating_policy_denied",
                                f"the positive control, the stale write and the restore need "
                                f"allow_mutating_replay and an explicit mutating_ceiling_by_check."
                                f"optimistic_lock >= {WRITES_CORE}")
            mechanism = "optimistic_lock.stale_" + shape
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
        if ((family == "auth_sequence"
             or (family in {"nosql", "inband_injection"} and method not in {"GET", "HEAD"}))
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
        # O1: validators.cross_identity.auto_arm false (default true) turns this off.
        if self.active_enabled and not _xid_held(self) and "cross_identity" not in self.validators:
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
        (CORS, CSP, verbose_error). These are run against every captured
        exchange regardless of whether any agent flagged their class --
        closing the passive analysis gap where header-level issues are
        missed because the LLM never labelled them."""
        names = {"cors", "csp", "verbose_error"}
        return [v for n, v in self.validators.items()
                if n in names and (not v.active or self.active_enabled)]
