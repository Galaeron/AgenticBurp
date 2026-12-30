"""Confirmation-leg tiers of vulnerability classes and a finding's evidence triage.

Which classes have a deterministic confirmation leg (CONFIRMABLE_CLASS_MARKERS), which
of those legs are live-verified or still provisional, a class's leg tier, and a
finding's evidence maturity / next action. Pure data and functions with no harness
imports, so the finding model and every report writer can read them; the
confirmation-suppression gate (confirmation_gate) applies them.
"""
from __future__ import annotations


# Vulnerability classes that possess a deterministic confirmation leg in this harness.
# Matched case-insensitively as substrings against finding.vulnerability_class.
CONFIRMABLE_CLASS_MARKERS = frozenset({
    # IDOR / Access Control family (cross_identity_validator)
    "idor",
    "insecure_direct_object",
    "insecure direct object",
    "broken_access_control",
    "broken access control",
    "bola",
    "bfla",
    "privilege escalation",
    "privilege_escalation",
    "missing authorization",
    "missing_authorization",

    # SQL Injection family (sqlmap / sqlmap_validator)
    "sql_injection",
    "sql injection",
    "sqli",

    # XSS family (browser_xss_validator)
    "xss",
    "cross_site_scripting",
    "cross-site scripting",
    "cross site scripting",

    # SSRF family (ssrf_validator)
    "ssrf",
    "server_side_request_forgery",
    "server-side request forgery",
    "server side request forgery",

    # XXE family (xxe_validator)
    "xxe",
    "xml_external_entity",
    "xml external entity",

    # JWT family (jwt_forge_validator)
    "jwt",
    "jwt_forge",
    "algorithm confusion",
    "algorithm_confusion",
    "weak_token",

    # Command Injection family (command_injection_validator)
    "command_injection",
    "command injection",
    "rce",
    "remote code execution",
    "remote_code_execution",
    "shell injection",
    "shell_injection",

    # SSTI family (ssti_validator)
    "ssti",
    "template_injection",
    "template injection",

    # Path Traversal family (path_traversal_validator)
    "path_traversal",
    "path traversal",
    "directory traversal",
    "directory_traversal",
    "lfi",
    "local file inclusion",
    "file inclusion",

    # Open Redirect family (open_redirect_validator)
    "open_redirect",
    "open redirect",
    "unvalidated redirect",
    "unvalidated_redirect",

    # Mass-assignment / privilege escalation (sequence_validator, Phase 3)
    "mass_assignment",
    "mass assignment",

    # Insecure deserialization -- active OOB pickle beacon (deserialization_oob)
    "deserialization",
    "insecure deserialization",
    "insecure_deserialization",
    "pickle",

    # Auth-mechanism family (auth_sequence): session fixation / weak-password /
    # username enumeration multi-request flows.
    "session_fixation",
    "session fixation",
    "weak_password",
    "weak password",
    "username_enumeration",
    "username enumeration",
    "user enumeration",
    # Logout invalidation (WSTG-SESS-06), auth_sequence's logout leg.
    # Provisional: no live-verified fixture case yet, so not in LIVE_VERIFIED_MARKERS.
    "session_timeout",
    "session timeout",
    "logout invalidation",
    "logout_invalidation",
    "session not invalidated",
    # A session JWT with no exp claim (WSTG-SESS-07), auth_sequence's
    # decode-only expiry check. Provisional: fixture-verified only.
    "session_expiry",
    # The password-change leg (a write; gated by the mutating ceiling).
    "session_after_password_change",
    "token survives password change",
    "session survives password change",
    # The live session id in the URL (WSTG-SESS-04).
    "session_id_in_url",
    "session id in url",
    "session id exposed in the url",
    # SAML signature acceptance (saml_signature): session-oracle confirmation.
    "saml_signature_bypass",
    "saml signature bypass",
    # Server-side prototype pollution (a write; gated by the mutating ceiling).
    # Provisional: fixture-verified only.
    "prototype_pollution",
    "prototype pollution",
    "server-side prototype pollution",
    # Email / account identity drift (identity_drift; registrations gated by the
    # mutating ceiling).
    "account_identity_confusion",
    "account identity confusion",
    "email identity drift",
    # Identity read from a request header (authz_reads; GET only).
    "header_identity_trust",
    "header identity trust",
    "session expiry",
    "token never expires",
    "missing exp claim",
    "no exp claim",

    # CSRF family (csrf_validator)
    "csrf",
    "cross-site request forgery",
    "cross site request forgery",
    "xsrf",

    # File upload bypass (file_upload_validator)
    "file_upload",
    "file upload",
    "arbitrary file upload",
    "unrestricted file upload",

    # Verb tamper / method bypass (verb_tamper_validator)
    "verb_tamper",
    "verb tamper",
    "method tampering",
    "http method",
    "misconfig",

    # Denied-read spellings, GraphQL introspection. Provisional: fixture-verified only.
    "access_control_bypass", "access control bypass",
    "graphql",

    # Rate limiting / lockout absence (rate_limit_validator)
    "rate_limit",
    "rate limit",
    "no rate limiting",
    "brute force",
    "brute_force",
    "lockout",
    "account lockout",

    # Predictable reset/session token (reset_token_validator)
    "reset_token",
    "reset token",
    "predictable token",
    "weak token",
    "insecure token",
    "token entropy",

    # DOM-based XSS (dom_xss_validator -- fragment-payload browser execution)
    "dom_xss",
    "dom xss",
    "dom-based xss",
    "dom based xss",
    "client-side xss",

    # TOCTOU privilege-escalation race (toctou_validator)
    "toctou",
    "time-of-check",
    "time of check",
    "check-then-act",
    "privilege escalation race",

    # Write integrity (write_integrity_validator -- create/update, read back, undo)
    "write_integrity", "cross_identity_write", "forged_authorship",
    "business_rule_tamper", "mass_assignment_create", "create_validation",
    "write integrity", "cross identity write", "forged authorship",
    "business rule tamper", "mass assignment create", "create validation",
    # Business flows (business_flow_validator -- replayed flow, read back, restored)
    "payment_tamper", "coupon_misuse", "mfa_disable_stepup",
    "payment tamper", "coupon misuse", "mfa disable stepup",
    # JNDI lookup injection (jndi_injection_validator -- DNS-only OOB lookup, held control)
    "jndi_injection", "jndi injection", "jndi lookup injection", "log4shell",
    # Query-language injection (query_injection_validator -- balanced true/false matrix on
    # record identities, syntax-inert twin as the held control; inband_injection_validator)
    "ldap_injection", "ldap injection", "xpath_injection", "xpath injection",
    "query_language_injection", "query language injection",
    # Workflow circumvention (workflow_misuse_validator -- declared flow, end-state read)
    "workflow_circumvention", "workflow circumvention",
    # code_eval, argument_option, page_directives (value_probe.py -- random-order repeats)
    "code_eval", "code evaluation", "eval injection", "argument_injection", "argument injection",
    "page_directive_injection", "page directive injection", "ssi injection", "esi injection",
    # public_backend_validator: a hosted database or file store read as a visitor
    "public_backend_exposure", "public backend exposure",
    "platform_exposure", "platform exposure",
    "service_exposure", "service exposure", "leaked_key", "leaked key", "insecure_setting", "insecure setting",
    "system_prompt_leak", "system prompt leak", "document_instruction", "document instruction",
    "assistant_tool_call", "assistant tool call", "mcp_exposure", "mcp exposure",
    "type_confusion", "type confusion", "repeated_parameter", "repeated parameter",
    "oauth_redirect_address", "oauth redirect address", "oauth_pkce_bypass", "oauth pkce bypass",
    "oauth_code_replay", "oauth code replay", "oauth_code_binding", "oauth code binding",
    "oauth_account_link", "oauth account link", "oauth_scope_upgrade", "oauth scope upgrade",
    "reset_link_poisoning", "reset link poisoning",
    "reset_token_reuse", "reset token reuse",
    "reset_account_swap", "reset account swap",
    "reset_without_token", "reset without token",
    "reset_token_outlives_change", "reset token outlives change",
    "session_puzzling", "session puzzling", "parallel_sessions", "parallel sessions", "computable_identifier",
    "computable identifier", "lookalike_account", "lookalike account", "captcha_bypass", "captcha bypass",
    "passkey_bypass", "passkey bypass",
    "default_credentials", "default credentials", "default_password", "default password",
    "guessable_password", "guessable password",
    "mail_header_injection", "mail header injection", "mail_command_injection", "mail command injection",
    "imap injection", "formula_injection", "formula injection", "csv injection", "format_string", "format string",
    # validators.upload_depth (P27)
    "two_kind_upload", "two kind upload",
    "photo_location", "photo location",
    "active_upload", "active upload", "file_tool_fetch", "file tool fetch", "remote_file_inclusion", "remote file inclusion",
    "cloud_metadata_read", "cloud metadata read", "internal_service_reach", "internal service reach", "fetch_protocol_reach", "fetch protocol reach", "fetch_filter_bypass", "fetch filter bypass",
    "soap_action_mismatch", "soap action mismatch", "xml_value_injection", "xml value injection", "stream_event_injection", "stream event injection",
    "upload_server_settings", "upload server settings", "archive_path_traversal", "archive path traversal", "zip slip",
    "upload_race", "upload race",
    "h2_downgrade_smuggling", "h2 downgrade smuggling", "ignored_length_smuggling", "ignored length smuggling",
    "request_capture", "request capture",
    "padding_oracle", "padding oracle", "weak_cipher", "weak cipher", "pseudo_header_bypass", "pseudo header bypass",
    "parser_disagreement", "parser disagreement",
    "parameter pollution",
    # One-time credential reuse (one_time_credential_validator -- authenticated read of each
    # minted session, second use refused as the held control)
    "otp_reuse", "otp reuse", "refresh_token_reuse", "refresh token reuse",
    # Uniqueness race (uniqueness_race_validator -- listing read-back, sequential control)
    "uniqueness_race", "uniqueness race",
    # Lost update (optimistic_lock_validator -- stale version write, read-back)
    "lost_update", "lost update", "optimistic_lock_bypass",
    # Flaws inside the browser (browser_messages_validator -- computed marker, held requests)
    "web_messaging", "web messaging", "postmessage",
    "client_request_path", "client-side path traversal", "client side path traversal",
    # Injection only the browser shows (client_injection_validator)
    "client_template_injection", "client-side template injection", "client side template injection",
    "client_prototype_pollution", "client-side prototype pollution", "client side prototype pollution",
    "dom_clobbering", "dom clobbering", "html_injection", "html injection", "css injection",
    # What another website gets (browser_isolation_validator -- held click, digests, visible signs)
    "framed_action", "framed action", "script_inclusion", "script inclusion", "cross site script inclusion",
    "cross_site_leak", "cross site leak",
    # What a page keeps in the browser (browser_storage_validator -- values as digests, own markers)
    "stored_credential", "stored credential", "credential_kept_after_logout", "credential kept after logout",
    "cached_account_page", "cached account page", "script_policy_gap", "script policy gap",
    "service_worker_script", "service worker script",
})

# The subset of confirmable classes whose leg is LIVE-VERIFIED -- proven to
# actually confirm real instances against a live target. Sources:
#   - session-11 max-coverage run vs VulnCorp: cross_identity (IDOR/access
#     control), sqlmap (SQLi), jwt_forge (JWT alg:none), xxe, path_traversal.
#   - Phase 2 (this session), test_leg_live_verification against a real local
#     vulnerable fixture: ssti (Jinja render), open_redirect (blind 302), ssrf
#     (real server-side fetch to the collaborator), command_injection (real shell
#     fetch), and the sequence leg (real mass-assignable write -> re-read).
# THIS SET is what live-verification refreshes. See LEG_VERIFICATION.md for the
# full split.
LIVE_VERIFIED_MARKERS = frozenset({
    "idor", "insecure_direct_object", "insecure direct object",
    "broken_access_control", "broken access control", "bola", "bfla",
    "missing authorization", "missing_authorization",
    "sql_injection", "sql injection", "sqli",
    "xxe", "xml_external_entity", "xml external entity",
    "path_traversal", "path traversal", "directory traversal", "directory_traversal",
    "lfi", "local file inclusion", "file inclusion",
    "jwt", "jwt_forge", "algorithm confusion", "algorithm_confusion", "weak_token",
    # Phase 2 live-verified (test_leg_live_verification, real local fixture):
    "ssti", "template_injection", "template injection",
    "open_redirect", "open redirect", "unvalidated redirect", "unvalidated_redirect",
    "ssrf", "server_side_request_forgery", "server-side request forgery",
    "server side request forgery",
    "command_injection", "command injection", "rce", "remote code execution",
    "remote_code_execution", "shell injection", "shell_injection",
    "mass_assignment", "mass assignment",
    # Session-16: the sequence leg's write->re-read differential IS privilege
    # escalation (inject role=admin/is_admin, re-read shows it persisted) --
    # live-verified against the fixture (test_sequence_confirms_privilege_escalation_class).
    "privilege escalation", "privilege_escalation",
    # Session-13: active deserialization OOB pickle beacon, live-verified against a
    # real pickle.loads sink in test_leg_live_verification.
    "deserialization", "insecure deserialization", "insecure_deserialization", "pickle",
    # Session-13: auth-mechanism legs, live-verified against fixture flows
    # (session-not-rotated / weak-password-accepted / existence-discriminating error).
    "session_fixation", "session fixation", "weak_password", "weak password",
    "username_enumeration", "username enumeration", "user enumeration",

    # NOTE (review 2026-09-09 oracle retirements): csrf and verb_tamper were
    # REMOVED from the live set -- their legs overconfirmed (a token-strip 2xx
    # replay is not CSRF; an alternate-method 2xx is not necessarily an authz
    # bypass) and now emit observations, not confirmations (see ORACLE_RETIREMENTS.md).
    # They remain in CONFIRMABLE_CLASS_MARKERS, so they are treated as PROVISIONAL
    # (capped at medium, not refuted). Re-add here only when a sound oracle is
    # restored and live-verified.

    # File upload bypass (file_upload_validator, session-15) -- kept: a disallowed
    # extension stored AND served with an active HTML/script Content-Type (not as an
    # attachment) is a real filter bypass (oracle tightened per the review).
    "file_upload", "file upload", "arbitrary file upload",
    "unrestricted file upload",

    # XSS family (browser_xss_validator, session-15: live-verified against the
    # vuln_fixture reflected-XSS endpoint with real Playwright + Chromium).
    "xss", "cross_site_scripting", "cross-site scripting", "cross site scripting",
})


# Provisional technique markers: a leg EXISTS but is NOT yet live-verified.
# These are checked BEFORE the live set so a provisional subclass whose name
# merely CONTAINS a live class's name as a substring is not mis-promoted to
# "live". The reproduced defects: leg_tier("dom_xss") returned "live"
# because "xss" is a substring; leg_tier("privilege escalation race") returned
# "live" because "privilege escalation" is a substring. dom_xss / toctou-race /
# rate_limit / reset_token are provisional (see CURRENT_STATE leg tiers) and must
# resolve to "provisional" regardless of those substrings.
PROVISIONAL_MARKERS = frozenset({
    # DOM XSS (⊃ "xss", which is live)
    "dom_xss", "dom xss", "dom-based xss", "dom based xss", "client-side xss", "client side xss",
    # TOCTOU / privilege-escalation RACE (⊃ "privilege escalation", which is live)
    "toctou", "time-of-check", "time of check", "check-then-act", "check then act",
    "privilege escalation race", "privilege_escalation_race",
    # rate limit / lockout
    "rate_limit", "rate limit", "no rate limiting", "brute force", "brute_force",
    "lockout", "account lockout",
    # predictable reset/session token
    "reset_token", "reset token", "predictable token", "insecure token", "token entropy",
    # write integrity: fixture-verified only (mass_assignment_create contains the
    # live "mass_assignment"; it must stay provisional until a live trial)
    "write_integrity", "cross_identity_write", "forged_authorship",
    "business_rule_tamper", "mass_assignment_create", "create_validation",
    "write integrity", "cross identity write", "forged authorship",
    "business rule tamper", "mass assignment create", "create validation",
    # business flows: fixture-verified only
    "payment_tamper", "coupon_misuse", "mfa_disable_stepup",
    "payment tamper", "coupon misuse", "mfa disable stepup",
    # Fixture-verified only (no live target run of the leg yet):
    "jndi_injection", "jndi injection", "jndi lookup injection", "log4shell",
    "session_id_in_url", "session id in url", "session id exposed in the url",
    "account_identity_confusion", "account identity confusion", "email identity drift",
    "ldap_injection", "ldap injection", "xpath_injection", "xpath injection",
    "query_language_injection", "query language injection",
    "header_identity_trust", "header identity trust",
    "workflow_circumvention", "workflow circumvention",
    "public_backend_exposure", "public backend exposure",
    "platform_exposure", "platform exposure",
    "service_exposure", "service exposure", "leaked_key", "leaked key", "insecure_setting", "insecure setting",
    "system_prompt_leak", "system prompt leak", "document_instruction", "document instruction",
    "assistant_tool_call", "assistant tool call", "mcp_exposure", "mcp exposure",
    "code_eval", "code evaluation", "eval injection", "argument_injection", "argument injection",
    "page_directive_injection", "page directive injection", "ssi injection", "esi injection",
    "type_confusion", "type confusion", "repeated_parameter", "repeated parameter",
    "oauth_redirect_address", "oauth redirect address", "oauth_pkce_bypass", "oauth pkce bypass",
    "oauth_code_replay", "oauth code replay", "oauth_code_binding", "oauth code binding",
    "oauth_account_link", "oauth account link", "oauth_scope_upgrade", "oauth scope upgrade",
    "reset_link_poisoning", "reset link poisoning",
    "reset_token_reuse", "reset token reuse",
    "reset_account_swap", "reset account swap",
    "reset_without_token", "reset without token",
    "reset_token_outlives_change", "reset token outlives change",
    "session_puzzling", "session puzzling", "parallel_sessions", "parallel sessions", "computable_identifier",
    "computable identifier", "lookalike_account", "lookalike account", "captcha_bypass", "captcha bypass",
    "passkey_bypass", "passkey bypass",
    "default_credentials", "default credentials", "default_password", "default password",
    "guessable_password", "guessable password",
    "mail_header_injection", "mail header injection", "mail_command_injection", "mail command injection",
    "imap injection", "formula_injection", "formula injection", "csv injection", "format_string", "format string",
    # validators.upload_depth (P27)
    "two_kind_upload", "two kind upload",
    "photo_location", "photo location",
    "active_upload", "active upload", "file_tool_fetch", "file tool fetch", "remote_file_inclusion", "remote file inclusion",
    "cloud_metadata_read", "cloud metadata read", "internal_service_reach", "internal service reach", "fetch_protocol_reach", "fetch protocol reach", "fetch_filter_bypass", "fetch filter bypass",
    "soap_action_mismatch", "soap action mismatch", "xml_value_injection", "xml value injection", "stream_event_injection", "stream event injection",
    "upload_server_settings", "upload server settings", "archive_path_traversal", "archive path traversal", "zip slip",
    "upload_race", "upload race",
    "h2_downgrade_smuggling", "h2 downgrade smuggling", "ignored_length_smuggling", "ignored length smuggling",
    "request_capture", "request capture",
    "padding_oracle", "padding oracle", "weak_cipher", "weak cipher", "pseudo_header_bypass", "pseudo header bypass",
    "parser_disagreement", "parser disagreement",
    "parameter pollution",
    "otp_reuse", "otp reuse", "refresh_token_reuse", "refresh token reuse",
    "uniqueness_race", "uniqueness race",
    "lost_update", "lost update", "optimistic_lock_bypass",
    "web_messaging", "web messaging", "postmessage",
    "client_request_path", "client-side path traversal", "client side path traversal",
    # Injection only the browser shows (client_injection_validator)
    "client_template_injection", "client-side template injection", "client side template injection",
    "client_prototype_pollution", "client-side prototype pollution", "client side prototype pollution",
    "dom_clobbering", "dom clobbering", "html_injection", "html injection", "css injection",
    # What another website gets (browser_isolation_validator -- held click, digests, visible signs)
    "framed_action", "framed action", "script_inclusion", "script inclusion", "cross site script inclusion",
    "cross_site_leak", "cross site leak",
    # What a page keeps in the browser (browser_storage_validator -- values as digests, own markers)
    "stored_credential", "stored credential", "credential_kept_after_logout", "credential kept after logout",
    "cached_account_page", "cached account page", "script_policy_gap", "script policy gap",
    "service_worker_script", "service worker script",
})

# A leg that is fixture-verified only although its finding class is live-verified
# through another leg. Its confirmations read as provisional (finding_triage's
# `confirmation_tier`) and its held controls do not refute a finding of the live
# class. A `live_verified_markers` override naming the leg promotes it, as for a class.
PROVISIONAL_LEGS = frozenset({
    # graphql_authz_validator: class idor (live through cross_identity), no live run
    "graphql_authz",
    # browser_messages_validator: also proves open_redirect and dom_xss (live through others)
    "browser_messages",
    # client_injection_validator: its classes have no live run either
    "client_injection",
    # browser_isolation_validator: no live run
    "browser_isolation",
    # browser_storage_validator: no live run
    "browser_storage",
})


def is_confirmable_class(vuln_class: str | None) -> bool:
    """Check if the given vulnerability class has a deterministic confirmation leg."""
    if not vuln_class:
        return False
    lowered = vuln_class.lower()
    return any(marker in lowered for marker in CONFIRMABLE_CLASS_MARKERS)


# Legs that decide from what a response shows (a header, an exposed file, a banner, a
# recognised format) and exploit nothing, whether they read the capture or asked again.
# test_proof_basis checks every passive validator is listed.
OBSERVING_LEGS = frozenset({
    "content_exposure_validator", "cors_validator", "crypto_validator", "csp_validator",
    "deserialization_validator", "error_handling_validator", "listing_exposure_validator",
    "metrics_exposure_validator", "recon_validator", "security_headers_validator",
    "sensitive_file_validator", "subdomain_takeover_validator", "verbose_error_validator",
    "well_known_validator"})
PROOF_REPLAY, PROOF_OBSERVATION, PROOF_TOOL, PROOF_NONE = "live_replay", "observation", "tool_reported", "none"


def _confirming_leg(get) -> str:
    return str(get("validator", "") or get("confirmed_by_leg", "") or "").strip().lower()


def proof_kind(finding) -> str:
    """What stands behind a confirmed finding row: an attack the harness sent
    (PROOF_REPLAY), something it read in a response (PROOF_OBSERVATION), an external
    tool's report (PROOF_TOOL), or no linked live exchange (PROOF_NONE). Read from the
    linked proof (`validator`, `evidence_source`, `proof_live`), never from the class."""
    get = finding.get if isinstance(finding, dict) else lambda key, default=None: getattr(finding, key, default)
    if (get("evidence_source", "") or "") == "tool_reported":
        return PROOF_TOOL
    if _confirming_leg(get) in OBSERVING_LEGS:
        return PROOF_OBSERVATION
    return PROOF_REPLAY if get("proof_live", False) is True else PROOF_NONE


def finding_triage(finding) -> dict[str, str]:
    """Evidence maturity and next action, independent of impact/probability.

    Input must be harness-owned state (model authority fields are stripped at
    ingestion). Absence of a confirming leg is never evidence of a negative.
    Existing severity/confidence policy is unchanged; confidence is not calibrated.
    """
    get = finding.get if isinstance(finding, dict) else lambda key, default=None: getattr(finding, key, default)
    verdict = (get("review_verdict", "") or "").lower()
    tier = ""
    if get("confirmed", False):
        # The leg that confirmed it decides; the class only when no leg is recorded.
        leg = _confirming_leg(get)
        observed = leg in OBSERVING_LEGS if leg else leg_tier(get("vulnerability_class")) == "none"
        maturity = "confirmed_observation" if observed else "confirmed"
        priority = "review_confirmed"
        # The tier of the leg that confirmed it (PROVISIONAL_LEGS).
        tier = leg_tier(get("vulnerability_class"),
                        leg=get("confirmed_by_leg", "") or get("validator", ""))
    elif verdict == "unconfirmed_hypothesis":
        maturity, priority = "controlled_negative", "review_negative"
    elif verdict in {"rejected", "downgraded"}:
        maturity, priority = "review_rejected", "review_negative"
    elif verdict == "environment_observation":
        maturity, priority = "environment_observation", "hardening"
    else:
        maturity = "unverified_no_leg" if leg_tier(get("vulnerability_class")) == "none" else "unverified"
        priority = "manual_verification"
    return {"evidence_maturity": maturity, "triage_priority": priority,
            "impact_severity": get("original_severity") or get("severity", "info") or "info",
            "confirmation_tier": tier}


def leg_is_provisional(leg: str | None, live_verified_markers: frozenset | None = None) -> bool:
    name = (leg or "").strip().lower()
    return name in PROVISIONAL_LEGS and not (live_verified_markers is not None
                                             and name in live_verified_markers)


def leg_tier(vuln_class: str | None, live_verified_markers: frozenset | None = None,
             leg: str | None = None) -> str:
    """_class_tier of a class, lowered to "provisional" when `leg` (the confirming or
    refuting validator) is in PROVISIONAL_LEGS."""
    tier = _class_tier(vuln_class, live_verified_markers)
    return "provisional" if tier == "live" and leg_is_provisional(leg, live_verified_markers) \
        else tier


def _class_tier(vuln_class: str | None, live_verified_markers: frozenset | None = None) -> str:
    """Verification tier of the confirmation leg for a class:
    "live" (a live-verified leg exists), "provisional" (a leg exists but is only
    smoke/hermetic-verified), or "none" (no leg). `live_verified_markers` overrides
    the default LIVE_VERIFIED_MARKERS seed -- the seam Phase 2 uses to promote a
    leg once it is live-verified.

    A provisional subclass is NOT promoted to "live" merely because a live
    class's NAME is a substring of it (dom_xss ⊃ "xss"; "privilege escalation
    race" ⊃ "privilege escalation"). It is promoted only when an explicit override
    lists one of ITS OWN provisional markers -- the deliberate Phase-2 promotion
    path, not an accidental substring."""
    if not is_confirmable_class(vuln_class):
        return "none"
    lowered = (vuln_class or "").lower()
    live = LIVE_VERIFIED_MARKERS if live_verified_markers is None else live_verified_markers
    prov_hit = {m for m in PROVISIONAL_MARKERS if m in lowered}
    if prov_hit:
        # Only a deliberate override that names one of this technique's OWN
        # provisional markers promotes it to live; the built-in default never does.
        if live_verified_markers is not None and (prov_hit & set(live)):
            return "live"
        return "provisional"
    return "live" if any(marker in lowered for marker in live) else "provisional"
