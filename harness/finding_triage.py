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
})


def is_confirmable_class(vuln_class: str | None) -> bool:
    """Check if the given vulnerability class has a deterministic confirmation leg."""
    if not vuln_class:
        return False
    lowered = vuln_class.lower()
    return any(marker in lowered for marker in CONFIRMABLE_CLASS_MARKERS)


def finding_triage(finding) -> dict[str, str]:
    """Evidence maturity and next action, independent of impact/probability.

    Input must be harness-owned state (model authority fields are stripped at
    ingestion). Absence of a confirming leg is never evidence of a negative.
    Existing severity/confidence policy is unchanged; confidence is not calibrated.
    """
    get = finding.get if isinstance(finding, dict) else lambda key, default=None: getattr(finding, key, default)
    verdict = (get("review_verdict", "") or "").lower()
    if get("confirmed", False):
        maturity = "confirmed_observation" if leg_tier(get("vulnerability_class")) == "none" else "confirmed"
        priority = "review_confirmed"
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
            "impact_severity": get("original_severity") or get("severity", "info") or "info"}


def leg_tier(vuln_class: str | None, live_verified_markers: frozenset | None = None) -> str:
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
