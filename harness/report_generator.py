"""
Report Generator

Turns confirmed and unconfirmed findings for a host into a submission
-ready Markdown report: title, status/evidence tier, severity, affected
endpoint, evidence, reproduction steps, generic remediation guidance,
and a clearly-separated "Potential Attack Chains" section for anything
chaining.py produced.

This replaces generate_juice_shop_report.py, which was a one-off
hardcoded writeup for a single past run rather than something that
works off the live data model. This module is the reusable version:
point it at any host that has findings in store.py and get a report,
not just Juice Shop.

Design principles, matching the harness's own "know vs. guessed" ethos
throughout the rest of this project:
- CONFIRMED findings (validator-confirmed, Finding.confirmed=True) are
  visually and textually distinguished from UNCONFIRMED ones. A report
  reader should never have to guess which is which.
- basis ("derived"/"recalled"/"assumed") is always shown -- an
  "assumed" finding gets flagged as needing manual verification before
  submission, not silently presented with the same confidence as a
  "derived" one.
- Remediation guidance is GENERIC, category-keyed best practice, never
  a claim about this specific target's actual code. It's explicitly
  labeled as a starting point for the analyst, not authoritative
  advice about the target.
- Chain hypotheses (from chaining.py) are never mixed into the same
  list as individually-confirmed findings -- they're a distinct
  section with their own disclaimer, matching chaining.py's own
  confidence cap and "needs a human look" framing.
"""

from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime, timezone

from harness import risk_allocator, security
from harness.effort import CallKind, EffortLedger
from harness.engagement import normalize_path
from harness.categories import canonicalize
from harness import evidence as evidence_mod
from harness import oracle_framework

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

_SEVERITY_BADGE = {
    "critical": "🔴 CRITICAL", "high": "🟠 HIGH", "medium": "🟡 MEDIUM",
    "low": "🔵 LOW", "info": "⚪ INFO",
}

# Generic, uncontroversial, category-keyed remediation starting points.
# Deliberately generic -- these are NOT claims about how this specific
# target's code is structured, just the standard first-line mitigation
# for the category. An analyst should always adapt these to what the
# actual root cause turns out to be.
_REMEDIATION_HINTS: dict[str, str] = {
    "sqli": "Use parameterized queries / prepared statements everywhere user input reaches SQL; never build queries via string concatenation.",
    "xss": "Apply context-aware output encoding at the point of rendering, and adopt a restrictive Content-Security-Policy without 'unsafe-inline'/'unsafe-eval' as defense in depth.",
    "idor": "Enforce object-level authorization checks server-side on every request that accepts a resource identifier -- never rely on an identifier being 'hard to guess' as an access control.",
    "ssrf": "Validate and allowlist destination hosts server-side after DNS resolution (not just the input string), and block requests to internal/link-local address ranges.",
    "auth": "Review session token generation (entropy, rotation on login), cookie attributes (Secure/HttpOnly/SameSite), and CSRF protection on state-changing endpoints.",
    "business_logic": "Add server-side validation of business rules (limits, sequencing, ownership) that doesn't rely on client-side enforcement or UI flow alone.",
    "business_logic_enhanced": "Same as business_logic: enforce workflow/state rules server-side, independent of the order the client happens to call endpoints in.",
    "misconfig": "Review server/framework configuration against current vendor hardening guidance; remove default credentials, debug endpoints, and verbose error output in production.",
    "rate_limit": "Add server-side rate limiting keyed on account/IP/API-key for sensitive or resource-intensive endpoints.",
    "jwt": "Enforce a single expected signing algorithm server-side (reject 'alg: none' and algorithm-confusion attempts), and validate signatures on every request.",
    "xxe": "Disable external entity resolution and DTD processing in the XML parser configuration.",
    "csrf": "Require a per-session, unpredictable CSRF token on all state-changing requests, validated server-side.",
    "file_upload": "Validate file type by content (not extension/Content-Type alone), store uploads outside the web root, and serve them without execute permissions.",
    "nosql": "Validate and sanitize input types before passing to NoSQL query operators; reject operator-shaped input ($ne, $gt, etc.) from untrusted fields.",
    "ldap_injection": "Escape filter metacharacters in user input (RFC 4515: * ( ) \\ NUL) with the LDAP library's own escaping function before building a search filter, and allowlist the expected characters.",
    "xpath_injection": "Bind user input as XPath variables (or use a precompiled query) instead of concatenating it into the expression, and allowlist the expected characters.",
    "command_injection": "Avoid shell invocation with user-controlled input entirely; use parameterized subprocess APIs and strict allowlisting if shell use is unavoidable.",
    "ssti": "Avoid passing user input directly into template rendering; use a logic-less template engine or sandbox template execution.",
    "open_redirect": "Validate redirect targets against an allowlist of known-safe destinations rather than accepting arbitrary URLs.",
    "path_traversal": "Resolve user-supplied paths against a fixed base directory and reject any that escape it (canonicalize, then verify the prefix); never pass raw filenames to filesystem APIs.",
    "info_disclosure": "Remove verbose error messages, stack traces, and internal identifiers from responses served to end users.",
    "cors": "Set Access-Control-Allow-Origin to a specific, validated origin allowlist -- never reflect Origin unconditionally, especially alongside Access-Control-Allow-Credentials.",
    "recon": "Remove or restrict access to discovery-relevant files/endpoints (.git, .env, API docs) not intended for public access.",
    "http_request_smuggling": "Ensure front-end and back-end servers agree on request framing (Content-Length vs. Transfer-Encoding); prefer HTTP/2 end-to-end where possible.",
    "web_cache_poisoning": "Include all inputs that affect the response (headers, params) in the cache key, or strip/normalize unkeyed inputs before the origin processes them.",
    "oauth": "Enforce exact-match redirect_uri validation, require state on every authorization request, and require PKCE for public clients.",
    "subdomain_takeover": "Remove the dangling DNS record, or claim the resource on the third-party provider before an attacker does.",
    "crypto": "Enforce HTTPS with HSTS, set Secure/HttpOnly/SameSite on session cookies, and disable deprecated TLS versions/ciphers.",
    "csp": "Add a restrictive Content-Security-Policy (no unsafe-inline/unsafe-eval) and frame-ancestors/X-Frame-Options to prevent framing.",
    "header_injection": "Strip or encode CR/LF characters from any user input before it reaches a response header or outbound email header.",
    "api_security": "Apply an explicit allowlist of bindable fields on create/update endpoints, and cap page-size/limit parameters server-side.",
    "websocket": "Validate the Origin header on the WebSocket handshake server-side, and apply the same per-resource authorization checks to WebSocket messages as to equivalent REST endpoints.",
    "race_condition": "Wrap the check-then-act sequence in a database transaction or distributed lock so concurrent requests can't both pass the check before either commits.",
    "deserialization": "Avoid deserializing untrusted data with a format that carries type information (Java serialization, pickle, etc.); use a data-only format (JSON) instead, or a strict allowlist deserializer.",
    "session_fixation": "Issue a new session identifier immediately after successful authentication; never continue using a pre-login session ID.",
    "session_timeout": "Invalidate the session server-side on logout (not just client-side cookie clearing), and enforce an absolute/idle session timeout.",
    "jndi_injection": "Upgrade Log4j to 2.17.1 or later (or remove the JndiLookup class) and never evaluate lookups in logged or user-supplied text; disable JNDI lookups in any expression or logging library that offers them.",
    "session_after_password_change": "Revoke every session and token of an account when its password changes (keep a per-account token generation or issued-at floor and reject tokens issued before the change).",
    "saml_signature_bypass": "Verify the XML signature of every SAML Response or Assertion against the IdP's configured certificate before reading it, reject unsigned messages, and read the subject only from the element the verified signature covers.",
    "header_identity_trust": "Never take the caller's identity, tenant or role from a client-settable request header: derive it from the verified session or token, and have the gateway strip X-User-Id, X-Forwarded-User, X-Remote-User and similar headers from every inbound request before setting its own.",
    "account_identity_confusion": "Canonicalise an email address once, at one place (case, Unicode compatibility form, IDNA, trailing dot), store the canonical form under a unique constraint, and look up accounts for login, reset and session binding by that same canonical form; refuse a registration whose canonical form already exists instead of updating that account.",
    "ldap_injection": "Never build LDAP filters by string concatenation: escape every user value with RFC 4515 filter escaping (\\2a, \\28, \\29, \\5c, \\00) or use the directory library's filter builder, and enforce authorization outside the filter.",
    "xpath_injection": "Never concatenate user input into XPath expressions: use parameterised XPath (variable resolvers / precompiled expressions with bound variables) or select in code, and validate the value against an allowlist.",
    "query_language_injection": "Never splice user values into query-language expressions (JSONPath, JMESPath, OData $filter, Lucene, Cypher): use bound parameters or a query-builder API, map user options to server-owned predicates, escape values for the grammar when no binding exists, and enforce authorization outside the search expression.",
    "otp_reuse": "Mark a one-time code used in the same transaction that accepts it (store the last accepted TOTP step per account and refuse any code from that step or an earlier one), so a code completes the second factor once, also under concurrent submissions.",
    "refresh_token_reuse": "Rotate refresh tokens atomically (a compare-and-swap on the stored token) and treat a rotated token presented again as theft: refuse it and revoke the whole token family, as the OAuth 2.0 Security BCP describes.",
    "workflow_circumvention": "Enforce every workflow transition server-side from the object's stored state: check that each prerequisite step (payment, approval, verification) is complete, that a once-only step has not already run (an idempotency key or a state check inside the same transaction), and that the caller owns the object, before the transition is applied.",
    "lost_update": "Enforce the version on every update: require If-Match (answer 428 when it is missing) or the version field, compare it with the stored version inside the same transaction as the write (UPDATE ... WHERE id = ? AND version = ?), answer 412 or 409 when it does not match, and bump the version on every successful write.",
    "prototype_pollution": "Never merge client JSON into objects with a recursive merge that follows __proto__, constructor or prototype keys: drop those keys, merge into Object.create(null) or a Map, validate against a schema, and consider Object.freeze(Object.prototype) at startup.",
    "session_id_in_url": "Carry the session id only in a cookie (HttpOnly, Secure, SameSite); turn off URL rewriting (e.g. ;jsessionid= or ?PHPSESSID=) and refuse a session id presented in the URL.",
    "session_expiry": "Give every session token an expiry: set an exp claim on issued JWTs (with a short lifetime and a refresh flow), and reject tokens without one server-side.",
    "reset_token": "Generate password-reset/session tokens from a cryptographically secure RNG with at least 128 bits of entropy; never derive them from a timestamp, user id, email, or a sequential counter, and expire them after a short single use.",
    "dom_xss": "Never pass client-side sources (location.hash/.search, document.referrer, postMessage data) into a dangerous sink (innerHTML, document.write, eval, jQuery .html()); use textContent or a sanitizer (e.g. DOMPurify) and treat all URL/DOM input as untrusted in client JS.",
    "toctou": "Make the authorization check and the state change atomic: perform the privilege/ownership check inside the same transaction (or under a row/advisory lock) that commits the write, so two interleaved requests cannot both pass the check before either commits.",
    "graphql": "Disable introspection in production, and enforce field-level authorization independent of the overall query being otherwise valid.",
    "insecure_transport": "Serve the application only over HTTPS: redirect plain HTTP, send Strict-Transport-Security, and never accept credentials or tokens over cleartext.",
    "missing_headers": "Set the standard security response headers host-wide (Content-Security-Policy, X-Content-Type-Options, frame-ancestors/X-Frame-Options, Referrer-Policy, HSTS on HTTPS).",
    "bfla": "Enforce function-level authorization server-side on every privileged route and method (deny by default, check the caller's role), independent of what the UI exposes.",
    "supply_chain": "Pin dependency versions, monitor for disclosed advisories against them, and remove exposed manifests/lockfiles from public access.",
}

_DEFAULT_REMEDIATION = ("Review the specific mechanism described in the evidence above and apply the "
                         "standard mitigation for this vulnerability class; no category-specific "
                         "guidance is available for this one yet.")


@dataclass
class ReportFinding:
    """Normalized view of a stored finding, ready for rendering."""
    url: str
    vulnerability_class: str
    severity: str
    confidence: float
    summary: str
    evidence: str
    suggested_test: str
    owasp_category: str | None
    basis: str
    confirmed: bool
    agent: str
    is_chain: bool = False
    fingerprint: str = ""
    duplicate_count: int = 1   # how many raw findings collapsed into this survivor
    # T06: the concrete case coordinates + stable issue identity.
    method: str = ""
    parameter_location: str = ""
    parameter_name: str = ""
    issue_id: str = ""
    # W-7: explicit CONFIRMED/SUSPECTED/LEAD state (from confirmation_gate).
    lifecycle_state: str = "SUSPECTED"
    # EFF-5: why a LEAD is LEAD (confirmation_gate.LEAD_REASONS); "" otherwise.
    lead_reason: str = ""
    # Oracle-verification axis (precision items #1/#2): "verified" only when the
    # oracle reproduced the finding N-of-N with a clean negative control; else
    # "candidate". Orthogonal to lifecycle_state -- a CONFIRMED finding (a leg
    # fired once) can still be a candidate until an oracle reproduces it.
    verification_state: str = "candidate"
    # Step 4 (2026-09-17 coverage-recovery plan): True for a class with NO
    # deterministic exploit-confirmation leg at all (leg_tier == "none" --
    # cors, csp, verbose_error, info_disclosure, ...). These validators are
    # passive header/content checks, not live exploitation, so a "confirmed"
    # CORS misconfiguration and a "confirmed" SQL injection are not the same
    # kind of claim; bundling them under one "confirmed" count inflated the
    # headline number without the reader being able to tell which is which.
    is_observation: bool = False
    # P0-1: the EvidenceLedger's finding_ref -- lets the report point the
    # reader at the full request/response/why-concluded reconstruction for
    # this exact finding instead of only the summarized evidence above.
    finding_id: str = ""
    evidence_maturity: str = "unverified"
    confirmation_tier: str = ""   # finding_triage: "provisional" for a fixture-only leg
    triage_priority: str = "manual_verification"
    impact_severity: str = "info"
    captured_principal_id: str = ""
    # AR-08b: the issue-key inputs of a route-independent mechanism (issues.py), so
    # the Markdown collapse groups exactly as the issue export, and the locations a
    # collapsed survivor stands for.
    validator: str = ""
    policy_fingerprint: str = ""
    principal_id: str = ""
    workflow_state_id: str = ""
    locations: list[str] = field(default_factory=list)
    # Finding dedup (2026-11-03): whether the store recorded this row's input, every
    # collapsed member's id, and -- for an authorization class collapsed across
    # principals -- each captured principal it was seen under.
    input_recorded: bool = True
    member_ids: list[str] = field(default_factory=list)
    principals: list[str] = field(default_factory=list)
    # True when the row's linked proof is an external tool's detection the harness
    # did not reproduce (store row `evidence_source`). Such a row is reported in its
    # own section and count, never as a confirmed finding.
    tool_reported: bool = False
    # Header-policy grouping (issues.header_policy): what the linked proof observed,
    # and the collapsed locations a confirmed member stands on.
    proof_observed_result: str = ""
    confirmed_locations: list[str] = field(default_factory=list)


def _from_store_dict(d: dict) -> ReportFinding:
    from harness import issues
    from harness.confirmation_gate import leg_tier
    vc = d.get("vulnerability_class", "")
    from harness.confirmation_gate import (
        STATE_LEAD, finding_lead_reason, finding_lifecycle_state, finding_triage)
    state = d.get("lifecycle_state") or finding_lifecycle_state(d)
    return ReportFinding(
        url=d.get("url", ""),
        vulnerability_class=vc,
        severity=d.get("severity", "info"),
        confidence=float(d.get("confidence", 0.0)),
        summary=d.get("summary", ""),
        evidence=d.get("evidence", "") or "",
        suggested_test=d.get("suggested_test", "") or "",
        owasp_category=d.get("owasp_category"),
        basis=d.get("basis", "derived") or "derived",
        confirmed=bool(d.get("confirmed", False)),
        agent=d.get("agent", ""),
        is_chain=vc.startswith("potential-attack-chain:"),
        fingerprint=d.get("fingerprint", ""),
        method=(d.get("method") or "").upper(),
        parameter_location=d.get("parameter_location", "") or "",
        parameter_name=d.get("parameter_name", "") or "",
        issue_id=("" if vc.startswith("potential-attack-chain:")
                  else issues.issue_id_for(issues.issue_key(d))),
        lifecycle_state=state,
        lead_reason=((d.get("lead_reason") or finding_lead_reason(d))
                     if state == STATE_LEAD else ""),
        is_observation=(leg_tier(vc) == "none"),
        verification_state=oracle_framework.derive_verification_state(d),
        finding_id=d.get("finding_id", "") or "",
        captured_principal_id=d.get("captured_principal_id", "") or "",
        validator=d.get("validator", "") or "",
        policy_fingerprint=issues._policy_of(d),
        principal_id=d.get("principal_id", "") or "",
        workflow_state_id=d.get("workflow_state_id", "") or "",
        input_recorded=d.get("input_recorded", True) is not False,
        tool_reported=bool(d.get("confirmed")) and evidence_mod.is_tool_reported(d),
        proof_observed_result=d.get("proof_observed_result", "") or "",
        **finding_triage(d),
    )


def _model_score(confidence: float) -> str:
    """EFF-4: numeric confidence as text. It is an uncalibrated model score (the
    larger of the model's value and a fixed per-validator constant), so it is never
    worded as a probability or a likelihood; the evidence tier is the signal."""
    return f"{float(confidence):.2f} (uncalibrated, not a probability)"


def _basis_note(basis: str) -> str:
    return {
        "derived": "Derived directly from what's visible in the captured traffic.",
        "recalled": "Based on the model's training-time knowledge, not independently verified against this target -- confirm manually before relying on this.",
        "assumed": "Rests on an assumption the model made, not something directly observed -- confirm the assumption holds before relying on this.",
    }.get(basis, "")


def _remediation_for(vulnerability_class: str) -> str:
    return _REMEDIATION_HINTS.get(vulnerability_class, _DEFAULT_REMEDIATION)


# Weakness #5: a finding's suggested_test sometimes carries REMEDIATION advice
# ("rotate the signing key"), which must not be rendered as "Steps to reproduce".
_REMEDIATION_LEADS = (
    "rotate", "remediate", "fix ", "patch", "upgrade", "update ", "disable", "enable",
    "use ", "implement", "configure", "restrict", "sanitize", "sanitise", "escape",
    "validate ", "add a ", "add an ", "do not", "avoid ", "never ", "always ", "ensure ",
)


def _looks_like_remediation(text: str) -> bool:
    t = (text or "").strip().lower()
    return any(t.startswith(w) for w in _REMEDIATION_LEADS)


def _rank_unconfirmed_by_value_density(
    unconfirmed: list["ReportFinding"], effort_ledger: EffortLedger,
) -> list["ReportFinding"]:
    """
    Orders unconfirmed findings by risk_allocator's value_density
    (expected_risk / cost) instead of the plain severity/confidence sort
    `individual.sort(...)` already applied -- this is specifically about
    "what should the analyst spend their next round of validation effort
    on," which is a cost-vs-risk question that plain severity/confidence
    doesn't capture (a critical-but-cheap-to-confirm finding and a
    critical-but-expensive-to-confirm one aren't equally good uses of the
    next validation round).

    This was previously fully unwired -- risk_allocator.rank() and
    allocate_retry_budget() had no caller anywhere in the live codebase,
    not even a partial one (confirmed by grep before writing this). This
    is the first live caller.

    Cost honesty, stated precisely (this project's own "known vs.
    guessed" standard applies here same as anywhere else): `cost` here
    is `EffortLedger.average_tokens(CallKind.VALIDATION_RETRY)` -- a
    REAL, measured average token cost (once at least one real validation
    retry has happened this session; a labeled prior before that, same
    as everywhere else in effort.py), but it is a PER-CATEGORY-OF-CALL
    average, not a cost individually attributed to this specific
    finding. This codebase does not currently persist which finding a
    given retry's tokens were spent confirming (noted as a known gap in
    HANDOVER.md), so a genuinely per-finding cost isn't available data --
    using the average validation-retry cost as a shared proxy for "how
    expensive is confirming something like this, generally" is the most
    honest approximation available today, not a claim of per-finding
    precision. Confirmed findings are deliberately NOT re-ranked this
    way -- they're already resolved, so a forward-looking "what to spend
    effort on next" question doesn't apply to them; they keep the plain
    severity/confidence ordering.
    """
    scores = [
        risk_allocator.RiskScore(
            category=f.vulnerability_class,
            url=f.url,
            probability=f.confidence,
            severity=f.severity,
            source="agent_confidence",
            cost=effort_ledger.average_tokens(CallKind.VALIDATION_RETRY),
        )
        for f in unconfirmed
    ]
    # RiskScore doesn't carry a back-reference to the ReportFinding it
    # came from, and (category, url) isn't guaranteed unique across
    # findings -- rebuild the order by index instead of re-matching on
    # content, which would silently misorder same-category/same-url
    # findings (e.g. two different confidence findings at the same URL).
    order = list(range(len(unconfirmed)))
    order.sort(key=lambda i: -scores[i].value_density)
    return [unconfirmed[i] for i in order]


def _dedup_key(f: "ReportFinding") -> tuple:
    """The identity a duplicate shares (T06, conservative): endpoint FAMILY (object
    ids collapsed to {id}, so /tickets/1 and /tickets/2 are one family), method,
    canonical class, affected input, and authorization boundary. This is what makes
    the same IDOR proven on ticket 1..8 collapse to one issue about /tickets/{id},
    while keeping two SQLi inputs on one endpoint -- and a read vs a write -- as
    distinct issues. It is exactly `issues.issue_key`, so the report's collapse and
    the issue export agree by construction."""
    from harness import issues
    return issues.issue_key(_issue_view(f))


def _issue_view(f: "ReportFinding") -> dict:
    """The fields issues.issue_key and issues.header_policy read, from a report row."""
    return {
        "url": f.url, "method": f.method, "vulnerability_class": f.vulnerability_class,
        "parameter_location": f.parameter_location, "parameter_name": f.parameter_name,
        "validator": f.validator, "policy_fingerprint": f.policy_fingerprint,
        "principal_id": f.principal_id, "workflow_state_id": f.workflow_state_id,
        "fingerprint": f.fingerprint, "input_recorded": f.input_recorded,
        "agent": f.agent, "evidence": f.evidence, "proof_observed_result": f.proof_observed_result}


# Finding dedup (2026-11-03): an authorization flaw on one object route is one issue
# whichever captured user saw it; the principals are listed as affected instances.
_PRINCIPAL_INDEPENDENT_CLASSES = frozenset({"idor", "bfla"})


def _rank_tuple(f: "ReportFinding") -> tuple:
    # Higher is better: confirmed first, then oracle-verified, then not a demoted LEAD
    # (so a collapse never shows a weaker verdict than a member has), then more-severe,
    # then higher confidence.
    from harness.confirmation_gate import STATE_LEAD
    return (1 if f.confirmed else 0, 0 if f.tool_reported else 1,
            1 if f.verification_state == "verified" else 0,
            0 if f.lifecycle_state == STATE_LEAD else 1,
            -_SEVERITY_ORDER.get(f.severity, 99), f.confidence)


def _collapse_duplicates(findings: list["ReportFinding"]) -> tuple[list["ReportFinding"], int]:
    """Collapse findings that share an (endpoint-family, class) into a single best
    representative -- confirmed beats unconfirmed, then more-severe, then
    higher-confidence -- so a proven bug floats up and its duplicates don't bury
    the shortlist. The survivor carries `duplicate_count` (how many collapsed into
    it). Returns (survivors, number_removed). Order-stable on first appearance;
    the caller re-sorts anyway."""
    from harness import issues
    groups: dict[tuple[str, str], "ReportFinding"] = {}
    order: list[tuple[str, str]] = []
    for f in findings:
        view = _issue_view(f)
        key = issues.issue_key(view)
        # A header policy is the response headers' fact, keyed on its recorded value: one
        # issue whichever captured user fetched it, as in the issue export.
        shared = key[3] in _PRINCIPAL_INDEPENDENT_CLASSES or issues.header_policy(view) is not None
        k = (key, "" if shared else f.captured_principal_id)
        member_id = f.finding_id or f.fingerprint
        proven_here = [f.url] if f.url and f.confirmed and not f.tool_reported else []
        cur = groups.get(k)
        if cur is None:
            f.duplicate_count = 1
            f.locations = [f.url] if f.url else []
            f.confirmed_locations = proven_here
            f.member_ids = [member_id] if member_id else []
            f.principals = [f.captured_principal_id] if f.captured_principal_id else []
            groups[k] = f
            order.append(k)
        else:
            total = cur.duplicate_count + 1
            locations = cur.locations + ([f.url] if f.url and f.url not in cur.locations else [])
            confirmed_locations = cur.confirmed_locations + [
                u for u in proven_here if u not in cur.confirmed_locations]
            member_ids = cur.member_ids + ([member_id] if member_id else [])
            principals = cur.principals + (
                [f.captured_principal_id]
                if f.captured_principal_id and f.captured_principal_id not in cur.principals else [])
            winner = f if _rank_tuple(f) > _rank_tuple(cur) else cur
            winner.duplicate_count = total
            winner.locations = locations
            winner.confirmed_locations = confirmed_locations
            winner.member_ids = member_ids
            winner.principals = principals
            groups[k] = winner
    survivors = [groups[k] for k in order]
    return survivors, len(findings) - len(survivors)


def generate_markdown_report(host: str, findings: list[dict], generated_at: datetime | None = None,
                              effort_ledger: EffortLedger | None = None, suppressed_count: int = 0,
                              quarantine_leads: bool = False,
                              gate_low_confidence_generic: bool = False,
                              generic_confidence_floor: float = 0.5,
                              gate_uncorroborated_catchall: bool = False,
                              engagement_id: str | None = None,
                              captured_principal: str | None = None,
                              scanner_overlap_appendix: bool = False,
                              severity_options=None) -> str:
    """
    Build a submission-ready Markdown report from store.all_host_findings()
    -shaped dicts (or anything with the same keys). Chain hypotheses
    (vulnerability_class starting with "potential-attack-chain:") are
    automatically separated into their own section.

    `effort_ledger`: optional. When provided, UNCONFIRMED findings are
    additionally re-ordered by risk_allocator's cost-aware value_density
    (see `_rank_unconfirmed_by_value_density`'s docstring for exactly
    what "cost" means here and its honest limits). When omitted (the
    default, and the only behavior that existed before this feature),
    unconfirmed findings keep the same plain severity/confidence sort as
    confirmed findings -- this parameter is purely additive; no existing
    caller's behavior changes unless it opts in.

    `quarantine_leads`: when True, assumed/recalled live-class findings with no
    oracle verification and no leg confirmation are routed to a separate
    "Test Suggestions" section rather than counting toward reported findings.
    Intended for blind / no-oracle measurement runs. SHIPPED OFF (False) so a
    fully-confirmed run is unaffected.

    `gate_low_confidence_generic`: when True, UNCONFIRMED findings matching
    `confirmation_gate.is_low_confidence_generic_guess` (a narrow, generic
    vulnerability class at confidence below `generic_confidence_floor`, no
    confirming leg) are ALSO routed to the same leads bucket as
    `quarantine_leads` -- down-ranked out of the surfaced set rather than
    reported as findings. SHIPPED OFF (False) so a fully-confirmed run, and
    any run that doesn't opt in, is byte-for-byte unaffected (B2-5). Never
    routes a confirmed or oracle-verified finding, nor one at/above the floor
    -- see `is_low_confidence_generic_guess`'s own recall-guard docstring.

    `gate_uncorroborated_catchall`: when True, UNCONFIRMED, non-oracle-verified
    findings matching `confirmation_gate.is_uncorroborated_catchall_guess`
    (ONLY the two catch-all classes `misconfig`/`info_disclosure`, regardless
    of confidence) are ALSO routed to the leads bucket -- the FR-4 lever:
    confidence is the wrong signal for these two classes specifically, so
    this ignores confidence and requires a confirming leg or oracle
    verification instead. SHIPPED OFF (False) so a fully-confirmed run, and
    any run that doesn't opt in, is byte-for-byte unaffected. Deliberately
    narrow -- never a global leg requirement; every other class is untouched.

    `scanner_overlap_appendix` (HU-8): when True, scanner-equivalent findings
    (scanner_overlap.SCANNER_OVERLAP_CLASSES: headers, CSP, CORS, framing, cookie
    flags, verbose errors, banners, JWT header hygiene) leave the main sections for
    a counted appendix at the end, unless a recorded proof shows impact
    (scanner_overlap.is_proven_exception, e.g. a credentialed CORS read). Nothing
    is dropped. SHIPPED OFF (False): the report is byte-for-byte unchanged.

    `severity_options` (severity_calibration.Options): the CVSS vector and basis
    (reporting.cvss) and the calibrated label or the CVSS band (reporting.severity_calibration)
    of each finding. None (the default) renders neither.
    """
    from harness.confirmation_gate import (
        should_quarantine_as_lead, is_low_confidence_generic_guess,
        is_uncorroborated_catchall_guess,
    )

    generated_at = generated_at or datetime.now(timezone.utc)

    # Parse raw dicts alongside their findings so the quarantine predicate can
    # read all stored fields (oracle_verified, basis, confirmed, ...) from the
    # original dict -- the ReportFinding view does not carry every field.
    pairs = [(raw, _from_store_dict(raw)) for raw in findings]

    individual_pairs = [(r, f) for r, f in pairs if not f.is_chain]
    chains = [f for _, f in pairs if f.is_chain]

    # Quarantine / gate: route assumed/recalled live-class unverified findings
    # (quarantine_leads) and/or low-confidence generic-class guesses
    # (gate_low_confidence_generic) into a shared leads bucket rather than the
    # main list. Both predicates read the raw dict so they see oracle_verified
    # / basis / confirmed / confidence exactly as stored. With both flags
    # False (the shipped default), every finding falls through to `individual`
    # in the same order as before either flag existed -- byte-for-byte
    # unchanged output.
    leads_bucket: list = []
    individual: list = []
    # HU-8: scanner-equivalent findings, routed before the lead gates so an item
    # is counted in exactly one place. Empty unless the option is on.
    appendix: list = []
    for raw, f in individual_pairs:
        if scanner_overlap_appendix and _routes_to_scanner_appendix(raw):
            appendix.append(f)
        elif quarantine_leads and should_quarantine_as_lead(raw):
            leads_bucket.append(f)
        elif gate_low_confidence_generic and is_low_confidence_generic_guess(raw, generic_confidence_floor):
            leads_bucket.append(f)
        elif gate_uncorroborated_catchall and is_uncorroborated_catchall_guess(raw):
            leads_bucket.append(f)
        else:
            individual.append(f)

    # Collapse per-(endpoint-family, class) duplicates, floating confirmed. A
    # max-coverage run's 225 findings / 45 confirmed were heavy duplicates over ~4
    # endpoint-families (HANDOVER_6 §4/§6.2); this turns that pile into a real
    # shortlist without dropping any distinct bug.
    individual, collapsed_count = _collapse_duplicates(individual)

    individual.sort(key=lambda f: (_SEVERITY_ORDER.get(f.severity, 99), -f.confidence))

    # A tool-reported row (an external tool's unreproduced detection) is its own
    # bucket: neither confirmed nor a generic unconfirmed hypothesis.
    tool_reported = [f for f in individual if f.confirmed and f.tool_reported]
    confirmed = [f for f in individual if f.confirmed and not f.tool_reported]
    unconfirmed = [f for f in individual if not f.confirmed]

    if effort_ledger is not None and unconfirmed:
        unconfirmed = _rank_unconfirmed_by_value_density(unconfirmed, effort_ledger)

    # RA-4: reconstruct every rendered finding's evidence-chain summary ONCE,
    # up front, via a single batched store read -- rather than each
    # _render_finding call below doing its own reconstruct_persisted, which
    # opens a fresh SQLite connection for the events query plus another per
    # blob field it needs to resolve. Only findings that actually reach a
    # _render_finding call need this (confirmed/unconfirmed/leads_bucket);
    # chains render through a separate path that never calls
    # reconstruct_persisted, so they are deliberately excluded here.
    from harness import evidence_ledger
    _recon_targets = confirmed + tool_reported + unconfirmed + leads_bucket
    _recon_finding_ids = [f.finding_id for f in _recon_targets if f.finding_id]
    try:
        ownership = {"engagement_id": engagement_id} if engagement_id is not None else {}
        if captured_principal is not None:
            ownership["captured_principal"] = captured_principal
        recon_map = evidence_ledger.reconstruct_persisted_many(_recon_finding_ids, **ownership)
    except Exception:
        # Best-effort, same as the per-finding lookup this replaces: a total
        # batch failure degrades to an empty map, and _render_finding's own
        # per-finding fallback (see below) still reconstructs each finding
        # individually rather than losing the evidence-chain line entirely.
        recon_map = {}
    if engagement_id is not None:
        # Failed/missing scoped reconstruction may never fall back to an
        # unfiltered lookup when rendering a shared deterministic finding id.
        for ref in _recon_finding_ids:
            recon_map.setdefault(ref, {})

    lines: list[str] = []
    lines.append(f"# Security Findings Report -- {host}")
    lines.append("")
    lines.append(f"Generated: {generated_at.strftime('%Y-%m-%d %H:%M UTC')}")
    lines.append("")
    _leads_note = (f", **{len(leads_bucket)} quarantined test suggestion(s)**"
                   if leads_bucket else "")
    _tool_note = (f"**{len(tool_reported)} tool-reported finding(s) not reproduced by the harness**, "
                  if tool_reported else "")
    _appendix_note = (f", **{len(appendix)} scanner-equivalent item(s) in the appendix**"
                      if appendix else "")
    lines.append(f"**{len(confirmed)} confirmed finding(s)**, {_tool_note}"
                 f"**{len(unconfirmed)} unconfirmed finding(s)**, "
                 f"**{len(chains)} potential attack chain(s)**{_leads_note}{_appendix_note}.")
    lines.append("")
    lines.append(_lifecycle_line(confirmed + tool_reported + unconfirmed + leads_bucket))
    lines.append("")
    lines.append(_units_line([raw for raw, _ in individual_pairs],
                             [raw for raw, f in individual_pairs if f.confirmed and not f.tool_reported]))
    if collapsed_count:
        lines.append("")
        lines.append(f"*{collapsed_count} duplicate finding(s) were collapsed* -- the same class proven or "
                     f"suspected on the same endpoint family (object ids normalised) is shown once, as one "
                     f"finding, with the confirmed/highest-confidence instance kept.")
    if suppressed_count:
        lines.append("")
        lines.append(f"*{suppressed_count} previously-suppressed finding(s) from earlier scans are not "
                      f"shown below.* Suppression means an analyst already reviewed and dismissed these "
                      f"(typically as false positives) -- not that they were re-checked and cleared this "
                      f"run. Declared here so the count is never silently missing from the total.")
    lines.append("")
    lines.append("> Unconfirmed findings are hypotheses from an LLM agent's analysis of captured "
                 "traffic, not verified vulnerabilities. Each is labeled with its `basis` -- treat "
                 "`assumed` and `recalled` findings with extra scrutiny before acting on them. "
                 "Confirmed findings were independently checked by a validator (an active probe, "
                 "a byte-level format check, or equivalent) and carry stronger evidence.")
    lines.append("")

    if confirmed:
        # Step 4 (2026-09-17 coverage-recovery plan): an exploit a deterministic
        # leg actually confirmed (SQLi, IDOR, RCE, ...) is a different kind of
        # claim than a passive header/content OBSERVATION (CORS, CSP,
        # verbose-error, ...) that happens to also set confirmed=True -- split
        # them so the reader (and anyone counting "N confirmed") can tell which
        # is which, without changing the overall confirmed count or heading any
        # existing caller already relies on.
        confirmed_exploits = [f for f in confirmed if not f.is_observation]
        confirmed_observations = [f for f in confirmed if f.is_observation]
        lines.append("## Confirmed Findings")
        lines.append("")
        if confirmed_observations:
            lines.append(f"Of these, **{len(confirmed_exploits)}** are confirmed EXPLOITS "
                        f"(a deterministic leg actively proved the vulnerability) and "
                        f"**{len(confirmed_observations)}** are confirmed OBSERVATIONS "
                        f"(a passive header/content check, not a live exploit).")
            lines.append("")
        if confirmed_exploits:
            if confirmed_observations:
                lines.append("### Confirmed Exploits")
                lines.append("")
            for f in confirmed_exploits:
                lines.extend(_render_finding(f, recon_map, severity_options))
        if confirmed_observations:
            lines.append("### Confirmed Observations")
            lines.append("")
            lines.append("_Passive header/content checks (CORS, CSP, verbose errors, ...) -- real "
                        "findings, but not live-exploited the way the findings above were._")
            lines.append("")
            for f in confirmed_observations:
                lines.extend(_render_finding(f, recon_map, severity_options))

    if tool_reported:
        lines.append("## Tool-Reported Findings (not reproduced)")
        lines.append("")
        lines.append("_An external tool (e.g. sqlmap) reported these, but the harness did not reproduce "
                     "them with its own exchanges. They are not confirmed findings; reproduce one "
                     "before reporting it._")
        lines.append("")
        for f in tool_reported:
            lines.extend(_render_finding(f, recon_map, severity_options))

    if unconfirmed:
        lines.append("## Unconfirmed Findings")
        lines.append("")
        lines.append("_These have not been independently validated. Verify manually before including "
                     "them in a submission._")
        lines.append("")
        for f in unconfirmed:
            lines.extend(_render_finding(f, recon_map, severity_options))

    if chains:
        lines.append("## Potential Attack Chains")
        lines.append("")
        lines.append("_Rule-based hypotheses from combining two independently-flagged findings on the "
                     "same host. These are NOT confirmed exploit paths -- individually-valid findings "
                     "don't automatically compose. Each requires an explicit, deliberate test to confirm "
                     "the chain actually works before it's submitted as one finding rather than two._")
        lines.append("")
        from harness import issues
        for f in chains:
            lines.append(f"### {f.vulnerability_class.replace('potential-attack-chain:', '').replace('+', ' → ')}")
            lines.append("")
            lines.append(f"**Severity if confirmed:** {_SEVERITY_BADGE.get(f.severity, f.severity)}")
            lines.append("")
            # R03/NC-4: this chains render path shared _render_finding's leak --
            # a captured ?token=/Authorization-shaped value interpolated into a
            # chain's evidence/suggested_test reached the report unredacted here,
            # even though _render_finding already masks the same fields. Redact at
            # this boundary with the same issues.redact so export parity holds.
            lines.append(issues.redact(f.evidence))
            lines.append("")
            lines.append(f"**Suggested verification:** {issues.redact(f.suggested_test)}")
            lines.append("")

    if leads_bucket:
        lines.append("## Test Suggestions (unverified leads)")
        lines.append("")
        lines.append("_These assumed/recalled-basis findings were quarantined from the main list because "
                     "the class has a live-verified oracle leg that did not run on this exchange, and no "
                     "leg independently confirmed or refuted them. They are test suggestions, not reported "
                     "vulnerabilities -- manually trigger the appropriate validator before treating these "
                     "as real findings._")
        lines.append("")
        for f in leads_bucket:
            lines.extend(_render_finding(f, recon_map, severity_options))

    if not individual and not chains and not leads_bucket and not appendix:
        lines.append("_No findings recorded for this host._")
        lines.append("")

    if appendix:
        lines.extend(_render_scanner_appendix(appendix))

    # Include metadata/headlines and chain sections in the shared export policy.
    return security.sanitize_text("\n".join(lines))


# HU-8: the export tag (issue `report_section`, SARIF `reportSection`) of an item
# the report moves to its scanner-equivalent appendix.
SCANNER_APPENDIX_SECTION = "scanner_overlap_appendix"


def _routes_to_scanner_appendix(raw: dict) -> bool:
    """HU-8: scanner_overlap.routes_to_appendix for a store row. A confirmed CORS
    row with a case also reads its confirmed proofs' observed_result, where the
    CORS leg records a credentialed grant when the row kept the agent's evidence."""
    from harness import scanner_overlap
    if scanner_overlap.overlap_class(raw) is None:
        return False
    proof_texts: list[str] = []
    if (raw.get("confirmed") and raw.get("case_id")
            and scanner_overlap.overlap_class(raw) == "cors"):
        try:
            from harness import store
            proof_texts = [p.get("observed_result") or "" for p in store.proofs_for_case(raw["case_id"])
                           if p.get("verdict") == "confirmed"]
        except Exception:
            proof_texts = []
    return scanner_overlap.routes_to_appendix(raw, proof_texts)


_SCANNER_APPENDIX_LIST_CAP = 100


def _render_scanner_appendix(appendix: list[ReportFinding]) -> list[str]:
    """HU-8: per-class counts plus one compact line per collapsed item."""
    from harness import issues, scanner_overlap
    by_class: dict[str, list[ReportFinding]] = {}
    for f in appendix:
        by_class.setdefault(scanner_overlap.overlap_class(
            {"vulnerability_class": f.vulnerability_class, "summary": f.summary,
             "validator": f.validator}) or "other", []).append(f)
    order = list(scanner_overlap.SCANNER_OVERLAP_CLASSES) + ["other"]
    out = ["## Appendix: Scanner-Equivalent Findings", "",
           f"_{len(appendix)} finding(s) of classes a passive scanner (such as Burp Scanner) also "
           "reports were moved here from the sections above. A finding whose recorded proof shows "
           "impact (for example a credentialed CORS read) stays in the main report._", "",
           "| Class | Findings | Confirmed |", "|---|---|---|"]
    for cls in order:
        rows = by_class.get(cls)
        if rows:
            out.append(f"| {scanner_overlap.SCANNER_OVERLAP_LABELS.get(cls, 'Other')} | {len(rows)} | "
                       f"{sum(1 for f in rows if f.confirmed)} |")
    out.append("")
    collapsed, _ = _collapse_duplicates(list(appendix))
    collapsed.sort(key=lambda f: (_SEVERITY_ORDER.get(f.severity, 99), -f.confidence))
    for f in collapsed[:_SCANNER_APPENDIX_LIST_CAP]:
        where = f"{f.method + ' ' if f.method else ''}{issues.redact_url(f.url)}"
        times = f" (x{f.duplicate_count})" if f.duplicate_count > 1 else ""
        state = "confirmed" if f.confirmed else "unconfirmed"
        summary = issues.redact(" ".join((f.summary or "").split()))[:160]
        out.append(f"- `{where}` -- {f.vulnerability_class} -- {f.severity}, {state}{times}"
                   + (f" -- {summary}" if summary else ""))
    if len(collapsed) > _SCANNER_APPENDIX_LIST_CAP:
        out.append(f"- ... and {len(collapsed) - _SCANNER_APPENDIX_LIST_CAP} more")
    out.append("")
    return out


_STATE_BADGE = {
    "CONFIRMED": "✅ CONFIRMED",
    # SUSPECTED: a still-open hypothesis (no leg, or a not-yet-live-verified
    # leg). LEAD: a reliable check had its shot and the finding did not hold --
    # refuted by a held control, or left untested (EFF-5 splits these). Both are
    # unconfirmed, but they are not the same thing to an analyst deciding what to
    # look at first (W-7).
    "SUSPECTED": "❓ SUSPECTED (unconfirmed)",
    "LEAD": "🔻 LEAD (demoted, unconfirmed)",
}
# EFF-5: a LEAD reads by its reason -- a refuted finding (a held negative control
# said no) is not an untested one (no leg ran a held negative for this case).
_LEAD_BADGE = {
    "refuted": "🔻 LEAD -- refuted (a held negative control did not reproduce it)",
    "untested": "🔻 LEAD -- untested (no leg ran a held negative control; not a false-positive verdict)",
    "rejected": "🔻 LEAD -- rejected on review (cross-identity reject or critique)",
    "environment": "🔻 LEAD -- environment observation (a fact of the test deployment)",
}
_LEAD_REASON_WORDS = (("refuted", "refuted by a held negative control"),
                      ("untested", "untested -- no leg ran a held negative"),
                      ("rejected", "rejected on review"),
                      ("environment", "environment observation(s)"))


def _lifecycle_line(findings: "list[ReportFinding]") -> str:
    """The headline's lifecycle totals, LEAD split by reason (EFF-5)."""
    from harness.confirmation_gate import lifecycle_counts
    counts = lifecycle_counts([{"lifecycle_state": f.lifecycle_state, "lead_reason": f.lead_reason,
                                "confirmed": f.confirmed} for f in findings])
    by_reason = counts["lead_by_reason"]
    split = ", ".join(f"{by_reason[key]} {words}" for key, words in _LEAD_REASON_WORDS
                      if by_reason[key])
    return (f"Lifecycle: **{counts['CONFIRMED']} CONFIRMED**, **{counts['SUSPECTED']} SUSPECTED**, "
            f"**{counts['LEAD']} LEAD**" + (f" ({split})" if split else "") + ".")


def _units_line(records: list[dict], confirmed: list[dict]) -> str:
    """The headline's three counts, each with its unit (EFF-3, issues.ISSUE_UNITS):
    records, issue_key groups and root_cause_key groups, before any section routing
    or duplicate collapse, plus the root causes a confirmed record shows."""
    from harness.issues import count_units
    every, proven = count_units(records), count_units(confirmed)
    return (f"Counts: **{every['occurrences']} occurrence(s)** (finding records), "
            f"**{every['issues']} issue(s)** (issue-key groups), "
            f"**{every['root_causes']} root cause(s)** (root-cause groups); "
            f"**{proven['root_causes']} root cause(s) with a confirmed record**.")


# Oracle-verification badge (precision item #2): VERIFIED means an oracle
# reproduced it N-of-N with a clean negative control; CANDIDATE means it did not
# clear that bar (a leg may still have fired once -- see the Status badge).
_VERIFICATION_BADGE = {
    "verified": "🔒 VERIFIED (oracle-reproduced)",
    "candidate": "🧪 CANDIDATE (not oracle-verified)",
}


def _render_finding(f: ReportFinding, recon_map: "dict[str, dict] | None" = None,
                    severity_options=None) -> list[str]:
    # R03: this Markdown path did not share issues.py's redaction (redact/
    # redact_url) with the structured issue-export path -- a captured
    # ?token=... query string or an Authorization/Cookie-shaped value quoted
    # into evidence/summary/suggested_test survived here even though the
    # separate JSON export already masked it. Redact at this render boundary
    # (not earlier in ReportFinding construction) so URL-based dedup/grouping
    # upstream still sees the real, unredacted URL.
    from harness import issues
    url = issues.redact_url(f.url)
    summary = issues.redact(f.summary)
    evidence = issues.redact(f.evidence)
    suggested_test = issues.redact(f.suggested_test)

    lines = []
    status = ("🧰 TOOL-REPORTED (not reproduced by the harness)" if f.tool_reported
              else _LEAD_BADGE.get(f.lead_reason) if f.lifecycle_state == "LEAD" and f.lead_reason
              else _STATE_BADGE.get(f.lifecycle_state, "❓ SUSPECTED (unconfirmed)"))
    verification = _VERIFICATION_BADGE.get(f.verification_state, "🧪 CANDIDATE")
    lines.append(f"### {f.vulnerability_class} -- {url}")
    lines.append("")
    # EFF-4: the evidence tier leads; the model score trails and is never a probability.
    lines.append(f"**Status:** {status} &nbsp;|&nbsp; **Evidence maturity:** {f.evidence_maturity}"
                 f"{' (provisional leg: fixture-verified only)' if f.confirmation_tier == 'provisional' else ''} "
                 f"&nbsp;|&nbsp; **Verification:** {verification} "
                 f"&nbsp;|&nbsp; **Severity:** {_SEVERITY_BADGE.get(f.severity, f.severity)}")
    lines.append(f"**Triage priority:** {f.triage_priority} &nbsp;|&nbsp; "
                 f"**Impact severity:** {f.impact_severity} &nbsp;|&nbsp; **Basis:** {f.basis} "
                 f"&nbsp;|&nbsp; **Model score:** {_model_score(f.confidence)}")
    if f.evidence_maturity == "unverified_no_leg":
        lines.append("_Unverified: no deterministic confirmation leg exists for this class. "
                     "Preserve the captured observation and verify manually; impact and model confidence do not prove it._")
    if f.duplicate_count > 1 and issues._route_independent_identity(
            {"validator": f.validator, "policy_fingerprint": f.policy_fingerprint}):
        # AR-08b: one host trust policy proven on several routes.
        lines.append(f"**Also observed on {f.duplicate_count - 1} other instance(s)** under the same "
                     f"{f.validator} policy -- collapsed into this one finding. Locations: "
                     + ", ".join(f"`{issues.redact_url(u)}`" for u in f.locations))
    elif f.duplicate_count > 1 and (policy := issues.header_policy(_issue_view(f))) is not None:
        named = ", ".join(policy.headers) or "security headers"
        lines.append(f"**Also observed on {f.duplicate_count - 1} other instance(s)** on this host under "
                     + ("one recorded header policy" if policy.recorded else "one header name")
                     + f" ({named}) -- collapsed into this one finding. Locations: "
                     + ", ".join(f"`{issues.redact_url(u)}` ("
                                 + ("confirmed" if u in f.confirmed_locations else "candidate") + ")"
                                 for u in f.locations))
        if policy.observed:
            lines.append("**Observed policy:** " + "; ".join(
                f"{h}: `{issues.redact(v)}`" for h, v in policy.observed))
        if not policy.recorded:
            lines.append("_The header value was not recorded for every location; these routes "
                         "are grouped by header name only and may differ._")
    elif f.duplicate_count > 1 and issues.issue_class(f.vulnerability_class) in issues._HOST_WIDE_CLASSES:
        lines.append(f"**Also observed on {f.duplicate_count - 1} other instance(s)** on this host "
                     f"(a host-wide class) -- collapsed into this one finding. Locations: "
                     + ", ".join(f"`{issues.redact_url(u)}`" for u in f.locations))
    elif f.duplicate_count > 1:
        lines.append(f"**Also observed on {f.duplicate_count - 1} other instance(s)** of this endpoint "
                     f"family (same class, different object id) -- collapsed into this one finding.")
    # cwe-ids: the CWE of the harness's class reading of the label (issues.issue_class),
    # never a model-written CWE; an unmapped class shows none.
    from harness import cwe_ids
    cwe = cwe_ids.cwe_for_class(issues.issue_class(f.vulnerability_class))
    if cwe is not None:
        lines.append(f"**CWE:** [{cwe.id}]({cwe.url}) {cwe.name}")
    # cvss-calibration: harness facts only (severity_calibration); [] when off.
    lines.extend(__import__("harness.severity_calibration", fromlist=["report_lines"]).report_lines(
        vars(f), severity_options))
    if f.owasp_category:
        lines.append(f"**OWASP category:** {f.owasp_category}")
    if len(f.principals) > 1:
        lines.append("**Captured auth contexts:** "
                     + ", ".join(f"`{p}`" for p in f.principals)
                     + " (pseudonymous capture labels; not verified identity)")
    elif f.captured_principal_id:
        lines.append(f"**Captured auth context:** `{f.captured_principal_id}` (pseudonymous capture label; not verified identity)")
    if f.duplicate_count > 1 and f.member_ids:
        lines.append("**Member findings:** " + ", ".join(f"`{m}`" for m in f.member_ids))
    basis_note = _basis_note(f.basis)
    if basis_note and f.basis != "derived":
        lines.append(f"> ⚠️ {basis_note}")
    lines.append("")
    lines.append(f"**Description:** {summary}")
    lines.append("")
    if evidence:
        lines.append("**Evidence:**")
        lines.append("```")
        # R03: captured/model text inside a code fence must not be able to
        # break OUT of that fence -- a literal ``` in evidence would close it
        # early and let the rest render as ordinary (attacker-influenced)
        # Markdown/HTML instead of a fenced block.
        lines.append(evidence.replace("`", "'"))
        lines.append("```")
        lines.append("")
    # Weakness #5: keep the reproduction field ACTUAL reproduction, not remediation.
    # HU-2 (c): the ledger's reproduction recipe when it recorded a send, else an
    # explicit "no reproducible request recorded" -- never a generic replay hint.
    from harness import leads
    lines.extend(leads.report_repro_lines(
        f.finding_id, suggested_test if suggested_test and not _looks_like_remediation(suggested_test) else ""))
    # A remediation-shaped suggested_test is surfaced as a fix note, never as repro.
    if suggested_test and _looks_like_remediation(suggested_test):
        lines.append(f"**Fix note (from the detector):** {suggested_test}")
        lines.append("")
    lines.append(f"**Suggested remediation:** {_remediation_for(f.vulnerability_class)} "
                 f"_(generic starting point -- verify against this target's actual implementation)_")
    lines.append("")
    lines.append(f"_Reported by: `{f.agent}`_")
    if f.issue_id:
        lines.append(f"_Issue: `{f.issue_id}` -- stable across runs; a retest of this bug links "
                      f"to this same issue id rather than opening a new one._")
    if f.fingerprint:
        lines.append(f"_Fingerprint: `{f.fingerprint[:16]}` -- use this to suppress if this is a "
                      f"false positive, so it doesn't resurface on a future scan of this host._")
    # P0-1: the evidence ledger's audit-grade reconstruction of this exact
    # finding (what was sent, what came back, why it was concluded), when the
    # ledger actually has a chain for it. Best-effort/read-only -- a ledger
    # lookup failure never blocks the rest of the report.
    #
    # RA-4: `recon_map` (built once, up front, in generate_markdown_report via
    # evidence_ledger.reconstruct_persisted_many) replaces the per-finding
    # reconstruct_persisted call this used to make -- one fewer round of fresh
    # SQLite connections per finding. A finding_id the map doesn't have (batch
    # lookup failed, or this was called directly without a map -- e.g. a test
    # or another caller) falls back to the original single-ref call, so the
    # evidence-chain line is never silently dropped by the batching itself.
    if f.finding_id:
        try:
            recon = (recon_map or {}).get(f.finding_id)
            if recon is None:
                from harness import evidence_ledger
                recon = evidence_ledger.reconstruct_persisted(f.finding_id)
            if recon.get("event_count"):
                verdict = "complete" if recon.get("complete") else "partial"
                # P0-6/R10: state reproducibility honestly -- a recorded verdict is
                # not the same as an independently re-runnable request/response.
                comp = recon.get("completeness") or {}
                if comp.get("resolvable"):
                    repro = "independently reproducible"
                else:
                    miss = "; ".join(comp.get("missing") or []) or "no re-runnable request/response recorded"
                    repro = f"NOT independently reproducible ({miss})"
                lines.append(f"_Evidence chain: `{f.finding_id}` ({verdict} verdict; {repro}; "
                              f"{recon['event_count']} recorded event(s)) -- reconstructable via "
                              f"the findings API without re-reading server logs._")
        except Exception:
            pass
    lines.append("")
    lines.append("---")
    lines.append("")
    return lines


def generate_report_for_host(url: str, effort_ledger: EffortLedger | None = None,
                             *, config: dict | None = None, engagement_id: str = "",
                             captured_principal: str | None = None) -> str:
    """
    Convenience entry point: pulls findings from store.py for the given
    host's URL. `effort_ledger`: optional, forwarded to
    `generate_markdown_report` -- pass `orchestrator.effort_budget.ledger`
    if calling this from code that has a live orchestrator instance, to
    get cost-aware ordering of unconfirmed findings. Omitted by default
    since this function is also used as a standalone script entry point
    with no orchestrator in scope.

    `config`: optional effective config. When supplied, the `reporting.*`
    surfacing gates an operator sets (in config.local.yaml) are honored on
    this live report -- previously they were wired only into the offline
    eval driver, so `GET /report` silently ignored them. Each ships OFF
    (gate flags default False, floor 0.5), so omitting `config` -- or
    passing one with the shipped defaults -- yields a byte-identical report.
    The gates only re-bucket a finding to "leads", never drop it, so an
    opt-in never loses recall.
    """
    from harness import severity_calibration, store
    findings = store.all_host_findings(url, engagement_id=engagement_id, captured_principal=captured_principal,
                                       include_chains=True)
    all_including_suppressed = store.all_host_findings(url, include_suppressed=True, engagement_id=engagement_id,
                                                     captured_principal=captured_principal, include_chains=True)
    suppressed_count = len(all_including_suppressed) - len(findings)
    host = store.host_of(url)
    reporting = (config or {}).get("reporting") or {}
    report = generate_markdown_report(
        host, findings, effort_ledger=effort_ledger, suppressed_count=suppressed_count,
        quarantine_leads=bool(reporting.get("quarantine_unverified_leads", False)),
        gate_low_confidence_generic=bool(reporting.get("gate_low_confidence_generic", False)),
        generic_confidence_floor=float(reporting.get("generic_confidence_floor", 0.5)),
        gate_uncorroborated_catchall=bool(reporting.get("gate_uncorroborated_catchall", False)),
        engagement_id=engagement_id,
        captured_principal=captured_principal,
        scanner_overlap_appendix=bool(reporting.get("scanner_overlap_appendix", False)),
        severity_options=severity_calibration.options_from_config(config),
    )
    from harness import access_matrix, app_map, run_handoff
    # HU-1 / HU-5 / HU-3: each section is "" unless its report option is on. G1: the
    # guardrail section is on by default (reporting.guardrail_section; text only).
    return (report
            + run_handoff.guardrail_report_section(host, config)
            + access_matrix.report_section(host, config=config, engagement_id=engagement_id)
            + run_handoff.report_section(host, config)
            + app_map.report_section(host, config=config, engagement_id=engagement_id))


def issue_exports(findings: list[dict], proofs_by_case: dict | None = None,
                   merges: dict[str, str] | None = None, severity_options=None) -> list[dict]:
    """Group store-shaped findings into stable issues and render each as a
    reproducible, secret-free export (T06). This is the machine-readable
    counterpart to the Markdown report: it keeps EVERY affected case/instance
    (not just a winner + count) and links case/proof ids, so an issue exported
    from one run maps to the same issue id on a patched-fixture retest.

    `merges` (P1.8), when given, applies operator-declared REVERSIBLE
    root-cause merges on top of the automatic grouping -- see
    issues.apply_merge_overrides. Omitted/empty -> unchanged automatic
    grouping, exactly as before this parameter existed.

    `severity_options` (severity_calibration.Options, cvss-calibration): adds the CVSS
    and calibration fields from each issue's best member. None adds nothing."""
    from harness import issues
    grouped = issues.group_findings_into_issues(findings)
    if merges:
        grouped = issues.apply_merge_overrides(grouped, merges)
    from harness.severity_calibration import export_fields
    exports = [issues.export_issue(i, proofs_by_case=proofs_by_case) for i in grouped]
    for issue, exp in zip(grouped, exports):
        exp.update(export_fields(issue.best_member, exp, severity_options))
    return exports


def _demoted_by_reporting_gates(finding: dict, reporting: dict) -> bool:
    """R07/RA-6: shared predicate factored out of generate_markdown_report's own
    leads-bucketing branch (see its `if quarantine_leads ... elif
    gate_low_confidence_generic ... elif gate_uncorroborated_catchall` chain
    above) -- True when `finding` is one the reporting.* surfacing gates would
    route to the Markdown report's leads bucket. export_issues_for_host uses
    this to OMIT the same findings from a machine-readable export instead: a
    SARIF/MCP issue export has no leads section, so omission is the
    export-side equivalent of the Markdown report's "leads are not reported
    vulnerabilities" framing.

    Gate-for-gate identical to generate_markdown_report's own branch, and
    inherits each predicate's own recall guard: should_quarantine_as_lead,
    is_low_confidence_generic_guess and is_uncorroborated_catchall_guess each
    refuse to match a confirmed or oracle-verified finding, so a
    concrete/leg-backed finding (sqli/xss/idor, or confirmed/oracle-verified)
    is NEVER demoted/omitted here, no matter which gates are enabled."""
    from harness.confirmation_gate import (
        should_quarantine_as_lead, is_low_confidence_generic_guess,
        is_uncorroborated_catchall_guess,
    )
    if reporting.get("quarantine_unverified_leads") and should_quarantine_as_lead(finding):
        return True
    if reporting.get("gate_low_confidence_generic") and is_low_confidence_generic_guess(
            finding, float(reporting.get("generic_confidence_floor", 0.5))):
        return True
    if reporting.get("gate_uncorroborated_catchall") and is_uncorroborated_catchall_guess(finding):
        return True
    return False


def export_issues_for_host(url: str, *, config: dict | None = None, engagement_id: str = "",
                          captured_principal: str | None = None) -> list[dict]:
    """Convenience: pull a host's findings from store.py and return their T06 issue
    exports, enriched with the FULL append-only proof-attempt history per case
    (store.proofs_for_case) -- so every attempt, including a patched-fixture retest,
    is preserved with its own proof id and verdict (T06 history preservation).
    Also applies any operator-declared merge overrides for this host (P1.8).

    `config` (R07/RA-6): optional effective config. When supplied, applies the
    SAME reporting.* surfacing gates generate_report_for_host honors on the
    Markdown report to THIS export -- a finding the operator's config would
    demote to the Markdown leads bucket is instead OMITTED from the returned
    list entirely (see _demoted_by_reporting_gates). Every gate ships OFF, so
    omitting `config` -- or passing one with the shipped defaults -- returns
    EXACTLY what this function returned before this parameter existed; every
    existing caller (export_issues_for_host(url), no config kwarg) is
    byte-for-byte unaffected."""
    from harness import store
    findings = store.all_host_findings(url, engagement_id=engagement_id, captured_principal=captured_principal,
                                       include_chains=True)
    reporting = (config or {}).get("reporting") or {}
    # HU-8: the Markdown report moves scanner-equivalent rows to its appendix
    # before the lead gates; the export makes the same split. Appendix rows are
    # grouped on their own and tagged (report_section), so every issue sits
    # wholly in the section its rows sit in on the report.
    appendix_rows: list = []
    if bool(reporting.get("scanner_overlap_appendix", False)):
        routed = [_routes_to_scanner_appendix(f) for f in findings]
        appendix_rows = [f for f, moved in zip(findings, routed) if moved]
        findings = [f for f, moved in zip(findings, routed) if not moved]
    if reporting:
        findings = [f for f in findings if not _demoted_by_reporting_gates(f, reporting)]
    proofs_by_case: dict = {}
    for f in findings + appendix_rows:
        cid = f.get("case_id")
        if cid and cid not in proofs_by_case:
            attempts = store.proofs_for_case(cid)   # every recorded attempt, append-only
            if engagement_id:
                owned_runs = {row.get("run_id") for row in findings + appendix_rows
                              if row.get("case_id") == cid}
                attempts = [attempt for attempt in attempts if attempt.get("run_id") in owned_runs]
            if attempts:
                proofs_by_case[cid] = attempts
    # Legacy host-wide overrides have no engagement authority.
    merges = store.all_issue_merges(store.host_of(url)) if not engagement_id else {}
    from harness import writeups   # HU-6: no-op unless writeups.export_markdown is on
    options = __import__("harness.severity_calibration", fromlist=["x"]).options_from_config(config)
    exports = issue_exports(findings, proofs_by_case=proofs_by_case, merges=merges, severity_options=options)
    if appendix_rows:
        from harness import scanner_overlap
        for exp in issue_exports(appendix_rows, proofs_by_case=proofs_by_case, merges=merges,
                                 severity_options=options):
            exp["report_section"] = SCANNER_APPENDIX_SECTION
            exp["scanner_overlap_class"] = scanner_overlap.overlap_class(exp) or "other"
            exports.append(exp)
    return writeups.attach_to_exports(exports,
                                      proofs_by_case, config=config, engagement_id=engagement_id,
                                      captured_principal=captured_principal)
