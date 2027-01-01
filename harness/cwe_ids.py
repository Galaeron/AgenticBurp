"""CWE identifiers for the harness's vulnerability classes (cwe-ids-20261129).

One authoritative table from a class this taxonomy names (categories.CANONICAL_CATEGORIES
and categories.GROUPING_CLASSES) to the CWE weakness the class proves, and, where the
mapping is clear, its OWASP Top 10 2021 category. A class with no single clear CWE is
listed in UNMAPPED with the reason; it carries no CWE anywhere rather than a guess.
test_cwe_ids fails if a class is in neither table.

The key is the harness's class reading (categories.finding_class, the one issues.issue_class
groups on), never the model's free-text label or a model-supplied "cwe" field (c1: a
finding's identity and class come from the harness). Lookups are exact: an unknown class
has no CWE. Report metadata only: verdicts, severity, dedup keys and fingerprints never
read this module.

Used by: issues.export_issue (the issue export's "cwe" field), report_generator's
Markdown finding block, and sarif_adapter (rule tags `external/cwe/cwe-<n>`, rule
relationships to a CWE taxonomy in run.taxonomies, SARIF 2.1.0 sections 3.49.10 and 3.19.3).
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class CweRef:
    number: int
    name: str
    owasp_2021: str = ""   # "" when no Top 10 2021 category is stated for it

    @property
    def id(self) -> str:
        return f"CWE-{self.number}"

    @property
    def url(self) -> str:
        return f"https://cwe.mitre.org/data/definitions/{self.number}.html"

    @property
    def sarif_tag(self) -> str:
        return f"external/cwe/cwe-{self.number}"

    def as_dict(self) -> dict:
        return {"id": self.id, "name": self.name, "url": self.url,
                "owasp_top10_2021": self.owasp_2021}


_A01 = "A01:2021-Broken Access Control"
_A02 = "A02:2021-Cryptographic Failures"
_A03 = "A03:2021-Injection"
_A04 = "A04:2021-Insecure Design"
_A05 = "A05:2021-Security Misconfiguration"
_A07 = "A07:2021-Identification and Authentication Failures"
_A08 = "A08:2021-Software and Data Integrity Failures"
_A10 = "A10:2021-Server-Side Request Forgery (SSRF)"

_SESSION_EXPIRATION = CweRef(613, "Insufficient Session Expiration", _A07)
_XSS = CweRef(79, "Improper Neutralization of Input During Web Page Generation "
                  "('Cross-site Scripting')", _A03)

# class -> the CWE the class's proof establishes.
CWE_BY_CLASS: dict[str, CweRef] = {
    "sqli": CweRef(89, "Improper Neutralization of Special Elements used in an SQL Command "
                       "('SQL Injection')", _A03),
    "xss": _XSS,
    "dom_xss": _XSS,
    "nosql": CweRef(943, "Improper Neutralization of Special Elements in Data Query Logic", _A03),
    # The leg proves an OS command ran (an out-of-band fetch from a shell payload).
    "command_injection": CweRef(78, "Improper Neutralization of Special Elements used in an OS "
                                    "Command ('OS Command Injection')", _A03),
    "ssti": CweRef(1336, "Improper Neutralization of Special Elements Used in a Template Engine",
                   _A03),
    # CRLF in HTTP response headers and in mail headers alike.
    "header_injection": CweRef(93, "Improper Neutralization of CRLF Sequences ('CRLF Injection')",
                               _A03),
    "idor": CweRef(639, "Authorization Bypass Through User-Controlled Key", _A01),
    "bfla": CweRef(285, "Improper Authorization", _A01),
    "path_traversal": CweRef(22, "Improper Limitation of a Pathname to a Restricted Directory "
                                 "('Path Traversal')", _A01),
    "open_redirect": CweRef(601, "URL Redirection to Untrusted Site ('Open Redirect')", _A01),
    "csrf": CweRef(352, "Cross-Site Request Forgery (CSRF)", _A01),
    # Schema introspection and credential fields readable without authorization.
    "graphql": CweRef(200, "Exposure of Sensitive Information to an Unauthorized Actor",
                      _A01),
    "info_disclosure": CweRef(200, "Exposure of Sensitive Information to an Unauthorized Actor",
                              _A01),
    # exposure_leads' metrics leg: an unauthenticated read of internal metrics.
    "metrics_exposure": CweRef(200, "Exposure of Sensitive Information to an Unauthorized Actor",
                               _A01),
    "ssrf": CweRef(918, "Server-Side Request Forgery (SSRF)", _A10),
    "xxe": CweRef(611, "Improper Restriction of XML External Entity Reference", _A05),
    "cors": CweRef(942, "Permissive Cross-domain Policy with Untrusted Domains", _A05),
    "file_upload": CweRef(434, "Unrestricted Upload of File with Dangerous Type", _A04),
    "http_request_smuggling": CweRef(444, "Inconsistent Interpretation of HTTP Requests "
                                          "('HTTP Request/Response Smuggling')", _A04),
    "deserialization": CweRef(502, "Deserialization of Untrusted Data", _A08),
    # The forge leg: alg:none or a tampered payload accepted (signature not checked).
    "jwt": CweRef(347, "Improper Verification of Cryptographic Signature", _A02),
    "saml_signature_bypass": CweRef(347, "Improper Verification of Cryptographic Signature", _A02),
    # The reset_token leg proves predictability (sequential, timestamp, constant, low entropy).
    "reset_token": CweRef(330, "Use of Insufficiently Random Values", _A02),
    "insecure_transport": CweRef(319, "Cleartext Transmission of Sensitive Information", _A02),
    "session_fixation": CweRef(384, "Session Fixation", _A07),
    # Owner answer 5 (2026-12-02): the live session id carried in the URL (WSTG-SESS-04).
    "session_id_in_url": CweRef(598, "Use of GET Request Method With Sensitive Query Strings", _A04),
    "session_timeout": _SESSION_EXPIRATION,
    "session_expiry": _SESSION_EXPIRATION,
    "session_after_password_change": _SESSION_EXPIRATION,
    # The leg bursts authentication (or reset-answer) attempts with no lockout or 429.
    "rate_limit": CweRef(307, "Improper Restriction of Excessive Authentication Attempts", _A07),
    "race_condition": CweRef(362, "Concurrent Execution using Shared Resource with Improper "
                                  "Synchronization ('Race Condition')"),
    "toctou": CweRef(367, "Time-of-check Time-of-use (TOCTOU) Race Condition"),
    "supply_chain": CweRef(1395, "Dependency on Vulnerable Third-Party Component"),
    # deep-eye borrow classes merged after this table was written (2026-11-30).
    "prototype_pollution": CweRef(1321, "Improperly Controlled Modification of Object "
                                        "Prototype Attributes ('Prototype Pollution')"),
    # identity-drift-20261130: an alternate spelling of the address selects the account.
    "account_identity_confusion": CweRef(289, "Authentication Bypass by Alternate Name", _A07),
    # authz-reads-20261201: the identity is read from a spoofable request header.
    "header_identity_trust": CweRef(290, "Authentication Bypass by Spoofing", _A07),
    # query_injection_validator, by grammar family.
    "ldap_injection": CweRef(90, "Improper Neutralization of Special Elements used in an LDAP "
                                 "Query ('LDAP Injection')", _A03),
    "xpath_injection": CweRef(643, "Improper Neutralization of Data within XPath Expressions "
                                   "('XPath Injection')", _A03),
    "query_language_injection": CweRef(943, "Improper Neutralization of Special Elements in "
                                            "Data Query Logic", _A03),
    # P13: values that end up as code, as an option of a program or as a page directive.
    "code_eval": CweRef(95, "Improper Neutralization of Directives in Dynamically Evaluated Code "
                            "('Eval Injection')", _A03),
    "argument_injection": CweRef(88, "Improper Neutralization of Argument Delimiters in a Command "
                                     "('Argument Injection')", _A03),
    "page_directive_injection": CweRef(97, "Improper Neutralization of Server-Side Includes (SSI) "
                                           "Within a Web Page", _A03),
    # workflow-misuse-20261201: a declared step skipped, repeated or switched.
    "workflow_circumvention": CweRef(841, "Improper Enforcement of Behavioral Workflow", _A04),
    # platform packs (P28): each item names its own number in the summary; this is the class's.
    "service_exposure": CweRef(306, "Missing Authentication for Critical Function", _A07),
    "insecure_setting": CweRef(732, "Incorrect Permission Assignment for Critical Resource", _A01),
    "leaked_key": CweRef(522, "Insufficiently Protected Credentials", _A04),
    "system_prompt_leak": CweRef(200, "Exposure of Sensitive Information to an Unauthorized Actor", _A01),
    "document_instruction": CweRef(1427, "Improper Neutralization of Input Used for LLM Prompting", _A03),
    "assistant_tool_call": CweRef(441, "Unintended Proxy or Intermediary ('Confused Deputy')", _A01),
    "mcp_exposure": CweRef(306, "Missing Authentication for Critical Function", _A07),
    "platform_exposure": CweRef(497, "Exposure of Sensitive System Information to an Unauthorized Control Sphere", _A01),
    # public-backends (P12): no rule limits the rows or files of a hosted back end.
    "public_backend_exposure": CweRef(862, "Missing Authorization", _A01),
    # validators.session_identity. CWE-841: each page is right alone, the order between them is not checked;
    # CWE-613: where one session is the rule, a new login has to end the old one; CWE-804: any answer will do.
    "session_puzzling": CweRef(841, "Improper Enforcement of Behavioral Workflow", _A07),
    "parallel_sessions": CweRef(613, "Insufficient Session Expiration", _A07),
    "computable_identifier": CweRef(340, "Generation of Predictable Numbers or Identifiers", _A01),
    "lookalike_account": CweRef(1007, "Insufficient Visual Distinction of Homoglyphs Presented to User", _A07),
    "captcha_bypass": CweRef(804, "Guessable CAPTCHA", _A07),
    "passkey_bypass": CweRef(287, "Improper Authentication", _A07),
    # validators.password_checks.
    "default_credentials": CweRef(1392, "Use of Default Credentials", _A07),
    "guessable_password": CweRef(521, "Weak Password Requirements", _A07),
    # oauth_flow_validator. CWE-1390: the code verifier shows that whoever redeems the code began the
    # flow; a server that does without it authenticates weakly, no permission is missing.
    "oauth_redirect_address": CweRef(601, "URL Redirection to Untrusted Site ('Open Redirect')", _A01),
    "oauth_pkce_bypass": CweRef(1390, "Weak Authentication", _A07),
    "oauth_code_replay": CweRef(294, "Authentication Bypass by Capture-replay", _A07),
    "oauth_code_binding": CweRef(863, "Incorrect Authorization", _A01),
    "oauth_account_link": CweRef(352, "Cross-Site Request Forgery (CSRF)", _A01),
    "oauth_scope_upgrade": CweRef(863, "Incorrect Authorization", _A01),
    # reset_flow_validator. The poisoned link is a flaw of how the recovery mail is made, not a redirect (601).
    "reset_link_poisoning": CweRef(640, "Weak Password Recovery Mechanism for Forgotten Password", _A07),
    "reset_token_reuse": CweRef(640, "Weak Password Recovery Mechanism for Forgotten Password", _A07),
    "reset_without_token": CweRef(640, "Weak Password Recovery Mechanism for Forgotten Password", _A07),
    "reset_token_outlives_change": CweRef(640, "Weak Password Recovery Mechanism for Forgotten Password", _A07),
    "reset_account_swap": CweRef(639, "Authorization Bypass Through User-Controlled Key", _A01),
    # P14. The mail command is CWE-77 and not 78 or 88: a mail server reads it, no shell and no command line.
    "mail_header_injection": CweRef(93, "Improper Neutralization of CRLF Sequences ('CRLF Injection')", _A03),
    "mail_command_injection": CweRef(77, "Improper Neutralization of Special Elements used in a Command "
                                         "('Command Injection')", _A03),
    "formula_injection": CweRef(1236, "Improper Neutralization of Formula Elements in a CSV File", _A03),
    "format_string": CweRef(134, "Use of Externally-Controlled Format String", _A03),
    # P27, validators.upload_depth.
    "two_kind_upload": CweRef(434, "Unrestricted Upload of File with Dangerous Type", _A04),
    "photo_location": CweRef(1230, "Exposure of Sensitive Information Through Metadata", _A01),
    "active_upload": CweRef(434, "Unrestricted Upload of File with Dangerous Type", _A04),
    "file_tool_fetch": CweRef(918, "Server-Side Request Forgery (SSRF)", _A10),
    "cloud_metadata_read": CweRef(918, "Server-Side Request Forgery (SSRF)", _A10),
    "internal_service_reach": CweRef(918, "Server-Side Request Forgery (SSRF)", _A10),
    "fetch_protocol_reach": CweRef(918, "Server-Side Request Forgery (SSRF)", _A10),
    "fetch_filter_bypass": CweRef(918, "Server-Side Request Forgery (SSRF)", _A10),
    "soap_action_mismatch": CweRef(436, "Interpretation Conflict", _A01),
    "xml_value_injection": CweRef(91, "XML Injection (aka Blind XPath Injection)", _A03),
    "stream_event_injection": CweRef(93, "Improper Neutralization of CRLF Sequences ('CRLF Injection')", _A03),
    "remote_file_inclusion": CweRef(98, "Improper Control of Filename for Include/Require Statement in PHP Program "
                                        "('PHP Remote File Inclusion')", _A03),
    "upload_server_settings": CweRef(434, "Unrestricted Upload of File with Dangerous Type", _A04),
    "archive_path_traversal": CweRef(22, "Improper Limitation of a Pathname to a Restricted Directory "
                                         "('Path Traversal')", _A01),
    "h2_downgrade_smuggling": CweRef(444, "Inconsistent Interpretation of HTTP Requests "
                                          "('HTTP Request/Response Smuggling')", _A04),
    "ignored_length_smuggling": CweRef(444, "Inconsistent Interpretation of HTTP Requests "
                                            "('HTTP Request/Response Smuggling')", _A04),
    "request_capture": CweRef(444, "Inconsistent Interpretation of HTTP Requests "
                                   "('HTTP Request/Response Smuggling')", _A04),
    # The message only shows it (CWE-209); the missing check of integrity is the flaw.
    "padding_oracle": CweRef(649, "Reliance on Obfuscation or Encryption of Security-Relevant Inputs without Integrity Checking", _A02),
    "pseudo_header_bypass": CweRef(444, "Inconsistent Interpretation of HTTP Requests "
                                   "('HTTP Request/Response Smuggling')", _A01),
    "parser_disagreement": CweRef(436, "Interpretation Conflict", _A01),
    "weak_cipher": CweRef(327, "Use of a Broken or Risky Cryptographic Algorithm", _A02),
    "upload_race": CweRef(367, "Time-of-check Time-of-use (TOCTOU) Race Condition", _A04),
    # type_confusion_validator, repeated_parameters_validator.
    "type_confusion": CweRef(1287, "Improper Validation of Specified Type of Input", _A04),
    "repeated_parameter": CweRef(235, "Improper Handling of Extra Parameters", _A04),
    # race-unique-otc-20261201: a used one-time code accepted again is a replay of a
    # captured authenticator (CWE-294); a refresh token the server rotated (so meant to be
    # dead) still minting access is an expiration failure (CWE-613), not a replay of
    # something captured from another party.
    "otp_reuse": CweRef(294, "Authentication Bypass by Capture-replay", _A07),
    "refresh_token_reuse": _SESSION_EXPIRATION,
    # optimistic-lock-20261201: two writers' updates interleave and one is silently lost
    # (the shared-resource race; the stale-token write is the unsynchronized access).
    "lost_update": CweRef(362, "Concurrent Execution using Shared Resource with Improper "
                               "Synchronization ('Race Condition')", _A04),
    # browser_messages: a handler that does not refuse a foreign origin's message, and a page
    # that a link makes send a write the user never asked for, with the user's credentials.
    "web_messaging": CweRef(346, "Origin Validation Error", _A07),
    "client_request_path": CweRef(352, "Cross-Site Request Forgery (CSRF)", _A01),
    # client_injection. Clobbering has no number of its own: 79 is what published advisories for it
    # carry, and what is wrong is the same (markup of a stranger is put into the page).
    "client_template_injection": CweRef(1336, "Improper Neutralization of Special Elements Used in a "
                                              "Template Engine", _A03),
    "client_prototype_pollution": CweRef(1321, "Improperly Controlled Modification of Object Prototype "
                                               "Attributes ('Prototype Pollution')", _A08),
    "dom_clobbering": CweRef(79, "Improper Neutralization of Input During Web Page Generation "
                                 "('Cross-site Scripting')", _A03),
    "html_injection": CweRef(80, "Improper Neutralization of Script-Related HTML Tags in a Web Page "
                                 "(Basic XSS)", _A03),
    # browser_isolation: a page that acts inside another site's frame; the user's data in a script tag of
    # another site, which every time needs a login cookie that is sent there (1275 names that
    # cause); an answer that differs in a way a stranger can see.
    "framed_action": CweRef(1021, "Improper Restriction of Rendered UI Layers or Frames", _A04),
    "script_inclusion": CweRef(1275, "Sensitive Cookie with Improper SameSite Attribute", _A01),
    "cross_site_leak": CweRef(203, "Observable Discrepancy", _A01),
    # browser_storage: what stays in the browser, and what its script policy and its worker let in. 829 for the
    # worker: the site takes a script from outside its control into the one that answers for its pages.
    "stored_credential": CweRef(922, "Insecure Storage of Sensitive Information", _A01),
    "credential_kept_after_logout": _SESSION_EXPIRATION,
    "cached_account_page": CweRef(525, "Use of Web Browser Cache Containing Sensitive Information", _A04),
    "script_policy_gap": CweRef(693, "Protection Mechanism Failure", _A04),
    "service_worker_script": CweRef(829, "Inclusion of Functionality from Untrusted Control Sphere", _A08),
    "jndi_injection": CweRef(917, "Improper Neutralization of Special Elements used in an "
                                  "Expression Language Statement ('Expression Language "
                                  "Injection')", _A03),
}

# class -> why it has no CWE. Never a guess: each spans several weaknesses or none.
UNMAPPED: dict[str, str] = {
    "auth": "umbrella: login, session and missing-authentication findings (CWE-287, -306, -384, ...)",
    "business_logic": "umbrella: workflow, payment and rule tampering; no single weakness",
    "business_logic_enhanced": "umbrella, as business_logic",
    "misconfig": "umbrella: security misconfiguration spans many weaknesses",
    "ai_llm": "spans prompt injection and insecure output handling",
    "anomaly": "an unexplained behaviour, not a named weakness",
    "recon": "attack-surface mapping, not a weakness",
    "web_cache_poisoning": "spans unkeyed-input poisoning and cache deception",
    "oauth": "umbrella: redirect_uri, state and token-handling flaws",
    "subdomain_takeover": "no CWE names a dangling DNS record",
    "crypto": "spans TLS version, certificate validity, HSTS and cookie flags",
    "csp": "spans a missing or weak CSP and clickjacking (CWE-1021)",
    "missing_headers": "umbrella: each missing header is a different protection",
    "api_security": "spans mass assignment, excessive data exposure and unbounded consumption",
    "websocket": "the leg proves CSWSH (CWE-1385) but the class also holds message-level findings",
}

assert not set(CWE_BY_CLASS) & set(UNMAPPED), "a class is both mapped and unmapped"


def cwe_for_class(cls: str | None) -> CweRef | None:
    """The CWE of a harness class (a categories.finding_class result), or None. Exact
    lookup: a free-text or unknown class has none."""
    return CWE_BY_CLASS.get(cls) if isinstance(cls, str) else None


# Owner answer 2026-12-24 (10): a class whose confirming leg decides between CWEs per
# finding. Only the CWEs named here can replace the class's, and only when the linked
# proof's observed result (the leg's own template, never model text) opens with one.
_CASE = CweRef(178, "Improper Handling of Case Sensitivity")
PER_FINDING = {"account_identity_confusion": (
    re.compile(r"^Account identity confusion \(CWE-(\d+)\)"), {178: _CASE})}


def cwe_for_finding(cls: str | None, row: dict | None) -> CweRef | None:
    """The CWE of one finding of class `cls`: what its confirming leg recorded where the
    class allows that (PER_FINDING), else the class's."""
    ref = cwe_for_class(cls)
    pattern, named = PER_FINDING.get(cls, (None, {})) if isinstance(cls, str) else (None, {})
    match = (pattern.match(str((row or {}).get("proof_observed_result") or ""))
             if pattern and ref is not None else None)
    return named.get(int(match.group(1)), ref) if match else ref


def cwe_fields(cls: str | None, row: dict | None = None) -> dict:
    """The issue export's "cwe" field: the finding's CWE as a dict (`row`: the issue's best
    member), or None for a class without one."""
    ref = cwe_for_finding(cls, row)
    return {"cwe": ref.as_dict() if ref else None}


def cwe_of_export(export: dict) -> CweRef | None:
    """The CWE of an issue export: its class's, or a PER_FINDING alternative its "cwe"
    field names. Any other value of that field is ignored."""
    cls = export.get("vulnerability_class")
    ref = cwe_for_class(cls)
    _, named = PER_FINDING.get(cls, (None, {})) if isinstance(cls, str) else (None, {})
    said = (export.get("cwe") or {}).get("id") if isinstance(export.get("cwe"), dict) else ""
    return next((alt for alt in named.values() if alt.id == said), ref) if ref else None


TAXONOMY_NAME = "CWE"


def sarif_taxonomy(refs) -> dict:
    """A SARIF 2.1.0 toolComponent (run.taxonomies[]) holding one taxon per CWE in `refs`."""
    unique = {ref.number: ref for ref in refs}
    return {
        "name": TAXONOMY_NAME,
        "organization": "MITRE",
        "shortDescription": {"text": "The MITRE Common Weakness Enumeration"},
        "informationUri": "https://cwe.mitre.org/",
        "isComprehensive": False,
        "taxa": [{"id": str(n), "name": unique[n].name, "helpUri": unique[n].url,
                  "shortDescription": {"text": unique[n].id}}
                 for n in sorted(unique)],
    }


def sarif_result_taxa(ref: CweRef | None, rule_ref: CweRef | None, taxonomy_index: int = 0) -> dict:
    """{"taxa": [...]} for a result whose finding has a CWE of its own (SARIF 2.1.0 section
    3.27.8), {} when its rule's relationship already names it."""
    if ref is None or ref == rule_ref:
        return {}
    return {"taxa": [{"id": str(ref.number),
                      "toolComponent": {"name": TAXONOMY_NAME, "index": taxonomy_index}}]}


def sarif_relationship(ref: CweRef, taxonomy_index: int = 0) -> dict:
    """A rule's relationship to its CWE taxon (SARIF 2.1.0 reportingDescriptorRelationship)."""
    return {"target": {"id": str(ref.number),
                       "toolComponent": {"name": TAXONOMY_NAME, "index": taxonomy_index}},
            "kinds": ["superset"]}
