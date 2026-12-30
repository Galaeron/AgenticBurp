"""Which controls of five standards each vulnerability class says something about.

Identifiers and our own short words only: the text of a standard is its publisher's. A class
belongs to one theme; a theme names the controls. The 2021 Top 10 category of a class is the
one cwe_ids states for its CWE, the 2025 one is the category whose published CWE list holds
that CWE; a class without one takes its theme's, which is our own reading. The mappings to
ASVS, PCI DSS, ISO 27001 and SOC 2 are our own reading too.
"""
from __future__ import annotations

from dataclasses import dataclass

from harness import cwe_ids

TOP10_2021, TOP10_2025 = "OWASP Top 10:2021", "OWASP Top 10:2025"
ASVS, PCI, ISO, SOC2 = "OWASP ASVS 5.0.0", "PCI DSS 4.0.1", "ISO/IEC 27001:2022 Annex A", "SOC 2 (Trust Services Criteria)"
FRAMEWORKS = (TOP10_2021, TOP10_2025, ASVS, PCI, ISO, SOC2)


@dataclass(frozen=True)
class Theme:
    about: str
    classes: str
    top10_2021: str
    top10_2025: str
    asvs: str
    pci: str = "6.2.4"
    iso: str = "A.8.26 A.8.28"
    soc2: str = "CC7.1"


THEMES: dict[str, Theme] = {
    "injection": Theme(
        "input that ends up as a command, a query or code",
        "sqli nosql command_injection ssti header_injection ldap_injection xpath_injection "
        "query_language_injection code_eval argument_injection page_directive_injection mail_header_injection "
        "mail_command_injection formula_injection format_string xml_value_injection stream_event_injection "
        "remote_file_inclusion jndi_injection prototype_pollution path_traversal",
        "A03", "A05", "V1.2 V1.3"),
    "parsing": Theme("documents and objects read without limits", "xxe deserialization", "A08", "A08", "V1.5"),
    "script": Theme(
        "input that runs or shows as part of a page",
        "xss dom_xss html_injection client_template_injection client_prototype_pollution dom_clobbering",
        "A03", "A05", "V1.2 V1.3 V3.2"),
    "access": Theme(
        "who may read or change what",
        "idor bfla public_backend_exposure header_identity_trust assistant_tool_call api_security graphql "
        "computable_identifier pseudo_header_bypass",
        "A01", "A01", "V8.2 V8.3", "6.2.4 7.2", "A.5.15 A.8.3", "CC6.1 CC6.3"),
    "authentication": Theme(
        "how a caller shows who they are",
        "auth default_credentials guessable_password account_identity_confusion lookalike_account passkey_bypass "
        "captcha_bypass otp_reuse rate_limit service_exposure mcp_exposure",
        "A07", "A07", "V6.2 V6.3", "8.3", "A.5.17 A.8.5", "CC6.1 CC6.2"),
    "recovery": Theme(
        "how a lost password is replaced",
        "reset_token reset_link_poisoning reset_token_reuse reset_account_swap reset_without_token "
        "reset_token_outlives_change",
        "A07", "A07", "V6.4", "8.3", "A.5.17 A.8.5", "CC6.1"),
    "session": Theme(
        "how a login is kept and ended",
        "session_fixation session_timeout session_expiry session_after_password_change session_id_in_url "
        "session_puzzling parallel_sessions refresh_token_reuse credential_kept_after_logout",
        "A07", "A07", "V7.2 V7.3 V7.4", "6.2.4 8.2", "A.8.5", "CC6.1"),
    "tokens": Theme("signed statements about a caller", "jwt saml_signature_bypass",
                    "A02", "A04", "V9.1", "6.2.4", "A.8.5 A.8.24", "CC6.1"),
    "oauth": Theme(
        "logins through another service",
        "oauth oauth_redirect_address oauth_pkce_bypass oauth_code_replay oauth_code_binding oauth_account_link "
        "oauth_scope_upgrade",
        "A07", "A07", "V10.1 V10.4", "6.2.4", "A.8.5", "CC6.1"),
    "origins": Theme(
        "what another website can make a visitor's browser do",
        "csrf cors web_messaging client_request_path framed_action script_inclusion cross_site_leak websocket "
        "open_redirect",
        "A01", "A01", "V3.5", "6.2.4", "A.8.26", "CC6.6"),
    "browser_policy": Theme(
        "the protections a page asks the browser for",
        "csp missing_headers script_policy_gap service_worker_script",
        "A05", "A02", "V3.4", "6.2.4", "A.8.9 A.8.26", "CC7.1"),
    "configuration": Theme(
        "what the installation shows or leaves switched on",
        "misconfig platform_exposure insecure_setting info_disclosure metrics_exposure recon web_cache_poisoning "
        "subdomain_takeover",
        "A05", "A02", "V13.4", "2.2", "A.8.9 A.8.12", "CC6.6 CC7.1"),
    "secrets": Theme("keys that lie where a visitor finds them", "leaked_key",
                     "A04", "A06", "V13.3", "8.6", "A.5.17 A.8.12", "CC6.1"),
    "transport": Theme("protection of data on its way", "insecure_transport crypto",
                       "A02", "A04", "V12.1 V12.2", "4.2", "A.8.24", "CC6.7"),
    "cryptography": Theme("how values are encrypted", "weak_cipher padding_oracle",
                          "A02", "A04", "V11.3", "6.2.4", "A.8.24", "CC6.1"),
    "files": Theme(
        "what happens with an uploaded file",
        "file_upload two_kind_upload active_upload upload_server_settings archive_path_traversal upload_race "
        "file_tool_fetch",
        "A04", "A06", "V5.2 V5.3", "6.2.4", "A.8.26 A.8.28", "CC6.8"),
    "privacy": Theme("personal or account data left where others find it",
                     "photo_location cached_account_page stored_credential",
                     "A01", "A01", "V14.2 V14.3", "6.2.4", "A.5.34 A.8.12", "C1.1"),
    "server_fetch": Theme(
        "addresses a visitor makes the server call",
        "ssrf cloud_metadata_read internal_service_reach fetch_protocol_reach fetch_filter_bypass",
        "A10", "A01", "V1.3", "6.2.4", "A.8.22 A.8.26", "CC6.6"),
    "messages": Theme(
        "requests two components read differently",
        "http_request_smuggling h2_downgrade_smuggling ignored_length_smuggling request_capture "
        "parser_disagreement soap_action_mismatch repeated_parameter type_confusion",
        "A04", "A06", "V2.2 V4.2"),
    "logic": Theme(
        "the order, number and time of the steps of a process",
        "business_logic business_logic_enhanced workflow_circumvention race_condition toctou lost_update",
        "A04", "A06", "V2.3 V15.4", "6.2.4", "A.8.26", "PI1.3"),
    "components": Theme("known flaws of the parts in use", "supply_chain",
                        "A06", "A03", "V15.2", "6.3", "A.8.8", "CC7.1"),
    "model": Theme("applications with a language model", "ai_llm system_prompt_leak document_instruction",
                   "A04", "A06", "V1.3", "6.2.4", "A.8.26", "CC7.1"),
}
# Classes that say nothing about a control: an unexplained behaviour is no weakness yet.
WITHOUT_CONTROL = frozenset({"anomaly"})
# A class whose own ASVS section is not its theme's.
_ASVS_OF_CLASS = {"path_traversal": "V5.3", "open_redirect": "V3.7", "websocket": "V4.4", "graphql": "V4.3",
                  "photo_location": "V14.2", "stored_credential": "V14.3", "cached_account_page": "V14.3"}

THEME_OF_CLASS = {cls: theme for theme, row in THEMES.items() for cls in row.classes.split()}

# CWE -> the 2025 category whose published list of CWEs holds it (the CWEs of cwe_ids only).
_TOP10_2025_CWES = {
    "A01": (22, 200, 285, 352, 441, 497, 601, 639, 732, 862, 863, 918, 922, 1275),
    "A02": (611, 942),
    "A03": (1395,),
    "A04": (319, 327, 330, 340, 347),
    "A05": (77, 78, 79, 80, 88, 89, 90, 91, 93, 95, 97, 98, 643, 917),
    "A06": (362, 434, 436, 444, 522, 525, 598, 693, 841, 1021),
    "A07": (287, 289, 290, 294, 306, 307, 346, 384, 521, 613, 640, 1390, 1392),
    "A08": (502, 829),
    "A10": (235,),
}
_TOP10_2025_OF_CWE = {cwe: category for category, cwes in _TOP10_2025_CWES.items() for cwe in cwes}

# Our words for the controls a result can stand beside.
_TOP10_WORDS = {
    TOP10_2021: ("access control", "cryptography", "injection", "design", "configuration", "outdated components",
                 "authentication", "integrity of software and data", "logging and monitoring", "server-side requests"),
    TOP10_2025: ("access control", "configuration", "supply chain", "cryptography", "injection", "design",
                 "authentication", "integrity of software and data", "logging and alerting", "handling of errors"),
}
WORDS: dict[str, str] = {
    "V1.2": "output encoding against injection", "V1.3": "cleaning of input", "V1.5": "reading of documents and objects",
    "V2.2": "checking of input", "V2.3": "order and limits of a process", "V3.2": "content shown as intended",
    "V3.4": "headers that protect the browser", "V3.5": "separation from other sites", "V3.7": "further browser rules",
    "V4.2": "structure of HTTP messages", "V4.3": "GraphQL", "V4.4": "WebSocket", "V5.2": "content of uploads",
    "V5.3": "storage of files", "V6.2": "passwords", "V6.3": "login in general", "V6.4": "recovery of a login",
    "V7.2": "sessions in general", "V7.3": "session timeout", "V7.4": "end of a session", "V8.2": "design of access rights",
    "V8.3": "access rights of each operation", "V9.1": "origin and signature of tokens", "V10.1": "OAuth in general",
    "V10.4": "OAuth server", "V11.3": "encryption", "V12.1": "TLS in general", "V12.2": "HTTPS to the outside",
    "V13.3": "secrets", "V13.4": "unintended information", "V14.2": "protection of data", "V14.3": "data in the browser",
    "V15.2": "components in use", "V15.4": "safe concurrency",
    "2.2": "secure configuration", "4.2": "encryption on the way", "6.2.4": "common attacks on own software",
    "6.3": "known flaws are found and fixed", "7.2": "access is granted by need", "8.2": "accounts and sessions",
    "8.3": "strong authentication", "8.6": "system accounts and their secrets",
    "A.5.15": "rules of access", "A.5.17": "login secrets", "A.5.34": "personal data", "A.8.3": "limits of access",
    "A.8.5": "secure login", "A.8.8": "technical flaws", "A.8.9": "configuration", "A.8.12": "leaks of data",
    "A.8.22": "separation of networks", "A.8.24": "cryptography", "A.8.26": "security needs of applications",
    "A.8.28": "secure coding",
    "CC6.1": "logical access", "CC6.2": "accounts and credentials", "CC6.3": "access by role",
    "CC6.6": "threats from outside", "CC6.7": "data on its way", "CC6.8": "unwanted software",
    "CC7.1": "flaws and configuration are watched", "C1.1": "confidential data", "PI1.3": "correct processing",
}


def _numbered(prefix: str, counts: dict[str, int]) -> list[str]:
    return [f"{prefix}{group}.{n}" for group, count in counts.items() for n in range(1, count + 1)]


def _all_controls() -> dict[str, tuple[str, ...]]:
    top10 = [f"A{n:02}" for n in range(1, 11)]
    asvs = dict(zip((str(n) for n in range(1, 18)), (5, 4, 7, 4, 4, 8, 6, 4, 2, 7, 7, 3, 4, 3, 4, 5, 3)))
    pci = dict(zip((str(n) for n in range(1, 13)), (5, 3, 7, 2, 4, 5, 3, 6, 5, 7, 6, 10)))
    soc2 = {"CC1": 5, "CC2": 3, "CC3": 4, "CC4": 2, "CC5": 3, "CC6": 8, "CC7": 5, "CC8": 1, "CC9": 2, "A1": 3,
            "C1": 2, "PI1": 5, "P1": 1, "P2": 1, "P3": 2, "P4": 3, "P5": 2, "P6": 7, "P7": 1, "P8": 1}
    pci_ids = [c for c in _numbered("", pci) if c != "6.2"]
    pci_ids.insert(pci_ids.index("6.1") + 1, "6.2.4")
    pci_ids.insert(pci_ids.index("6.2.4"), "6.2 (other than 6.2.4)")
    return {TOP10_2021: tuple(top10), TOP10_2025: tuple(top10), ASVS: tuple(_numbered("V", asvs)),
            PCI: tuple(pci_ids), ISO: tuple(_numbered("A.", {"5": 37, "6": 8, "7": 14, "8": 34})),
            SOC2: tuple(_numbered("", soc2))}


# Every control of each standard, at the level the mappings use.
ALL_CONTROLS = _all_controls()


def words_for(framework: str, control: str) -> str:
    if framework in _TOP10_WORDS:
        return _TOP10_WORDS[framework][int(control[1:]) - 1]
    return WORDS[control]


def controls_of(cls: str) -> dict[str, tuple[str, ...]]:
    """{framework: controls} of a harness class; {} for a class without one."""
    theme = THEMES.get(THEME_OF_CLASS.get(cls, ""))
    if theme is None:
        return {}
    ref = cwe_ids.cwe_for_class(cls)
    top10_2021 = (ref.owasp_2021[:3] if ref and ref.owasp_2021 else theme.top10_2021)
    top10_2025 = _TOP10_2025_OF_CWE.get(ref.number if ref else 0, theme.top10_2025)
    return {TOP10_2021: (top10_2021,), TOP10_2025: (top10_2025,),
            ASVS: tuple(_ASVS_OF_CLASS.get(cls, theme.asvs).split()), PCI: tuple(theme.pci.split()),
            ISO: tuple(theme.iso.split()), SOC2: tuple(theme.soc2.split())}
