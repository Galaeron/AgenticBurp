"""The one reading of a vulnerability class the scorers use: the product's.

`harness/categories.py` decides what a finding's free-text class means everywhere in
the harness. The scorers read a finding the same way, so a finding cannot be one class
in the product and another in the benchmark. Nothing here guesses: a class text the
product does not know is *unmapped*, and a scorer has to say so. A label names the exact
class: NoSQL injection and DOM XSS are not `sqli` and `xss`.
"""
from __future__ import annotations

import sys
from pathlib import Path

# The scorers also run from testing/ (`python score.py`), without the repository root.
_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from harness import categories  # noqa: E402

UNMAPPED = "unmapped"

# The two label names (labels/manifest.py) the product spells differently. The label
# files keep their own names: their content hash covers them.
_LABEL_NAMES = {"auth_bypass": "auth", "security_misconfiguration": "misconfig"}

# OWASP Top 10 2021 category of every product class, for the coarse scorer (score.py).
_OWASP_CLASSES: dict[str, tuple[str, ...]] = {
    "A01:Broken-Access-Control": (
        "idor", "bfla", "pseudo_header_bypass", "parser_disagreement", "path_traversal", "csrf", "websocket", "client_request_path",
        "public_backend_exposure", "platform_exposure", "service_exposure", "leaked_key", "system_prompt_leak", "assistant_tool_call", "mcp_exposure", "insecure_setting", "script_inclusion", "cross_site_leak", "stored_credential", "oauth_redirect_address",
        "oauth_code_binding", "oauth_account_link", "oauth_scope_upgrade", "reset_account_swap",
        "computable_identifier",
        "photo_location",
        "archive_path_traversal"),
    "A02:Cryptographic-Failures": ("crypto", "insecure_transport", "padding_oracle", "weak_cipher"),
    "A03:Injection": (
        "sqli", "nosql", "xss", "dom_xss", "command_injection", "ssti", "header_injection",
        "jndi_injection", "ldap_injection", "xpath_injection", "query_language_injection",
        "client_template_injection", "dom_clobbering", "html_injection",
        "code_eval", "argument_injection", "page_directive_injection",
        "mail_header_injection", "mail_command_injection", "formula_injection", "format_string",
        "remote_file_inclusion", "cloud_metadata_read", "internal_service_reach", "fetch_protocol_reach", "fetch_filter_bypass",
        "soap_action_mismatch", "xml_value_injection", "stream_event_injection", "document_instruction"),
    "A04:Insecure-Design": (
        "business_logic", "business_logic_enhanced", "workflow_circumvention", "rate_limit",
        "race_condition", "toctou", "lost_update", "file_upload", "http_request_smuggling",
        "type_confusion", "repeated_parameter", "framed_action", "cached_account_page", "script_policy_gap",
        "two_kind_upload", "active_upload", "upload_server_settings", "upload_race",
        "h2_downgrade_smuggling", "ignored_length_smuggling", "request_capture"),
    "A05:Security-Misconfiguration": (
        "misconfig", "missing_headers", "cors", "csp", "open_redirect", "info_disclosure",
        "metrics_exposure", "graphql", "xxe", "web_cache_poisoning", "subdomain_takeover"),
    "A06:Vulnerable-Components": ("supply_chain",),
    "A07:Auth-Failures": (
        "auth", "jwt", "oauth", "saml_signature_bypass", "session_fixation", "session_timeout",
        "session_expiry", "credential_kept_after_logout", "session_after_password_change", "session_id_in_url", "reset_token",
        "otp_reuse", "refresh_token_reuse", "account_identity_confusion", "header_identity_trust",
        "web_messaging", "session_puzzling", "parallel_sessions",
        "lookalike_account", "captcha_bypass", "passkey_bypass", "default_credentials", "guessable_password", "oauth_pkce_bypass", "oauth_code_replay",
        "reset_link_poisoning", "reset_token_reuse", "reset_without_token", "reset_token_outlives_change"),
    "A08:Integrity-Failures": (
        "service_worker_script", "deserialization", "prototype_pollution", "client_prototype_pollution", "api_security"),
    "A10:SSRF": ("ssrf", "file_tool_fetch"),
}
OWASP_BY_CLASS = {cls: cat for cat, classes in _OWASP_CLASSES.items() for cls in classes}
# Product classes that name no OWASP 2021 category.
WITHOUT_OWASP = frozenset({"ai_llm", "anomaly", "recon"})


def product_class(raw: str | None) -> str | None:
    """The product's class for a finding's class text, or None when it knows none.

    categories.finding_class first; then the same table once more with separators read
    as spaces, so "jwt_alg_none" and "jwt alg none" are one class here."""
    for text in (raw, categories.fold_label(raw)):
        cls = categories.finding_class(text)
        if categories.is_known_class(cls):
            return cls
    return None


def label_class(label: str) -> str:
    """The product's class for a label name of labels/manifest.py."""
    return _LABEL_NAMES.get(label, label)


def prediction_key(raw: str | None) -> str:
    """What one prediction counts as: the product class, or "unmapped:<text>" for a class
    text the product does not know, "unmapped:(no class)" for a finding without any."""
    cls = product_class(raw)
    if cls:
        return cls
    text = categories.fold_label(raw)
    return f"{UNMAPPED}:{text}" if text else f"{UNMAPPED}:(no class)"


def is_unmapped(key: str) -> bool:
    return key.startswith(f"{UNMAPPED}:")
